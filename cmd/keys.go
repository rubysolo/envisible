package cmd

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/rubysolo/envisible/pkg/crypto"
	"github.com/rubysolo/envisible/pkg/kms"
	"github.com/rubysolo/envisible/pkg/processor"
	"github.com/rubysolo/envisible/pkg/ui"
)

// loadEncryptor returns an Encryptor backed by the configured public-key file.
// The file decides the format every new value is written in:
//   - v4 (JSON descriptor, ML-KEM key in a cloud KMS) → KEMEncryptor
//   - v3 (JSON descriptor, version 3)            → HPKEEncryptor
//   - v2 (JSON descriptor pointing at a cloud KMS) → EnvelopeEncryptor
//   - v1 (legacy base64 NaCl public key)          → NaclEncryptor
func loadEncryptor() (processor.Encryptor, error) {
	data, err := os.ReadFile(pubKeyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load public key: failed to read public key: %w", err)
	}
	if crypto.IsV3PublicKeyFile(data) {
		pub, err := crypto.ParseV3PublicKeyFile(data)
		if err != nil {
			return nil, fmt.Errorf("failed to load public key: %w", err)
		}
		return processor.HPKEEncryptor{PublicKey: pub}, nil
	}
	info, key, err := kms.LoadPublicKey(pubKeyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load public key: %w", err)
	}
	if info != nil {
		if info.Version() == 4 {
			return processor.KEMEncryptor{PublicKey: info.KEMKey}, nil
		}
		return processor.NewEnvelopeEncryptor(kms.NewRSAWrapper(info.PubKey)), nil
	}
	return processor.NaclEncryptor{PublicKey: *key}, nil
}

// loadDecryptor returns a Decryptor capable of opening the markers in the file.
//
// The private key (ENVISIBLE_KEY, resolved into privKeyMaterial by
// resolveKeySources, or the file at privKeyPath) holds one key per line: a
// bare v1 key, a "v3:" key, or both while a project's secrets are rotated
// from one to the other. A KMS descriptor in envisible.pub adds the v2
// envelope decryptor, or the v4 ML-KEM decryptor (and the envelope decryptor
// of a previous v2 key it keeps). Each decryptor skips markers of other versions, so a
// mixed file reaches the right key for every marker with no trial decryption.
//
// Reading the private key file is best-effort: a project that is fully on KMS
// won't have one and shouldn't be required to. envisible.pub is never needed
// for v1 or v3 decryption.
func loadDecryptor(ctx context.Context) (processor.Decryptor, error) {
	var decryptors []processor.Decryptor

	keyText, source, err := readPrivateKeyText()
	if err != nil {
		return nil, err
	}
	if keyText != "" {
		keys, err := crypto.ParsePrivateKeys(keyText)
		if err != nil {
			// ParsePrivateKeys names a line and a format, never the material.
			return nil, fmt.Errorf("failed to decode private key%s: %w", source, err)
		}
		// Local keys first: they are free, and a v2 decrypt costs a KMS call.
		if keys.V1 != nil {
			decryptors = append(decryptors, processor.NaclDecryptor{PrivateKey: *keys.V1})
		}
		if keys.V3 != nil {
			decryptors = append(decryptors, processor.HPKEDecryptor{PrivateKey: *keys.V3})
		}
	}

	if data, err := os.ReadFile(pubKeyPath); err == nil && !crypto.IsV3PublicKeyFile(data) {
		info, _, err := kms.LoadPublicKey(pubKeyPath)
		if err != nil {
			return nil, fmt.Errorf("failed to load public key: %w", err)
		}
		if info != nil {
			kmsDecryptors, err := openKMSDecryptors(ctx, info)
			if err != nil {
				return nil, err
			}
			decryptors = append(decryptors, kmsDecryptors...)
		}
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("failed to load public key: %w", err)
	}

	switch len(decryptors) {
	case 0:
		return nil, fmt.Errorf("no decryption key available (looked for %s and %s)", pubKeyPath, privKeyPath)
	case 1:
		return decryptors[0], nil
	default:
		return processor.CompositeDecryptor{Decryptors: decryptors}, nil
	}
}

// openKMSDecryptors opens the decryptors a KMS descriptor provides: v2's
// envelope decryptor, or v4's ML-KEM decryptor plus, when the project moved
// from v2, the envelope decryptor of its previous key.
func openKMSDecryptors(ctx context.Context, info *kms.PublicKeyInfo) ([]processor.Decryptor, error) {
	if info.Version() == 2 {
		unwrapper, err := kms.OpenUnwrapper(ctx, info)
		if err != nil {
			return nil, fmt.Errorf("failed to open KMS unwrapper: %w", err)
		}
		return []processor.Decryptor{processor.NewEnvelopeDecryptor(unwrapper, info.PubKey.Size())}, nil
	}
	decap, err := kms.OpenDecapsulator(ctx, info)
	if err != nil {
		return nil, fmt.Errorf("failed to open KMS decapsulator: %w", err)
	}
	out := []processor.Decryptor{processor.KEMDecryptor{PublicKey: info.KEMKey, KMS: decap}}
	if info.Previous != nil {
		prev, err := openKMSDecryptors(ctx, info.Previous)
		if err != nil {
			return nil, fmt.Errorf("previous key: %w", err)
		}
		out = append(out, prev...)
	}
	return out, nil
}

// readPrivateKeyText returns the private key text from ENVISIBLE_KEY or the
// key file, with a phrase naming where it came from for error messages. It
// returns "" with no error when there is no key file.
func readPrivateKeyText() (text, source string, err error) {
	if privKeyMaterial != "" {
		return privKeyMaterial, " from ENVISIBLE_KEY", nil
	}
	data, err := os.ReadFile(privKeyPath)
	if errors.Is(err, fs.ErrNotExist) {
		return "", "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("failed to read private key: %w", err)
	}
	warnIfKeyFilePermissive(privKeyPath)
	return string(data), "", nil
}

// loadProvider loads both an Encryptor and Decryptor for commands that round-trip
// (e.g. `edit`, future `kms rotate`).
func loadProvider(ctx context.Context) (processor.Encryptor, processor.Decryptor, error) {
	enc, err := loadEncryptor()
	if err != nil {
		return nil, nil, err
	}
	dec, err := loadDecryptor(ctx)
	if err != nil {
		return nil, nil, err
	}
	return enc, dec, nil
}

// warnIfKeyFilePermissive warns when the private key file is readable by anyone
// other than its owner. keygen writes 0600; a key that has since been copied,
// checked out, or chmod'd loses that and nothing else would notice. This never
// fails the command — breaking a working setup over a permission bit is worse
// than the bit.
func warnIfKeyFilePermissive(path string) {
	info, err := os.Stat(path)
	if err != nil {
		return
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		ui.Warn("private key %s is mode %#o (readable beyond its owner); consider `chmod 600 %s`", path, mode, path)
	}
}
