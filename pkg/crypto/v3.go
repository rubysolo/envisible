package crypto

import (
	"bytes"
	"crypto/hpke"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// The v3 format is HPKE (RFC 9180) with one fixed suite. A different suite is a
// different format version, never a parameter of this one, so nothing here is
// negotiable or read from the ciphertext.
//
//	KEM   ML-KEM-768 + X25519 hybrid (X-Wing, HPKE KEM ID 0x647a)
//	KDF   HKDF-SHA256
//	AEAD  ChaCha20-Poly1305
//	info  "envisible v3"
//
// A sealed v3 blob is enc || ciphertext, exactly as hpke.Seal returns it.
var (
	v3KEM  = hpke.MLKEM768X25519()
	v3KDF  = hpke.HKDFSHA256()
	v3AEAD = hpke.ChaCha20Poly1305()
	v3Info = []byte("envisible v3")
)

const (
	// V3EncSize is the encapsulated key at the front of every v3 blob.
	V3EncSize = 1120
	// V3Overhead is what v3 adds to a plaintext: the encapsulated key plus
	// the 16-byte AEAD tag. It is also the smallest valid blob.
	V3Overhead = V3EncSize + 16
	// V3PublicKeySize is the encoded X-Wing public key.
	V3PublicKeySize = 1216
	// V3PrivateKeySize is the X-Wing private key, a seed.
	V3PrivateKeySize = 32

	// V3KeyPrefix marks a v3 private key in a key file or ENVISIBLE_KEY. A
	// v3 seed and a v1 key are both 32 bytes, so the prefix is what keeps one
	// from being read as the other.
	V3KeyPrefix = "v3:"
	// V3Algorithm names the suite in envisible.pub.
	V3Algorithm = "MLKEM768-X25519"
)

// V3PublicKey encrypts v3 values.
type V3PublicKey struct{ k hpke.PublicKey }

// V3PrivateKey decrypts v3 values.
type V3PrivateKey struct{ k hpke.PrivateKey }

// GenerateV3Keypair creates a new v3 keypair.
func GenerateV3Keypair() (V3PublicKey, V3PrivateKey, error) {
	priv, err := v3KEM.GenerateKey()
	if err != nil {
		return V3PublicKey{}, V3PrivateKey{}, err
	}
	return V3PublicKey{priv.PublicKey()}, V3PrivateKey{priv}, nil
}

// ParseV3PublicKey decodes the raw public key bytes.
func ParseV3PublicKey(b []byte) (V3PublicKey, error) {
	if len(b) != V3PublicKeySize {
		return V3PublicKey{}, fmt.Errorf("v3 public key is %d bytes, want %d", len(b), V3PublicKeySize)
	}
	k, err := v3KEM.NewPublicKey(b)
	if err != nil {
		return V3PublicKey{}, fmt.Errorf("v3 public key: %w", err)
	}
	return V3PublicKey{k}, nil
}

// Bytes returns the raw public key.
func (p V3PublicKey) Bytes() []byte { return p.k.Bytes() }

// ParseV3PrivateKey rebuilds a private key from its 32-byte seed.
func ParseV3PrivateKey(seed []byte) (V3PrivateKey, error) {
	if len(seed) != V3PrivateKeySize {
		return V3PrivateKey{}, fmt.Errorf("v3 private key is %d bytes, want %d", len(seed), V3PrivateKeySize)
	}
	k, err := v3KEM.NewPrivateKey(seed)
	if err != nil {
		// hpke's errors describe the key's shape, not its bytes.
		return V3PrivateKey{}, fmt.Errorf("v3 private key: %w", err)
	}
	return V3PrivateKey{k}, nil
}

// Seed returns the 32-byte private key.
func (k V3PrivateKey) Seed() ([]byte, error) { return k.k.Bytes() }

// PublicKey returns the matching public key.
func (k V3PrivateKey) PublicKey() V3PublicKey { return V3PublicKey{k.k.PublicKey()} }

// SealV3 encrypts plaintext to pub. Each call encapsulates a fresh shared
// secret, so every blob carries its own key material and opens on its own.
func SealV3(pub V3PublicKey, plaintext []byte) ([]byte, error) {
	return hpke.Seal(pub.k, v3KDF, v3AEAD, v3Info, plaintext)
}

// OpenV3 decrypts a blob produced by SealV3.
func OpenV3(priv V3PrivateKey, blob []byte) ([]byte, error) {
	if len(blob) < V3Overhead {
		return nil, fmt.Errorf("v3 ciphertext truncated (%d bytes, need at least %d)", len(blob), V3Overhead)
	}
	pt, err := hpke.Open(priv.k, v3KDF, v3AEAD, v3Info, blob)
	if err != nil {
		return nil, errors.New("decryption failed")
	}
	return pt, nil
}

// --- envisible.pub ---

// v3PubFile is the on-disk shape of a v3 envisible.pub. It shares the JSON
// shape of the v2 KMS descriptor; no provider means the key is local.
type v3PubFile struct {
	Version   int    `json:"version"`
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"public_key"`
}

// IsV3PublicKeyFile reports whether data is a JSON key descriptor with
// version 3. It does not validate the rest.
func IsV3PublicKeyFile(data []byte) bool {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	var head struct {
		Version int `json:"version"`
	}
	return json.Unmarshal(trimmed, &head) == nil && head.Version == 3
}

// ParseV3PublicKeyFile parses a v3 envisible.pub.
func ParseV3PublicKeyFile(data []byte) (V3PublicKey, error) {
	var f v3PubFile
	if err := json.Unmarshal(bytes.TrimSpace(data), &f); err != nil {
		return V3PublicKey{}, fmt.Errorf("v3 public key file: %w", err)
	}
	if f.Version != 3 {
		return V3PublicKey{}, fmt.Errorf("v3 public key file: version is %d", f.Version)
	}
	if f.Algorithm != V3Algorithm {
		return V3PublicKey{}, fmt.Errorf("v3 public key file: unsupported algorithm %q (want %q)", f.Algorithm, V3Algorithm)
	}
	raw, err := base64.StdEncoding.DecodeString(f.PublicKey)
	if err != nil {
		return V3PublicKey{}, fmt.Errorf("v3 public key file: public_key: %w", err)
	}
	return ParseV3PublicKey(raw)
}

// EncodeV3PublicKeyFile renders pub as a v3 envisible.pub.
func EncodeV3PublicKeyFile(pub V3PublicKey) []byte {
	body, err := json.MarshalIndent(v3PubFile{
		Version:   3,
		Algorithm: V3Algorithm,
		PublicKey: base64.StdEncoding.EncodeToString(pub.Bytes()),
	}, "", "  ")
	if err != nil {
		panic(err) // a struct of strings and an int always marshals
	}
	return append(body, '\n')
}

// --- envisible.key / ENVISIBLE_KEY ---

// EncodeV3PrivateKey renders a v3 private key as one key-file line.
func EncodeV3PrivateKey(k V3PrivateKey) (string, error) {
	seed, err := k.Seed()
	if err != nil {
		return "", err
	}
	return V3KeyPrefix + base64.StdEncoding.EncodeToString(seed), nil
}

// PrivateKeys is everything a key file or ENVISIBLE_KEY holds: at most one key
// per format version.
type PrivateKeys struct {
	V1 *[32]byte
	V3 *V3PrivateKey
}

var keyVersionPrefix = regexp.MustCompile(`^v\d+:`)

// ParsePrivateKeys reads a key file or ENVISIBLE_KEY: one key per line, each
// naming its own format. A bare base64 line is a v1 key, exactly as every key
// file written so far; a "v3:" line is a v3 key. Blank lines and surrounding
// whitespace are ignored.
//
// Errors name a line number and a format, never key material.
func ParsePrivateKeys(text string) (PrivateKeys, error) {
	var keys PrivateKeys
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		n := i + 1
		// Base64 has no ':', so a line with more colons than its own prefix
		// is two keys run together: typically `cat old.key new.key` where
		// the first file had no trailing newline.
		if colons, allowed := strings.Count(line, ":"), boolToInt(keyVersionPrefix.MatchString(line)); colons > allowed {
			return PrivateKeys{}, fmt.Errorf("line %d holds more than one key; put each key on its own line", n)
		}
		switch {
		case strings.HasPrefix(line, V3KeyPrefix):
			if keys.V3 != nil {
				return PrivateKeys{}, fmt.Errorf("line %d: a second v3 key (only one key per format version is supported)", n)
			}
			seed, err := base64.StdEncoding.DecodeString(line[len(V3KeyPrefix):])
			if err != nil {
				return PrivateKeys{}, fmt.Errorf("line %d: v3 key is not valid base64", n)
			}
			k, err := ParseV3PrivateKey(seed)
			if err != nil {
				return PrivateKeys{}, fmt.Errorf("line %d: %w", n, err)
			}
			keys.V3 = &k
		case keyVersionPrefix.MatchString(line):
			return PrivateKeys{}, fmt.Errorf("line %d: unsupported key version %s", n, line[:strings.Index(line, ":")+1])
		default:
			if keys.V1 != nil {
				return PrivateKeys{}, fmt.Errorf("line %d: a second v1 key (only one key per format version is supported)", n)
			}
			k, err := DecodeKey(line)
			if err != nil {
				return PrivateKeys{}, fmt.Errorf("line %d: v1 key: %w", n, err)
			}
			keys.V1 = &k
		}
	}
	if keys.V1 == nil && keys.V3 == nil {
		return PrivateKeys{}, errors.New("no key found")
	}
	return keys, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
