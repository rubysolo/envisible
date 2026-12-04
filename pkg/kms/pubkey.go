package kms

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/rubysolo/envisible/pkg/crypto"
)

// pubkeyFile is the on-disk JSON shape for KMS-backed public keys: v2 (RSA,
// PEM public key) and v4 (ML-KEM-768, base64 of the raw FIPS 203 key). A v4
// descriptor may carry the project's previous v2 descriptor, so v2 values
// keep decrypting after a project moves to v4.
type pubkeyFile struct {
	Version   int         `json:"version"`
	Provider  string      `json:"provider"`
	Resource  string      `json:"resource"`
	Algorithm string      `json:"algorithm"`
	PublicKey string      `json:"public_key"`
	Previous  *pubkeyFile `json:"previous,omitempty"`
}

// LoadPublicKey reads the file at path and returns either KMS metadata (v2 or
// v4) or a legacy v1 NaCl public key. Exactly one of the two non-error returns
// is non-nil:
//
//	(info, nil, nil) — v2 or v4 KMS-backed (envisible.pub is a JSON descriptor)
//	(nil, &key, nil) — v1 NaCl  (envisible.pub is base64 of a 32-byte key)
//
// The format is detected from the first non-whitespace byte: '{' selects JSON,
// anything else falls through to the legacy base64 decoder. This keeps existing
// v1 projects working unchanged.
func LoadPublicKey(path string) (*PublicKeyInfo, *[32]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read public key: %w", err)
	}

	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		info, err := ParseDescriptor(trimmed)
		if err != nil {
			return nil, nil, err
		}
		return info, nil, nil
	}

	key, err := crypto.DecodeKey(string(trimmed))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decode public key: %w", err)
	}
	return nil, &key, nil
}

// WritePublicKey serializes info as a v2 or v4 JSON descriptor and writes it
// to path.
func WritePublicKey(path string, info *PublicKeyInfo) error {
	body, err := EncodeDescriptor(info)
	if err != nil {
		return err
	}
	return os.WriteFile(path, body, 0644)
}

// EncodeDescriptor renders info as the envisible.pub JSON descriptor.
func EncodeDescriptor(info *PublicKeyInfo) ([]byte, error) {
	f, err := descriptorFile(info)
	if err != nil {
		return nil, err
	}
	body, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(body, '\n'), nil
}

func descriptorFile(info *PublicKeyInfo) (*pubkeyFile, error) {
	f := &pubkeyFile{
		Provider:  string(info.Kind),
		Resource:  info.Resource,
		Algorithm: string(info.Alg),
	}
	switch info.Alg {
	case MLKEM768:
		if info.KEMKey == nil {
			return nil, errors.New("kms: ML-KEM-768 descriptor has no public key")
		}
		f.Version = 4
		f.PublicKey = base64.StdEncoding.EncodeToString(info.KEMKey.Bytes())
		if info.Previous != nil {
			if info.Previous.Version() != 2 || info.Previous.Previous != nil {
				return nil, errors.New("kms: only a v2 descriptor can be kept as previous")
			}
			prev, err := descriptorFile(info.Previous)
			if err != nil {
				return nil, err
			}
			f.Previous = prev
		}
	default:
		if info.Previous != nil {
			return nil, errors.New("kms: only a v4 descriptor can keep a previous key")
		}
		if err := ValidateAlgorithm(info.Alg, info.PubKey); err != nil {
			return nil, err
		}
		pemStr, err := encodeRSAPublicKeyPEM(info.PubKey)
		if err != nil {
			return nil, err
		}
		f.Version = 2
		f.PublicKey = pemStr
	}
	return f, nil
}

// ParseDescriptor parses a v2 or v4 envisible.pub JSON descriptor.
func ParseDescriptor(data []byte) (*PublicKeyInfo, error) {
	var f pubkeyFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("kms: parse public key JSON: %w", err)
	}
	return parseDescriptorFile(&f, true)
}

func parseDescriptorFile(f *pubkeyFile, top bool) (*PublicKeyInfo, error) {
	switch f.Version {
	case 2:
		if f.Previous != nil {
			return nil, errors.New("kms: a v2 public key file cannot have 'previous'")
		}
		return parseV2PublicKey(f)
	case 4:
		if !top {
			return nil, errors.New("kms: 'previous' must be a v2 descriptor")
		}
		return parseV4PublicKey(f)
	default:
		if !top {
			return nil, fmt.Errorf("kms: 'previous' must be a v2 descriptor, not version %d", f.Version)
		}
		return nil, fmt.Errorf("kms: unsupported public key file version %d", f.Version)
	}
}

func parseV4PublicKey(f *pubkeyFile) (*PublicKeyInfo, error) {
	kind, err := parseProviderKind(f.Provider)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(f.Resource) == "" {
		return nil, errors.New("kms: public key file is missing 'resource'")
	}
	if Algorithm(f.Algorithm) != MLKEM768 {
		return nil, fmt.Errorf("kms: unsupported algorithm %q for a version 4 key (want %q)", f.Algorithm, MLKEM768)
	}
	raw, err := base64.StdEncoding.DecodeString(f.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("kms: public_key: %w", err)
	}
	pub, err := crypto.ParseV4PublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("kms: %w", err)
	}
	info := &PublicKeyInfo{Kind: kind, Resource: f.Resource, Alg: MLKEM768, KEMKey: pub}
	if f.Previous != nil {
		prev, err := parseDescriptorFile(f.Previous, false)
		if err != nil {
			return nil, err
		}
		info.Previous = prev
	}
	return info, nil
}

func parseV2PublicKey(f *pubkeyFile) (*PublicKeyInfo, error) {
	kind, err := parseProviderKind(f.Provider)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(f.Resource) == "" {
		return nil, errors.New("kms: public key file is missing 'resource'")
	}
	pub, err := ParseRSAPublicKeyPEM(f.PublicKey)
	if err != nil {
		return nil, err
	}
	alg := Algorithm(f.Algorithm)
	if err := ValidateAlgorithm(alg, pub); err != nil {
		return nil, err
	}
	return &PublicKeyInfo{
		Kind:     kind,
		Resource: f.Resource,
		Alg:      alg,
		PubKey:   pub,
	}, nil
}

func parseProviderKind(s string) (ProviderKind, error) {
	switch ProviderKind(s) {
	case GCP, AWS, Azure:
		return ProviderKind(s), nil
	default:
		return "", fmt.Errorf("kms: unknown provider %q", s)
	}
}

// ParseRSAPublicKeyPEM parses a PEM-encoded PKIX public key, asserting it is RSA.
// Provider packages use this when bootstrapping a public key fetched from a KMS
// that hands back PEM (e.g. GCP).
func ParseRSAPublicKeyPEM(pemStr string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("kms: failed to decode PEM public key")
	}
	return ParseRSAPublicKeyDER(block.Bytes)
}

// ParseRSAPublicKeyDER parses a DER-encoded PKIX public key, asserting it is RSA.
// Used for KMS backends that hand back raw DER (e.g. AWS KMS).
func ParseRSAPublicKeyDER(der []byte) (*rsa.PublicKey, error) {
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("kms: parse PKIX public key: %w", err)
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("kms: public key is not RSA (got %T)", pub)
	}
	return rsaPub, nil
}

func encodeRSAPublicKeyPEM(pub *rsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("kms: marshal PKIX public key: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: der,
	})), nil
}
