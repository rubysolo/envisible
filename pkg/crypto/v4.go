package crypto

import (
	stdcrypto "crypto"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
)

// The v4 format is the KMS-backed post-quantum format: HPKE (RFC 9180) with
// pure ML-KEM-768, whose private key never leaves the cloud KMS. As with v3,
// the suite is fixed by the version prefix and nothing is read from the
// ciphertext.
//
//	KEM   ML-KEM-768 (HPKE KEM ID 0x0041)
//	KDF   HKDF-SHA256
//	AEAD  ChaCha20-Poly1305
//	info  "envisible v4"
//
// A sealed v4 blob is enc || ciphertext, exactly as hpke.Seal returns it. It
// is pure ML-KEM, not the X-Wing hybrid of v3, because neither AWS nor Google
// Cloud KMS can run a hybrid that Go's crypto/hpke can drive: AWS has no
// X25519, and Google's X-Wing keys decapsulate as one opaque KEM.
var (
	v4KEM  = hpke.MLKEM768()
	v4KDF  = hpke.HKDFSHA256()
	v4AEAD = hpke.ChaCha20Poly1305()
	v4Info = []byte("envisible v4")
)

const (
	// V4EncSize is the ML-KEM-768 ciphertext at the front of every v4 blob.
	V4EncSize = mlkem.CiphertextSize768
	// V4Overhead is what v4 adds to a plaintext: the encapsulated key plus
	// the 16-byte AEAD tag. It is also the smallest valid blob.
	V4Overhead = V4EncSize + 16
	// V4PublicKeySize is the raw FIPS 203 ML-KEM-768 encapsulation key.
	V4PublicKeySize = mlkem.EncapsulationKeySize768
	// V4Algorithm names the suite in envisible.pub.
	V4Algorithm = "ML-KEM-768"
)

// ParseV4PublicKey decodes a raw FIPS 203 ML-KEM-768 encapsulation key.
func ParseV4PublicKey(b []byte) (*mlkem.EncapsulationKey768, error) {
	if len(b) != V4PublicKeySize {
		return nil, fmt.Errorf("ML-KEM-768 public key is %d bytes, want %d", len(b), V4PublicKeySize)
	}
	k, err := mlkem.NewEncapsulationKey768(b)
	if err != nil {
		return nil, fmt.Errorf("ML-KEM-768 public key: %w", err)
	}
	return k, nil
}

// oidMLKEM768 is id-alg-ml-kem-768 (NIST CSOR, FIPS 203).
var oidMLKEM768 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}

// ParseV4PublicKeySPKI decodes an ML-KEM-768 key in DER SubjectPublicKeyInfo
// form, as AWS KMS returns it. crypto/x509 does not parse ML-KEM keys yet.
func ParseV4PublicKeySPKI(der []byte) (*mlkem.EncapsulationKey768, error) {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(der, &spki)
	if err != nil {
		return nil, fmt.Errorf("ML-KEM-768 public key: parse SubjectPublicKeyInfo: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("ML-KEM-768 public key: trailing data after SubjectPublicKeyInfo")
	}
	if !spki.Algorithm.Algorithm.Equal(oidMLKEM768) {
		return nil, fmt.Errorf("public key algorithm is %v, want ML-KEM-768 (%v)", spki.Algorithm.Algorithm, oidMLKEM768)
	}
	if len(spki.Algorithm.Parameters.FullBytes) != 0 {
		return nil, errors.New("ML-KEM-768 public key: algorithm parameters must be absent")
	}
	if spki.PublicKey.BitLength%8 != 0 {
		return nil, errors.New("ML-KEM-768 public key: bit string is not whole bytes")
	}
	return ParseV4PublicKey(spki.PublicKey.Bytes)
}

// SealV4 encrypts plaintext to pub. It needs only the public key: no KMS call.
func SealV4(pub *mlkem.EncapsulationKey768, plaintext []byte) ([]byte, error) {
	pk, err := hpke.NewMLKEMPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return hpke.Seal(pk, v4KDF, v4AEAD, v4Info, plaintext)
}

// OpenV4 decrypts a blob produced by SealV4. dec performs the ML-KEM
// decapsulation, normally a KMS call; its Encapsulator must be the
// *mlkem.EncapsulationKey768 the blob was sealed to.
//
// ML-KEM rejects a bad ciphertext implicitly: decapsulation returns a
// pseudo-random secret rather than an error, so tampering, truncation inside
// enc and the wrong key all surface here as an AEAD failure.
func OpenV4(dec stdcrypto.Decapsulator, blob []byte) ([]byte, error) {
	if len(blob) < V4Overhead {
		return nil, fmt.Errorf("v4 ciphertext truncated (%d bytes, need at least %d)", len(blob), V4Overhead)
	}
	sk, err := hpke.NewMLKEMPrivateKey(dec)
	if err != nil {
		return nil, err
	}
	if sk.KEM().ID() != v4KEM.ID() {
		return nil, fmt.Errorf("v4 key is KEM %#04x, want ML-KEM-768", sk.KEM().ID())
	}
	pt, err := hpke.Open(sk, v4KDF, v4AEAD, v4Info, blob)
	if err != nil {
		var kmsErr *DecapsulateError
		if errors.As(err, &kmsErr) {
			return nil, kmsErr.Err
		}
		return nil, errors.New("decryption failed")
	}
	return pt, nil
}

// DecapsulateError wraps a failure of the decapsulator itself (a KMS call
// that errored), so OpenV4 reports it instead of a generic "decryption
// failed": a permission or network error is worth seeing.
type DecapsulateError struct{ Err error }

func (e *DecapsulateError) Error() string { return e.Err.Error() }
func (e *DecapsulateError) Unwrap() error { return e.Err }
