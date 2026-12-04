package crypto

import (
	"bytes"
	stdcrypto "crypto"
	"crypto/mlkem"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"strings"
	"testing"
)

// A local ML-KEM key is a crypto.Decapsulator, so it stands in for the KMS.
func newV4Key(t *testing.T) *mlkem.DecapsulationKey768 {
	t.Helper()
	k, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestV4RoundTrip(t *testing.T) {
	k := newV4Key(t)
	for _, pt := range []string{"", "x", "hunter2", "multi\nline\x00nul", strings.Repeat("é", 32<<10)} {
		blob, err := SealV4(k.EncapsulationKey(), []byte(pt))
		if err != nil {
			t.Fatalf("SealV4(%d bytes): %v", len(pt), err)
		}
		if want := V4Overhead + len(pt); len(blob) != want {
			t.Errorf("blob for %d-byte plaintext is %d bytes, want %d", len(pt), len(blob), want)
		}
		got, err := OpenV4(k, blob)
		if err != nil {
			t.Fatalf("OpenV4(%d bytes): %v", len(pt), err)
		}
		if string(got) != pt {
			t.Errorf("round trip of %d bytes returned %d different bytes", len(pt), len(got))
		}
	}
}

func TestV4SizesMatchTheWireFormat(t *testing.T) {
	if V4EncSize != 1088 || V4Overhead != 1104 || V4PublicKeySize != 1184 {
		t.Errorf("sizes = enc %d, overhead %d, public key %d; want 1088, 1104, 1184", V4EncSize, V4Overhead, V4PublicKeySize)
	}
}

func TestV4SealIsRandomized(t *testing.T) {
	k := newV4Key(t)
	a, _ := SealV4(k.EncapsulationKey(), []byte("same"))
	b, _ := SealV4(k.EncapsulationKey(), []byte("same"))
	if bytes.Equal(a, b) {
		t.Error("two seals of the same plaintext were identical")
	}
}

// ML-KEM's implicit rejection means a bad ciphertext decapsulates to garbage
// rather than an error; the AEAD must catch every case.
func TestV4OpenRejectsTamperingAndWrongKeys(t *testing.T) {
	k, other := newV4Key(t), newV4Key(t)
	blob, err := SealV4(k.EncapsulationKey(), []byte("hunter2"))
	if err != nil {
		t.Fatal(err)
	}
	flip := func(i int) []byte {
		b := bytes.Clone(blob)
		b[i] ^= 0x01
		return b
	}
	cases := map[string]struct {
		key  stdcrypto.Decapsulator
		blob []byte
	}{
		"bit flip in enc":        {k, flip(0)},
		"bit flip at enc end":    {k, flip(V4EncSize - 1)},
		"bit flip in ciphertext": {k, flip(V4EncSize)},
		"bit flip in tag":        {k, flip(len(blob) - 1)},
		"truncated tag":          {k, blob[:len(blob)-1]},
		"enc only":               {k, blob[:V4EncSize]},
		"empty":                  {k, nil},
		"wrong key":              {other, blob},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if pt, err := OpenV4(c.key, c.blob); err == nil {
				t.Errorf("OpenV4 succeeded with %q", pt)
			}
		})
	}
}

// failingKMS is a decapsulator whose remote call fails.
type failingKMS struct{ pub *mlkem.EncapsulationKey768 }

func (f failingKMS) Encapsulator() stdcrypto.Encapsulator { return f.pub }
func (f failingKMS) Decapsulate([]byte) ([]byte, error) {
	return nil, &DecapsulateError{Err: errors.New("kms: AccessDeniedException")}
}

func TestV4OpenReportsAKMSFailure(t *testing.T) {
	k := newV4Key(t)
	blob, _ := SealV4(k.EncapsulationKey(), []byte("x"))
	_, err := OpenV4(failingKMS{k.EncapsulationKey()}, blob)
	if err == nil || !strings.Contains(err.Error(), "AccessDenied") {
		t.Errorf("err = %v, want the KMS error", err)
	}
}

func TestParseV4PublicKeySPKI(t *testing.T) {
	k := newV4Key(t)
	raw := k.EncapsulationKey().Bytes()
	spki := func(oid asn1.ObjectIdentifier, key []byte) []byte {
		der, err := asn1.Marshal(struct {
			Algorithm pkix.AlgorithmIdentifier
			PublicKey asn1.BitString
		}{pkix.AlgorithmIdentifier{Algorithm: oid}, asn1.BitString{Bytes: key, BitLength: 8 * len(key)}})
		if err != nil {
			t.Fatal(err)
		}
		return der
	}

	got, err := ParseV4PublicKeySPKI(spki(oidMLKEM768, raw))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), raw) {
		t.Error("SPKI round trip changed the key")
	}

	for name, der := range map[string][]byte{
		"ML-KEM-1024 OID": spki(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}, raw),
		"short key":       spki(oidMLKEM768, raw[:100]),
		"trailing data":   append(spki(oidMLKEM768, raw), 0),
		"not DER":         []byte("nope"),
	} {
		if _, err := ParseV4PublicKeySPKI(der); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
