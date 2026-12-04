package processor

import (
	"context"
	"crypto/mlkem"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/rubysolo/envisible/pkg/crypto"
)

// localKEM stands in for a KMS decapsulator.
type localKEM struct {
	k     *mlkem.DecapsulationKey768
	calls int
}

func (l *localKEM) Decapsulate(_ context.Context, ct []byte) ([]byte, error) {
	l.calls++
	return l.k.Decapsulate(ct)
}

func v4Pair(t *testing.T) (KEMEncryptor, KEMDecryptor, *localKEM) {
	t.Helper()
	k, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	kms := &localKEM{k: k}
	return KEMEncryptor{PublicKey: k.EncapsulationKey()}, KEMDecryptor{PublicKey: k.EncapsulationKey(), KMS: kms}, kms
}

func TestV4ContentRoundTrip(t *testing.T) {
	enc, dec, kms := v4Pair(t)
	value := "a]b[c\\d\ne]f\x00日本"
	original := []byte("secret: ENC[" + escapeMarkerValue(value) + "]\nplain: 1\n")

	encrypted, err := EncryptContent(original, enc)
	if err != nil {
		t.Fatal(err)
	}
	markers, defects := Scan(encrypted)
	if len(defects) != 0 || len(markers) != 1 || !strings.HasPrefix(markers[0].Raw, "v4:") {
		t.Fatalf("encrypted file: markers %+v defects %+v", markers, defects)
	}
	if err := StructureCheck(markers[0].Raw, 256); err != nil {
		t.Errorf("StructureCheck: %v", err)
	}
	out, err := DecryptContent(context.Background(), encrypted, dec, false)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "secret: "+value+"\nplain: 1\n" {
		t.Errorf("round trip = %q", out)
	}
	if kms.calls != 1 {
		t.Errorf("KMS calls = %d, want 1", kms.calls)
	}
}

func TestV4StructureCheck(t *testing.T) {
	short := "v4:" + base64.StdEncoding.EncodeToString(make([]byte, crypto.V4Overhead-1))
	if err := StructureCheck(short, 256); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Errorf("short v4: %v", err)
	}
	if err := StructureCheck("v4:!!", 256); err == nil {
		t.Error("bad base64 accepted")
	}
	ok := "v4:" + base64.StdEncoding.EncodeToString(make([]byte, crypto.V4Overhead))
	if err := StructureCheck(ok, 256); err != nil {
		t.Errorf("minimal v4: %v", err)
	}
}

// The v4 decryptor skips other versions without a KMS call, and the other
// decryptors skip v4, so a mixed file routes by prefix alone.
func TestV4RoutingByPrefix(t *testing.T) {
	_, dec, kms := v4Pair(t)
	for _, inner := range []string{"v1:AAAA", "v2:AAAA", "v3:AAAA"} {
		if _, err := dec.DecryptMarker(context.Background(), inner); !errors.Is(err, ErrSkip) {
			t.Errorf("%s: err = %v, want ErrSkip", inner, err)
		}
	}
	if kms.calls != 0 {
		t.Errorf("skipping made %d KMS calls", kms.calls)
	}
	_, v3dec := v3Pair(t)
	if _, err := v3dec.DecryptMarker(context.Background(), "v4:AAAA"); !errors.Is(err, ErrSkip) {
		t.Errorf("v3 decryptor on a v4 marker: %v", err)
	}
	if !Handles(dec, "v4") || Handles(dec, "v3") || !Handles(CompositeDecryptor{Decryptors: []Decryptor{v3dec, dec}}, "v4") {
		t.Error("Handles does not report v4 support correctly")
	}
}
