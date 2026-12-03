package processor

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/rubysolo/envisible/pkg/crypto"
)

func v3Pair(t *testing.T) (HPKEEncryptor, HPKEDecryptor) {
	t.Helper()
	pub, priv, err := crypto.GenerateV3Keypair()
	if err != nil {
		t.Fatal(err)
	}
	return HPKEEncryptor{PublicKey: pub}, HPKEDecryptor{PrivateKey: priv}
}

func TestV3ContentRoundTrip(t *testing.T) {
	enc, dec := v3Pair(t)
	ctx := context.Background()
	value := "a]b[c\\d\ne]f\x00日本"
	original := []byte("secret: ENC[" + escapeMarkerValue(value) + "]\nplain: 1\n")

	encrypted, err := EncryptContent(original, enc)
	if err != nil {
		t.Fatal(err)
	}
	markers, defects := Scan(encrypted)
	if len(defects) != 0 || len(markers) != 1 || !strings.HasPrefix(markers[0].Raw, "v3:") {
		t.Fatalf("encrypted file: markers %+v defects %+v", markers, defects)
	}
	if err := StructureCheck(markers[0].Raw, 256); err != nil {
		t.Errorf("StructureCheck: %v", err)
	}
	out, err := DecryptContent(ctx, encrypted, dec, false)
	if err != nil {
		t.Fatal(err)
	}
	if want := "secret: " + value + "\nplain: 1\n"; string(out) != want {
		t.Errorf("got %q, want %q", out, want)
	}
}

// v1 and v3 markers in one file each reach their own key, with no trial
// decryption: each decryptor skips the other's prefix.
func TestV3MixedWithV1(t *testing.T) {
	v1pub, v1priv, err := crypto.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	enc3, dec3 := v3Pair(t)
	ctx := context.Background()

	v1part, err := EncryptContent([]byte("OLD=ENC[old]\n"), NaclEncryptor{PublicKey: v1pub})
	if err != nil {
		t.Fatal(err)
	}
	v3part, err := EncryptContent([]byte("NEW=ENC[new]\n"), enc3)
	if err != nil {
		t.Fatal(err)
	}
	file := append(v1part, v3part...)

	both := CompositeDecryptor{Decryptors: []Decryptor{NaclDecryptor{PrivateKey: v1priv}, dec3}}
	out, err := DecryptContent(ctx, file, both, false)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "OLD=old\nNEW=new\n" {
		t.Errorf("got %q", out)
	}

	if _, err := dec3.DecryptMarker(ctx, "v1:AAAA"); !errors.Is(err, ErrSkip) {
		t.Errorf("v3 decryptor on a v1 marker: err = %v, want ErrSkip", err)
	}
	if _, err := (NaclDecryptor{PrivateKey: v1priv}).DecryptMarker(ctx, "v3:AAAA"); !errors.Is(err, ErrSkip) {
		t.Errorf("v1 decryptor on a v3 marker: err = %v, want ErrSkip", err)
	}
}

func TestV3StructureCheckAndDecryptRejectDamage(t *testing.T) {
	enc, dec := v3Pair(t)
	inner, err := enc.EncryptValue([]byte("hunter2"))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"bad base64": "v3:!!!!",
		"truncated":  inner[:len(inner)-16],
		"too short":  "v3:" + strings.Repeat("A", 4*((crypto.V3Overhead-1)/3)),
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			if name != "truncated" {
				if err := StructureCheck(bad, 256); err == nil {
					t.Error("StructureCheck accepted it")
				}
			}
			if _, err := dec.DecryptMarker(context.Background(), bad); err == nil || errors.Is(err, ErrSkip) {
				t.Errorf("DecryptMarker: err = %v, want a decryption error", err)
			}
		})
	}
}
