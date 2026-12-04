package crypto

import (
	"bytes"
	"strings"
	"testing"
)

func TestV3RoundTrip(t *testing.T) {
	pub, priv, err := GenerateV3Keypair()
	if err != nil {
		t.Fatal(err)
	}
	for _, pt := range []string{"", "x", "hunter2", "multi\nline\x00nul", strings.Repeat("é", 32<<10)} {
		blob, err := SealV3(pub, []byte(pt))
		if err != nil {
			t.Fatalf("SealV3(%d bytes): %v", len(pt), err)
		}
		if want := V3Overhead + len(pt); len(blob) != want {
			t.Errorf("blob for %d-byte plaintext is %d bytes, want %d", len(pt), len(blob), want)
		}
		got, err := OpenV3(priv, blob)
		if err != nil {
			t.Fatalf("OpenV3(%d bytes): %v", len(pt), err)
		}
		if string(got) != pt {
			t.Errorf("round trip of %d bytes returned %d different bytes", len(pt), len(got))
		}
	}
}

// Encryption is randomized: the same plaintext never produces the same blob.
func TestV3SealIsRandomized(t *testing.T) {
	pub, _, err := GenerateV3Keypair()
	if err != nil {
		t.Fatal(err)
	}
	a, _ := SealV3(pub, []byte("same"))
	b, _ := SealV3(pub, []byte("same"))
	if bytes.Equal(a, b) {
		t.Error("two seals of the same plaintext were identical")
	}
}

func TestV3SizesMatchTheWireFormat(t *testing.T) {
	pub, priv, err := GenerateV3Keypair()
	if err != nil {
		t.Fatal(err)
	}
	if n := len(pub.Bytes()); n != V3PublicKeySize {
		t.Errorf("public key is %d bytes, want %d", n, V3PublicKeySize)
	}
	seed, err := priv.Seed()
	if err != nil {
		t.Fatal(err)
	}
	if len(seed) != V3PrivateKeySize {
		t.Errorf("private key seed is %d bytes, want %d", len(seed), V3PrivateKeySize)
	}
}

// Tampering anywhere, truncation, and the wrong key are all errors, never a
// wrong plaintext.
func TestV3OpenRejectsTamperingAndWrongKeys(t *testing.T) {
	pub, priv, err := GenerateV3Keypair()
	if err != nil {
		t.Fatal(err)
	}
	_, other, err := GenerateV3Keypair()
	if err != nil {
		t.Fatal(err)
	}
	blob, err := SealV3(pub, []byte("hunter2"))
	if err != nil {
		t.Fatal(err)
	}

	flip := func(i int) []byte {
		b := bytes.Clone(blob)
		b[i] ^= 0x01
		return b
	}
	cases := map[string]struct {
		key  V3PrivateKey
		blob []byte
	}{
		"bit flip in enc":        {priv, flip(0)},
		"bit flip at enc end":    {priv, flip(V3EncSize - 1)},
		"bit flip in ciphertext": {priv, flip(V3EncSize)},
		"bit flip in tag":        {priv, flip(len(blob) - 1)},
		"truncated tag":          {priv, blob[:len(blob)-1]},
		"enc only":               {priv, blob[:V3EncSize]},
		"empty":                  {priv, nil},
		"wrong key":              {other, blob},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if pt, err := OpenV3(c.key, c.blob); err == nil {
				t.Errorf("OpenV3 succeeded with %q", pt)
			}
		})
	}
}

func TestV3PrivateKeySeedRoundTrip(t *testing.T) {
	pub, priv, err := GenerateV3Keypair()
	if err != nil {
		t.Fatal(err)
	}
	seed, err := priv.Seed()
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseV3PrivateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again.PublicKey().Bytes(), pub.Bytes()) {
		t.Error("a private key rebuilt from its seed has a different public key")
	}
	if _, err := ParseV3PrivateKey(seed[:31]); err == nil {
		t.Error("ParseV3PrivateKey accepted a 31-byte seed")
	}
}

func TestV3PublicKeyFileRoundTrip(t *testing.T) {
	pub, _, err := GenerateV3Keypair()
	if err != nil {
		t.Fatal(err)
	}
	file := EncodeV3PublicKeyFile(pub)
	if !IsV3PublicKeyFile(file) {
		t.Fatalf("IsV3PublicKeyFile rejected its own output: %s", file)
	}
	got, err := ParseV3PublicKeyFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), pub.Bytes()) {
		t.Error("public key changed across encode/parse")
	}

	for name, data := range map[string]string{
		"v1 base64":       EncodeKey([32]byte{}),
		"v2 descriptor":   `{"version":2,"provider":"gcp"}`,
		"not json":        `{"version":3`,
		"wrong algorithm": `{"version":3,"algorithm":"MLKEM1024-P384","public_key":""}`,
		"short key":       `{"version":3,"algorithm":"MLKEM768-X25519","public_key":"AAAA"}`,
	} {
		if name == "v1 base64" || name == "v2 descriptor" {
			if IsV3PublicKeyFile([]byte(data)) {
				t.Errorf("%s: IsV3PublicKeyFile = true", name)
			}
			continue
		}
		if _, err := ParseV3PublicKeyFile([]byte(data)); err == nil {
			t.Errorf("%s: ParseV3PublicKeyFile accepted it", name)
		}
	}
}

func TestParsePrivateKeys(t *testing.T) {
	_, v3priv, err := GenerateV3Keypair()
	if err != nil {
		t.Fatal(err)
	}
	v3line, err := EncodeV3PrivateKey(v3priv)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(v3line, "v3:") || len(v3line) != len("v3:")+44 {
		t.Fatalf("v3 key line = %d chars, want v3: + 44", len(v3line))
	}
	_, v1priv, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	v1line := EncodeKey(v1priv)

	t.Run("bare line is v1, as today", func(t *testing.T) {
		keys, err := ParsePrivateKeys(v1line + "\n")
		if err != nil {
			t.Fatal(err)
		}
		if keys.V1 == nil || *keys.V1 != v1priv || keys.V3 != nil {
			t.Errorf("got %+v", keys)
		}
	})
	t.Run("v3 line", func(t *testing.T) {
		keys, err := ParsePrivateKeys(v3line)
		if err != nil {
			t.Fatal(err)
		}
		if keys.V1 != nil || keys.V3 == nil {
			t.Fatalf("got %+v", keys)
		}
		if !bytes.Equal(keys.V3.PublicKey().Bytes(), v3priv.PublicKey().Bytes()) {
			t.Error("parsed a different v3 key")
		}
	})
	t.Run("both, either order, blank lines and CRLF ignored", func(t *testing.T) {
		for _, text := range []string{
			v1line + "\n" + v3line + "\n",
			"\n" + v3line + "\r\n\r\n  " + v1line + "  \n",
		} {
			keys, err := ParsePrivateKeys(text)
			if err != nil {
				t.Fatal(err)
			}
			if keys.V1 == nil || keys.V3 == nil {
				t.Errorf("got %+v", keys)
			}
		}
	})

	secret := v1line[:10]
	for name, text := range map[string]string{
		"empty":                   "  \n\n",
		"two v1 keys":             v1line + "\n" + v1line,
		"two v3 keys":             v3line + "\n" + v3line,
		"unknown version":         "v9:" + v1line,
		"bad v1 base64":           secret + "!!!",
		"short v3 seed":           "v3:" + EncodeKey([32]byte{})[:40],
		"v1 then v3 run together": v1line + v3line,
		"v3 then v3 run together": v3line + v3line,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParsePrivateKeys(text)
			if err == nil {
				t.Fatal("accepted")
			}
			if strings.Contains(name, "run together") && !strings.Contains(err.Error(), "more than one key") {
				t.Errorf("error %q should say the line holds more than one key", err)
			}
			if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), v3line[3:13]) {
				t.Errorf("error leaks key material: %v", err)
			}
		})
	}
}
