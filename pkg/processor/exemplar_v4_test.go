package processor

import (
	"context"
	"crypto/mlkem"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/rubysolo/envisible/pkg/crypto"
)

// The v4 exemplar, written by the first v4 encoder. Same rule as the others:
// a failing test here means the wire format changed; fix the code, never the
// exemplar. exemplar_v4.key holds the ML-KEM-768 seed that stands in for the
// KMS key, so the test decapsulates locally.
const exemplarV4Plaintext = "v4 exemplar: nul=\x00 utf8=héllo-日本語 bracket=a]b[c\nsecond line"

func exemplarV4Decryptor(t *testing.T) KEMDecryptor {
	t.Helper()
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(readExemplarFile(t, "exemplar_v4.key"))))
	if err != nil {
		t.Fatalf("exemplar_v4.key: %v", err)
	}
	k, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		t.Fatalf("exemplar_v4.key: %v", err)
	}
	return KEMDecryptor{PublicKey: k.EncapsulationKey(), KMS: &localKEM{k: k}}
}

func TestExemplarV4Decrypts(t *testing.T) {
	content := readExemplarFile(t, "exemplar_v4.env")
	ctx := context.Background()

	markers, defects := Scan(content)
	if len(defects) != 0 || len(markers) != 1 {
		t.Fatalf("exemplar_v4.env: markers %d defects %+v", len(markers), defects)
	}
	m := markers[0]
	lineStart, line := exemplarLine(t, content, "EXEMPLAR_V4")
	if wantStart, wantEnd := lineStart+len("EXEMPLAR_V4="), lineStart+len(line); m.Start != wantStart || m.End != wantEnd {
		t.Errorf("marker span = [%d:%d), want [%d:%d)", m.Start, m.End, wantStart, wantEnd)
	}
	if !m.Encrypted || !strings.HasPrefix(m.Raw, "v4:") {
		t.Fatalf("marker is not a v4 ciphertext: %.10q", m.Raw)
	}

	// The layout, independent of any key: the 1,088-byte ML-KEM-768
	// ciphertext, then the plaintext sealed with a 16-byte tag.
	blob, err := base64.StdEncoding.DecodeString(m.Raw[3:])
	if err != nil {
		t.Fatalf("payload is not standard base64: %v", err)
	}
	if want := crypto.V4EncSize + len(exemplarV4Plaintext) + 16; len(blob) != want {
		t.Errorf("decoded blob is %d bytes, want %d", len(blob), want)
	}
	if err := StructureCheck(m.Raw, 256); err != nil {
		t.Errorf("StructureCheck: %v", err)
	}

	dec := exemplarV4Decryptor(t)
	got, err := dec.DecryptMarker(ctx, m.Raw)
	if err != nil {
		t.Fatalf("DecryptMarker: %v", err)
	}
	if string(got) != exemplarV4Plaintext {
		t.Errorf("plaintext = %q, want %q", got, exemplarV4Plaintext)
	}
	out, err := DecryptContent(ctx, content, dec, false)
	if err != nil {
		t.Fatalf("DecryptContent: %v", err)
	}
	if want := strings.Replace(string(content), line, "EXEMPLAR_V4="+exemplarV4Plaintext, 1); string(out) != want {
		t.Errorf("stripped output mismatch.\ngot:  %q\nwant: %q", out, want)
	}
}

// Every exemplar through one composite: each marker reaches its own key.
func TestExemplarV4BesideTheOthers(t *testing.T) {
	ctx := context.Background()
	all := append(append(append([]byte{}, readExemplarFile(t, "exemplars.env")...), readExemplarFile(t, "exemplar_v3.env")...), readExemplarFile(t, "exemplar_v4.env")...)
	dec := exemplarDecryptor(t)
	dec.Decryptors = append(dec.Decryptors, HPKEDecryptor{PrivateKey: exemplarV3Key(t)}, exemplarV4Decryptor(t))
	out, err := DecryptContent(ctx, all, dec, false)
	if err != nil {
		t.Fatalf("all four exemplars through one composite: %v", err)
	}
	for _, want := range []string{exemplarV1Plaintext, exemplarV2Plaintext, exemplarV3Plaintext, exemplarV4Plaintext} {
		if !strings.Contains(string(out), want) {
			t.Errorf("composite output is missing %.12q", want)
		}
	}
}
