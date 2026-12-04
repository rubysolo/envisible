package processor

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/rubysolo/envisible/pkg/crypto"
)

// The v3 exemplar lives in its own file so the v1/v2 exemplar tests, which
// pin exactly two markers, stay untouched. Same rule: a failing test here
// means the wire format changed; fix the code, never the exemplar.
const exemplarV3Plaintext = "v3 exemplar: nul=\x00 utf8=héllo-日本語 bracket=a]b[c\nsecond line"

func exemplarV3Key(t *testing.T) crypto.V3PrivateKey {
	t.Helper()
	keys, err := crypto.ParsePrivateKeys(string(readExemplarFile(t, "exemplar_v3.key")))
	if err != nil || keys.V3 == nil || keys.V1 != nil {
		t.Fatalf("exemplar_v3.key: keys=%+v err=%v", keys, err)
	}
	return *keys.V3
}

func TestExemplarV3Decrypts(t *testing.T) {
	content := readExemplarFile(t, "exemplar_v3.env")
	ctx := context.Background()

	markers, defects := Scan(content)
	if len(defects) != 0 || len(markers) != 1 {
		t.Fatalf("exemplar_v3.env: markers %d defects %+v", len(markers), defects)
	}
	m := markers[0]
	lineStart, line := exemplarLine(t, content, "EXEMPLAR_V3")
	if wantStart, wantEnd := lineStart+len("EXEMPLAR_V3="), lineStart+len(line); m.Start != wantStart || m.End != wantEnd {
		t.Errorf("marker span = [%d:%d), want [%d:%d)", m.Start, m.End, wantStart, wantEnd)
	}
	if !m.Encrypted || !strings.HasPrefix(m.Raw, "v3:") {
		t.Fatalf("marker is not a v3 ciphertext: %.10q", m.Raw)
	}

	// The layout, independent of any key: the 1,120-byte encapsulated key,
	// then the plaintext sealed with a 16-byte tag.
	blob, err := base64.StdEncoding.DecodeString(m.Raw[3:])
	if err != nil {
		t.Fatalf("payload is not standard base64: %v", err)
	}
	if want := crypto.V3EncSize + len(exemplarV3Plaintext) + 16; len(blob) != want {
		t.Errorf("decoded blob is %d bytes, want %d", len(blob), want)
	}
	if err := StructureCheck(m.Raw, 256); err != nil {
		t.Errorf("StructureCheck: %v", err)
	}

	got, err := HPKEDecryptor{PrivateKey: exemplarV3Key(t)}.DecryptMarker(ctx, m.Raw)
	if err != nil {
		t.Fatalf("DecryptMarker: %v", err)
	}
	if string(got) != exemplarV3Plaintext {
		t.Errorf("plaintext = %q, want %q", got, exemplarV3Plaintext)
	}

	// And through the content path, the way decrypt and run see it.
	out, err := DecryptContent(ctx, content, HPKEDecryptor{PrivateKey: exemplarV3Key(t)}, false)
	if err != nil {
		t.Fatalf("DecryptContent: %v", err)
	}
	if want := strings.Replace(string(content), line, "EXEMPLAR_V3="+exemplarV3Plaintext, 1); string(out) != want {
		t.Errorf("stripped output mismatch.\ngot:  %q\nwant: %q", out, want)
	}
}

// The v3 key opens only the v3 exemplar, and the older keys skip it, so a
// mixed project's composite decryptor routes every marker to its own key.
func TestExemplarV3NeedsItsOwnKey(t *testing.T) {
	ctx := context.Background()
	v3 := readExemplarFile(t, "exemplar_v3.env")
	older := readExemplarFile(t, "exemplars.env")
	naclPriv, _ := exemplarKeys(t)
	v3dec := HPKEDecryptor{PrivateKey: exemplarV3Key(t)}

	if out, err := DecryptContent(ctx, older, v3dec, false); err != nil {
		t.Errorf("v3 key over the v1/v2 exemplars: %v", err)
	} else if string(out) != string(older) {
		t.Error("the v3 key changed the v1/v2 exemplars; it must skip them")
	}
	if out, err := DecryptContent(ctx, v3, NaclDecryptor{PrivateKey: naclPriv}, false); err != nil {
		t.Errorf("v1 key over the v3 exemplar: %v", err)
	} else if string(out) != string(v3) {
		t.Error("the v1 key changed the v3 exemplar; it must skip it")
	}

	both := append(append([]byte{}, older...), v3...)
	dec := exemplarDecryptor(t)
	dec.Decryptors = append(dec.Decryptors, v3dec)
	out, err := DecryptContent(ctx, both, dec, false)
	if err != nil {
		t.Fatalf("all three exemplars through one composite: %v", err)
	}
	for _, want := range []string{exemplarV1Plaintext, exemplarV2Plaintext, exemplarV3Plaintext} {
		if !strings.Contains(string(out), want) {
			t.Errorf("composite output is missing %.12q", want)
		}
	}
}
