package processor

import (
	"context"
	"strings"
	"testing"

	"github.com/rubysolo/envisible/pkg/crypto"
)

// newerFormatEncryptor stands in for a format newer than the one the file was
// written in (v3 over v1, say). It records every plaintext it is asked to
// encrypt, so a test can prove an unchanged value never reached it.
type newerFormatEncryptor struct{ seen []string }

func (e *newerFormatEncryptor) EncryptValue(plaintext []byte) (string, error) {
	e.seen = append(e.seen, string(plaintext))
	return "v9:" + strings.ToUpper(string(plaintext)), nil
}

func TestEditRoundTripNeverReencryptsUnchangedValues(t *testing.T) {
	pub, priv, err := crypto.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	dec := NaclDecryptor{PrivateKey: priv}

	// A v1 file, plus one plaintext marker nobody has encrypted yet.
	v1File, err := EncryptContent([]byte("A=ENC[alpha]\nB=ENC[bravo]\nC=ENC[charlie]\n"), NaclEncryptor{PublicKey: pub})
	if err != nil {
		t.Fatal(err)
	}
	original := append(v1File, []byte("D=ENC[delta]\n")...)
	v1Markers := ciphertextInners(original)

	editable, originals, defects, err := DecryptForEdit(ctx, original, dec)
	if err != nil || len(defects) != 0 {
		t.Fatalf("DecryptForEdit: err=%v defects=%v", err, defects)
	}
	if want := "A=ENC[alpha]\nB=ENC[bravo]\nC=ENC[charlie]\nD=ENC[delta]\n"; string(editable) != want {
		t.Fatalf("editable = %q, want %q", editable, want)
	}

	// The user changes B, moves C above A, and copies A's value into a new key.
	edited := []byte("C=ENC[charlie]\nA=ENC[alpha]\nB=ENC[bravo-2]\nD=ENC[delta]\nE=ENC[alpha]\n")
	enc := &newerFormatEncryptor{}
	out, defects, err := EncryptAfterEdit(edited, enc, originals)
	if err != nil || len(defects) != 0 {
		t.Fatalf("EncryptAfterEdit: err=%v defects=%v", err, defects)
	}

	// Only the changed value and the never-encrypted one reach the encryptor.
	if got, want := strings.Join(enc.seen, ","), "bravo-2,delta"; got != want {
		t.Errorf("encrypted %q, want only %q", got, want)
	}

	want := "C=ENC[" + v1Markers[2] + "]\n" +
		"A=ENC[" + v1Markers[0] + "]\n" +
		"B=ENC[v9:BRAVO-2]\n" +
		"D=ENC[v9:DELTA]\n" +
		"E=ENC[" + v1Markers[0] + "]\n"
	if string(out) != want {
		t.Errorf("written back:\n%s\nwant:\n%s", out, want)
	}
}

// A marker the decryptor cannot open (ErrSkip) is not in the editable buffer
// as plaintext, so it must come through untouched and never be recorded.
func TestDecryptForEditLeavesUnopenableMarkersAlone(t *testing.T) {
	_, priv, err := crypto.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("K=ENC[v2:AAAA]\n")
	editable, originals, _, err := DecryptForEdit(context.Background(), content, NaclDecryptor{PrivateKey: priv})
	if err != nil {
		t.Fatalf("DecryptForEdit: %v", err)
	}
	if string(editable) != string(content) {
		t.Errorf("editable = %q, want it unchanged", editable)
	}
	if len(originals) != 0 {
		t.Errorf("originals = %v, want empty", originals)
	}
}

func ciphertextInners(content []byte) []string {
	markers, _ := Scan(content)
	var inners []string
	for _, m := range markers {
		if m.Encrypted {
			inners = append(inners, m.Raw)
		}
	}
	return inners
}
