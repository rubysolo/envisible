package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

var ciphertextMarkerRE = regexp.MustCompile(`ENC\[v\d+:[^\]]*\]`)

// writeMockEditor writes a $EDITOR stand-in that applies a sed expression to
// the temp file it is given, on both BSD and GNU sed.
func writeMockEditor(t *testing.T, dir, sedExpr string) string {
	t.Helper()
	path := filepath.Join(dir, "mock-editor.sh")
	script := "#!/bin/sh\nsed -i '' '" + sedExpr + "' \"$1\" 2>/dev/null || sed -i '" + sedExpr + "' \"$1\"\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// Editing one value must leave every other marker's ciphertext byte-identical.
// Re-encrypting them produces a diff in which every secret appears to change,
// and once a newer format exists it would silently convert the whole file to
// it — the migration ADR 0002 rules out.
func TestEditKeepsCiphertextOfUnchangedValues(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	mustRun(t, "keygen")

	const conf = "app.env"
	if err := os.WriteFile(conf, []byte("A=ENC[alpha]\nB=ENC[bravo]\nC=ENC[charlie]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustRun(t, "encrypt", "-i", conf)

	before, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	beforeMarkers := ciphertextMarkerRE.FindAllString(string(before), -1)
	if len(beforeMarkers) != 3 {
		t.Fatalf("setup: want 3 ciphertext markers, got %d in %q", len(beforeMarkers), before)
	}

	t.Setenv("EDITOR", writeMockEditor(t, dir, "s/bravo/delta/"))
	mustRun(t, "edit", conf)

	after, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	afterMarkers := ciphertextMarkerRE.FindAllString(string(after), -1)
	if len(afterMarkers) != 3 {
		t.Fatalf("want 3 ciphertext markers after edit, got %d in %q", len(afterMarkers), after)
	}
	if afterMarkers[0] != beforeMarkers[0] {
		t.Errorf("A was not edited but its ciphertext changed")
	}
	if afterMarkers[2] != beforeMarkers[2] {
		t.Errorf("C was not edited but its ciphertext changed")
	}
	if afterMarkers[1] == beforeMarkers[1] {
		t.Errorf("B was edited but kept its old ciphertext")
	}

	got, _, err := runRoot(t, "decrypt", conf)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if want := "A=ENC[alpha]\nB=ENC[delta]\nC=ENC[charlie]\n"; got != want {
		t.Errorf("decrypted = %q, want %q", got, want)
	}
}

// An edit session that changes nothing writes back the identical file.
func TestEditWithNoChangesLeavesFileByteIdentical(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	mustRun(t, "keygen")

	const conf = "config.yaml"
	if err := os.WriteFile(conf, []byte("db:\n  password: ENC[hunter2]\n  token: ENC[a\\]b]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustRun(t, "encrypt", "-i", conf)
	before, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}

	// A sed expression that matches nothing: the editor opens and saves.
	t.Setenv("EDITOR", writeMockEditor(t, dir, "s/^nomatch$//"))
	mustRun(t, "edit", conf)

	after, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Errorf("no-op edit rewrote the file.\nbefore: %q\nafter:  %q", before, after)
	}
}
