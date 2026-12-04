package cmd

import (
	"os"
	"strings"
	"testing"

	envcrypto "github.com/rubysolo/envisible/pkg/crypto"
)

func TestKeygenDefaultsToV3(t *testing.T) {
	t.Chdir(t.TempDir())
	mustRun(t, "keygen")

	pub := readFile(t, "envisible.pub")
	if !envcrypto.IsV3PublicKeyFile(pub) {
		t.Fatalf("envisible.pub is not a v3 key file: %.80q", pub)
	}
	if _, err := envcrypto.ParseV3PublicKeyFile(pub); err != nil {
		t.Fatalf("envisible.pub: %v", err)
	}
	key := strings.TrimSpace(string(readFile(t, "envisible.key")))
	keys, err := envcrypto.ParsePrivateKeys(key)
	if err != nil || keys.V3 == nil || keys.V1 != nil {
		t.Fatalf("envisible.key: keys=%+v err=%v", keys, err)
	}

	if err := os.WriteFile("app.env", []byte("A=ENC[alpha]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustRun(t, "encrypt", "-i", "app.env")
	if got := string(readFile(t, "app.env")); !strings.HasPrefix(got, "A=ENC[v3:") {
		t.Fatalf("encrypt wrote %.40q, want a v3 marker", got)
	}
	mustRun(t, "check", "--verify", "app.env")
	if out, _, err := runRoot(t, "decrypt", "--strip", "app.env"); err != nil || out != "A=alpha\n" {
		t.Errorf("decrypt = %q, %v", out, err)
	}
}

func TestKeygenFormatV1WritesTheLegacyKeypair(t *testing.T) {
	t.Chdir(t.TempDir())
	mustRun(t, "keygen", "--format", "v1")

	if _, err := envcrypto.DecodeKey(string(readFile(t, "envisible.pub"))); err != nil {
		t.Fatalf("envisible.pub is not a v1 key: %v", err)
	}
	if err := os.WriteFile("app.env", []byte("A=ENC[alpha]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustRun(t, "encrypt", "-i", "app.env")
	if got := string(readFile(t, "app.env")); !strings.HasPrefix(got, "A=ENC[v1:") {
		t.Fatalf("encrypt wrote %.40q, want a v1 marker", got)
	}
}

func TestKeygenRejectsAnUnknownFormatBeforeWritingAnything(t *testing.T) {
	t.Chdir(t.TempDir())
	_, _, err := runRoot(t, "keygen", "--format", "v2")
	if err == nil || !strings.Contains(err.Error(), "v3") {
		t.Fatalf("err = %v, want an unknown-format error naming v3", err)
	}
	if paths := existingPaths([]string{"envisible.pub", "envisible.key"}); len(paths) != 0 {
		t.Errorf("a rejected keygen left %v behind", paths)
	}
}

// v1Andv3Project builds a project mid-rotation: a v3 envisible.pub, a file with
// one v1 and one v3 marker, and both private keys, returned as the two lines a
// key file or ENVISIBLE_KEY would hold.
func v1Andv3Project(t *testing.T) (v1line, v3line string) {
	t.Helper()
	t.Chdir(t.TempDir())

	v1pub, v1priv, err := envcrypto.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	mustRun(t, "keygen")
	v3line = strings.TrimSpace(string(readFile(t, "envisible.key")))
	v1line = envcrypto.EncodeKey(v1priv)

	content := "OLD=ENC[" + sealV1(t, v1pub, "from-v1") + "]\n" +
		"NEW=ENC[" + sealToPubFile(t, readFile(t, "envisible.pub"), "from-v3") + "]\n"
	if err := os.WriteFile(".env", []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return v1line, v3line
}

func TestMixedV1AndV3FileDecryptsWithATwoLineKeyFile(t *testing.T) {
	v1line, v3line := v1Andv3Project(t)
	if err := os.WriteFile("envisible.key", []byte(v1line+"\n"+v3line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, err := runRoot(t, "decrypt", "--strip", ".env")
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if out != "OLD=from-v1\nNEW=from-v3\n" {
		t.Errorf("decrypt = %q", out)
	}
	mustRun(t, "check", "--verify", ".env")
}

func TestMixedV1AndV3FileDecryptsWithATwoLineEnvisibleKey(t *testing.T) {
	v1line, v3line := v1Andv3Project(t)
	if err := os.Remove("envisible.key"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ENVISIBLE_KEY", v3line+"\n"+v1line)
	out, _, err := runRoot(t, "decrypt", "--strip", ".env")
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if out != "OLD=from-v1\nNEW=from-v3\n" {
		t.Errorf("decrypt = %q", out)
	}
}

// With only the v3 key, the v1 marker is reported, not silently skipped or
// decrypted with the wrong key.
func TestV1MarkerWithOnlyAV3KeyIsReported(t *testing.T) {
	_, _ = v1Andv3Project(t)
	if _, _, err := runRoot(t, "check", "--verify", ".env"); err == nil {
		t.Error("check --verify passed a v1 marker with no v1 key")
	}
}

func TestKeyFileErrorsNameTheLineNotTheKey(t *testing.T) {
	v1line, _ := v1Andv3Project(t)
	if err := os.WriteFile("envisible.key", []byte(v1line+"\n"+v1line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := runRoot(t, "decrypt", ".env")
	if err == nil {
		t.Fatal("decrypt accepted two v1 keys")
	}
	if !strings.Contains(err.Error(), "line 2") {
		t.Errorf("error %q does not name the line", err)
	}
	if strings.Contains(err.Error(), v1line[:12]) {
		t.Errorf("error leaks key material: %q", err)
	}
}

func TestSetWritesV3WithOnlyTheV3PublicKey(t *testing.T) {
	t.Chdir(t.TempDir())
	mustRun(t, "keygen")
	key := readFile(t, "envisible.key")
	if err := os.Remove("envisible.key"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runRootWithStdin(t, "s3cret", "set", ".env", "API_KEY", "-"); err != nil {
		t.Fatalf("set with only envisible.pub: %v", err)
	}
	if got := string(readFile(t, ".env")); !strings.HasPrefix(got, "API_KEY=ENC[v3:") {
		t.Fatalf(".env = %.40q, want a v3 marker", got)
	}
	if err := os.WriteFile("envisible.key", key, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, _, err := runRoot(t, "decrypt", "--strip", ".env"); err != nil || out != "API_KEY=s3cret\n" {
		t.Errorf("decrypt = %q, %v", out, err)
	}
}

func TestKMSRotateRefusesALocalV3Key(t *testing.T) {
	t.Chdir(t.TempDir())
	mustRun(t, "keygen")
	_, _, err := runRoot(t, "kms", "rotate", "--to", "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/2")
	if err == nil || !strings.Contains(err.Error(), "local v3 key") {
		t.Errorf("err = %v, want the local-v3 refusal", err)
	}
}

// A well-formed marker that no loaded key can open must never reach the child
// as its value: `run` refuses before starting it, naming the marker and what
// is missing.
func TestRunRefusesAMarkerNoLoadedKeyCanOpen(t *testing.T) {
	v1line, _ := v1Andv3Project(t)
	if err := os.WriteFile("envisible.key", []byte(v1line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename("envisible.pub", "v3.pub"); err != nil {
		t.Fatal(err)
	}
	stdout, _, err := runRoot(t, "run", "--", "sh", "-c", "echo started NEW=$NEW")
	if err == nil {
		t.Fatalf("run started the child with an undecryptable value: %q", stdout)
	}
	if strings.Contains(stdout, "started") {
		t.Errorf("the child ran: %q", stdout)
	}
	for _, want := range []string{".env:2:", "v3 marker", "no v3 key"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

// decrypt is for looking at a file, so it carries on: the marker stays as it
// is and stderr says why.
func TestDecryptWarnsAboutAMarkerNoLoadedKeyCanOpen(t *testing.T) {
	v1line, _ := v1Andv3Project(t)
	if err := os.WriteFile("envisible.key", []byte(v1line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err := runRoot(t, "decrypt", "--strip", ".env")
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !strings.HasPrefix(stdout, "OLD=from-v1\nNEW=ENC[v3:") {
		t.Errorf("stdout = %.60q", stdout)
	}
	if !strings.Contains(stderr, ".env:2:5: v3 marker left encrypted: no v3 key is loaded") {
		t.Errorf("stderr = %q, want a warning naming the marker", stderr)
	}

	// git's textconv runs on every diff; it stays quiet, as it already does
	// when there is no key at all.
	_, stderr, err = runRoot(t, "decrypt", "--textconv", ".env")
	if err != nil || stderr != "" {
		t.Errorf("textconv: err=%v stderr=%q, want silence", err, stderr)
	}
}
