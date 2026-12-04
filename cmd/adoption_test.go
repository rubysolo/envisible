package cmd

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"

	envcrypto "github.com/rubysolo/envisible/pkg/crypto"
)

// v1OnlyProject builds a project as every release before v3 left it: a v1
// keypair and a .env with one v1 value. It returns the key file's bytes.
func v1OnlyProject(t *testing.T) []byte {
	t.Helper()
	t.Chdir(t.TempDir())
	mustRun(t, "keygen", "--format", "v1")
	writeFile(t, ".env", "OLD=ENC[from-v1]\n", 0o644)
	mustRun(t, "encrypt", "-i", ".env")
	return readFile(t, "envisible.key")
}

// The whole adoption path from plan 12: add a v3 key, rotate one secret with
// `set`, and run a file that now holds both formats.
func TestKeygenAddThenSetThenRunWithAMixedFile(t *testing.T) {
	oldKey := v1OnlyProject(t)
	oldEnv := readFile(t, ".env")

	mustRun(t, "keygen", "--add")

	key := readFile(t, "envisible.key")
	if !strings.HasPrefix(string(key), string(oldKey)) {
		t.Fatalf("the v1 key line was rewritten:\nbefore %q\nafter  %q", oldKey, key)
	}
	keys, err := envcrypto.ParsePrivateKeys(string(key))
	if err != nil || keys.V1 == nil || keys.V3 == nil {
		t.Fatalf("envisible.key after --add: keys=%+v err=%v", keys, err)
	}
	if info, err := os.Stat("envisible.key"); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("envisible.key mode = %v, %v; want 0600", info.Mode().Perm(), err)
	}
	if !envcrypto.IsV3PublicKeyFile(readFile(t, "envisible.pub")) {
		t.Fatal("envisible.pub is not v3 after --add")
	}
	if got := readFile(t, ".env"); string(got) != string(oldEnv) {
		t.Error("--add changed ciphertext in .env")
	}

	if err, _, _ := runSet(t, "rotated", ".env", "NEW", "-"); err != nil {
		t.Fatalf("set: %v", err)
	}
	env := string(readFile(t, ".env"))
	if !strings.HasPrefix(env, string(oldEnv)) || !strings.Contains(env, "NEW=ENC[v3:") {
		t.Fatalf(".env after set = %.120q", env)
	}

	stdout, _, err := runRoot(t, "run", "--", "sh", "-c", `printf '%s %s' "$OLD" "$NEW"`)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if stdout != "from-v1 rotated" {
		t.Errorf("run saw %q", stdout)
	}
}

// A key file without a trailing newline still gets the new key on its own line.
func TestKeygenAddPutsTheKeyOnItsOwnLine(t *testing.T) {
	oldKey := strings.TrimSpace(string(v1OnlyProject(t)))
	writeFile(t, "envisible.key", oldKey, 0o600)

	mustRun(t, "keygen", "--add")
	lines := strings.Split(strings.TrimSuffix(string(readFile(t, "envisible.key")), "\n"), "\n")
	if len(lines) != 2 || lines[0] != oldKey || !strings.HasPrefix(lines[1], "v3:") {
		t.Errorf("key file lines = %d, first kept = %v", len(lines), len(lines) > 0 && lines[0] == oldKey)
	}
}

func TestKeygenAddPrintKeyPrintsOnlyTheNewLine(t *testing.T) {
	oldKey := v1OnlyProject(t)
	withKeygenStdoutTTY(t, false)

	out, err := runKeygen(t, "--add", "--print-key")
	if err != nil {
		t.Fatalf("keygen --add --print-key: %v", err)
	}
	if strings.Count(out, "\n") != 1 || !strings.HasPrefix(out, "v3:") {
		t.Fatalf("stdout = %d lines, want just the v3 line", strings.Count(out, "\n"))
	}
	if got := readFile(t, "envisible.key"); string(got) != string(oldKey) {
		t.Error("--print-key touched envisible.key")
	}

	// The printed line next to the v1 key opens both formats.
	t.Setenv("ENVISIBLE_KEY", string(oldKey)+out)
	if err := os.Remove("envisible.key"); err != nil {
		t.Fatal(err)
	}
	if err, _, _ := runSet(t, "rotated", ".env", "NEW", "-"); err != nil {
		t.Fatalf("set: %v", err)
	}
	if out, _, err := runRoot(t, "decrypt", "--strip", ".env"); err != nil || out != "OLD=from-v1\nNEW=rotated\n" {
		t.Errorf("decrypt = %q, %v", out, err)
	}
}

// Every refusal leaves both key files exactly as they were.
func TestKeygenAddRefusals(t *testing.T) {
	cases := map[string]struct {
		setup func(t *testing.T)
		args  []string
		want  string
	}{
		"already v3": {
			setup: func(t *testing.T) { t.Chdir(t.TempDir()); mustRun(t, "keygen") },
			want:  "already a v3 public key",
		},
		"KMS descriptor": {
			setup: func(t *testing.T) {
				v1OnlyProject(t)
				writeFile(t, "envisible.pub", `{"version":2,"provider":"gcp"}`, 0o644)
			},
			want: "KMS key descriptor",
		},
		"no public key": {
			setup: func(t *testing.T) { t.Chdir(t.TempDir()) },
			want:  "envisible keygen",
		},
		"no key file": {
			setup: func(t *testing.T) { v1OnlyProject(t); os.Remove("envisible.key") },
			want:  "--add --print-key",
		},
		"key file already has a v3 key": {
			setup: func(t *testing.T) {
				key := v1OnlyProject(t)
				_, priv, _ := envcrypto.GenerateV3Keypair()
				line, _ := envcrypto.EncodeV3PrivateKey(priv)
				writeFile(t, "envisible.key", string(key)+line+"\n", 0o600)
			},
			want: "already holds a v3 key",
		},
		"key file does not parse": {
			setup: func(t *testing.T) { v1OnlyProject(t); writeFile(t, "envisible.key", "not a key\n", 0o600) },
			want:  "line 1",
		},
		"ENVISIBLE_KEY is set": {
			setup: func(t *testing.T) {
				key := v1OnlyProject(t)
				t.Setenv("ENVISIBLE_KEY", string(key))
			},
			want: "ENVISIBLE_KEY is set",
		},
		"--format v1": {
			setup: func(t *testing.T) { v1OnlyProject(t) },
			args:  []string{"--format", "v1"},
			want:  "only adds a v3 key",
		},
		"--force": {
			setup: func(t *testing.T) { v1OnlyProject(t) },
			args:  []string{"--force"},
			want:  "--force does not apply",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			c.setup(t)
			before := snapshotKeys()
			_, _, err := runRoot(t, append([]string{"keygen", "--add"}, c.args...)...)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want it to contain %q", err, c.want)
			}
			if after := snapshotKeys(); after != before {
				t.Errorf("a refused --add changed the key files:\nbefore %q\nafter  %q", before, after)
			}
		})
	}
}

func snapshotKeys() string {
	pub, _ := os.ReadFile("envisible.pub")
	key, _ := os.ReadFile("envisible.key")
	return string(pub) + "\x00" + string(key)
}

// check --min-version needs no key: it reads the prefix only.
func TestCheckMinVersionReportsOlderMarkers(t *testing.T) {
	v1Andv3Project(t)
	if err := os.Remove("envisible.key"); err != nil {
		t.Fatal(err)
	}

	_, stderr, err := runRoot(t, "check", "--min-version", "v3", ".env")
	if err == nil || !strings.Contains(err.Error(), "1 markers older than v3") {
		t.Fatalf("err = %v, want one marker older than v3", err)
	}
	want := ".env:1:5: v1 marker (minimum is v3): rotate this credential, then write it with `envisible set`"
	if !strings.Contains(stderr, want) {
		t.Errorf("stderr does not contain %q:\n%s", want, stderr)
	}
	if strings.Contains(strings.ToLower(stderr+err.Error()), "re-encrypt") {
		t.Error("--min-version output suggests re-encrypting")
	}

	// A lower minimum passes the same file, and so does a v3-only file.
	mustRun(t, "check", "--min-version", "v1", ".env")
	lines := strings.Split(string(readFile(t, ".env")), "\n")
	writeFile(t, ".env", lines[1]+"\n", 0o644)
	mustRun(t, "check", "--min-version", "v3", ".env")
}

func TestCheckMinVersionReportsV2Markers(t *testing.T) {
	t.Chdir(t.TempDir())
	// A structurally valid v2 marker: check without --verify never opens it.
	blob := make([]byte, 512)
	writeFile(t, "app.env", "K=ENC[v2:"+base64.StdEncoding.EncodeToString(blob)+"]\n", 0o644)
	_, stderr, err := runRoot(t, "check", "--min-version", "v3", "app.env")
	if err == nil || !strings.Contains(stderr, "app.env:1:3: v2 marker (minimum is v3)") {
		t.Fatalf("err = %v, stderr:\n%s", err, stderr)
	}
}

func TestCheckMinVersionRejectsAnUnknownVersion(t *testing.T) {
	t.Chdir(t.TempDir())
	writeFile(t, "app.env", "K=1\n", 0o644)
	for _, v := range []string{"3", "v5", "v0", "latest"} {
		if _, _, err := runRoot(t, "check", "--min-version", v, "app.env"); err == nil || !strings.Contains(err.Error(), "use v1, v2, v3 or v4") {
			t.Errorf("--min-version %s: err = %v", v, err)
		}
	}
}
