package cmd

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rubysolo/envisible/pkg/crypto"
	kmspkg "github.com/rubysolo/envisible/pkg/kms"
	"github.com/rubysolo/envisible/pkg/ui"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// resetRoot points the root command's stdout at out and restores every flag to
// its default. It deliberately leaves stderr alone: cobra's stderr falls back to
// os.Stderr, the same place ui.* writes, so a test can never mistake one stream
// for the other. Use runRoot (or captureStdStreams) to read stderr.
func resetRoot(out io.Writer) {
	if out == nil {
		out = io.Discard
	}
	rootCmd.SetOut(out)
	rootCmd.SetErr(nil)
	rootCmd.SetArgs(nil)
	// Every flag on every command goes back to its default, so a flag added
	// later is covered without anyone remembering to list it here. All of them
	// are scalar today; a slice-valued flag would need its own reset, since Set
	// appends (TestResetRootRestoresEveryFlag fails if one appears).
	visitEveryFlag(rootCmd, func(_ *cobra.Command, f *pflag.Flag) {
		_ = f.Value.Set(f.DefValue)
		f.Changed = false
	})
	// Not flag-backed. Normally recomputed by PersistentPreRunE, but tests that
	// call loadDecryptor directly would otherwise see whatever the last command
	// left.
	privKeyMaterial = ""
}

// visitEveryFlag calls fn for every local and persistent flag of c and of each
// command below it. A persistent flag is visited once per command that has
// merged it in; fn must tolerate that.
func visitEveryFlag(c *cobra.Command, fn func(*cobra.Command, *pflag.Flag)) {
	for _, fs := range []*pflag.FlagSet{c.Flags(), c.PersistentFlags()} {
		fs.VisitAll(func(f *pflag.Flag) { fn(c, f) })
	}
	for _, sub := range c.Commands() {
		visitEveryFlag(sub, fn)
	}
}

// TestResetRootRestoresEveryFlag guards resetRoot itself. Cobra keeps a flag's
// value on the command object between Execute calls, so a flag resetRoot misses
// leaks into whichever test runs next: `check --verify` used to turn every
// later `check` in the process into a verifying one.
func TestResetRootRestoresEveryFlag(t *testing.T) {
	t.Cleanup(func() { resetRoot(nil) })

	// The lazily added --help flags exist only once a command has executed.
	visitEveryFlag(rootCmd, func(c *cobra.Command, _ *pflag.Flag) { c.InitDefaultHelpFlag() })

	seen := map[string]bool{}
	visitEveryFlag(rootCmd, func(c *cobra.Command, f *pflag.Flag) {
		var nonDefault string
		switch f.Value.Type() {
		case "bool":
			nonDefault = "true"
		case "string":
			nonDefault = "not-the-default"
		default:
			// A slice flag's Set appends, so resetRoot's Set(DefValue) would not
			// restore it. Teach both resetRoot and this test about the new type.
			t.Fatalf("%s --%s has type %s, which resetRoot does not know how to reset", c.CommandPath(), f.Name, f.Value.Type())
		}
		if err := f.Value.Set(nonDefault); err != nil {
			t.Fatalf("set %s --%s: %v", c.CommandPath(), f.Name, err)
		}
		f.Changed = true
		seen[c.CommandPath()+" --"+f.Name] = true
	})
	// Spot-check that the walk reached persistent, subcommand and nested
	// subcommand flags, so an empty walk cannot pass for a clean one.
	for _, want := range []string{
		"envisible --key", "envisible --quiet", "envisible check --verify",
		"envisible decrypt --textconv", "envisible keygen --print-key",
		"envisible set --dry-run", "envisible kms rotate --to", "envisible kms create --vault",
	} {
		if !seen[want] {
			t.Errorf("the walk never visited %s", want)
		}
	}
	if !verify || !setDryRun || !ui.Quiet || kmsRotateTo == "" {
		t.Fatal("setting the flags did not reach the package-level variables they are bound to")
	}
	// Not flag-backed, so the walk cannot reach it: resetRoot clears it by hand.
	privKeyMaterial = "left behind by an earlier command"

	resetRoot(nil)

	visitEveryFlag(rootCmd, func(c *cobra.Command, f *pflag.Flag) {
		if got := f.Value.String(); got != f.DefValue {
			t.Errorf("%s --%s = %q after resetRoot, want its default %q", c.CommandPath(), f.Name, got, f.DefValue)
		}
		if f.Changed {
			t.Errorf("%s --%s is still marked Changed after resetRoot", c.CommandPath(), f.Name)
		}
	})
	if verify || setDryRun || ui.Quiet || kmsRotateTo != "" {
		t.Errorf("flag-bound variables survived resetRoot: verify=%v setDryRun=%v ui.Quiet=%v kmsRotateTo=%q", verify, setDryRun, ui.Quiet, kmsRotateTo)
	}
	if privKeyMaterial != "" {
		t.Errorf("privKeyMaterial survived resetRoot: %q", privKeyMaterial)
	}
}

// runRoot executes args against a freshly reset rootCmd and returns what the
// command wrote to its stdout and stderr writers separately.
func runRoot(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var out bytes.Buffer
	resetRoot(&out)
	return executeRoot(t, &out, args...)
}

// mustRun executes args against a freshly reset rootCmd and fails the test on error.
// For setup steps, whose failure would otherwise surface as a misleading later one.
func mustRun(t *testing.T, args ...string) {
	t.Helper()
	if _, _, err := runRoot(t, args...); err != nil {
		t.Fatalf("setup `envisible %s`: %v", strings.Join(args, " "), err)
	}
}

// runRootWithStdin is runRoot for the commands that read "-".
func runRootWithStdin(t *testing.T, stdin string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var out bytes.Buffer
	resetRootWithStdin(t, &out, stdin)
	return executeRoot(t, &out, args...)
}

// executeRoot runs args on an already reset rootCmd whose stdout is out. ui.*
// and cobra's stderr both write to os.Stderr rather than to a cobra writer, so
// the process streams are swapped for pipes while the command runs. Anything
// that bypasses cobra and prints straight to os.Stdout still counts as stdout.
func executeRoot(t *testing.T, out *bytes.Buffer, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	rootCmd.SetArgs(args)
	rawStdout, stderr := captureStdStreams(t, func() { err = rootCmd.Execute() })
	return out.String() + rawStdout, stderr, err
}

func TestRootHelp(t *testing.T) {
	b := bytes.NewBufferString("")
	resetRoot(b)
	rootCmd.SetArgs([]string{"--help"})
	err := rootCmd.Execute()
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	out := b.String()
	if !contains(out, "envisible") {
		t.Errorf("expected help text to contain envisible, got %s", out)
	}
}

func TestKeygen(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "envisible-test")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	t.Chdir(tmpDir)

	b := bytes.NewBufferString("")
	resetRoot(b)
	rootCmd.SetArgs([]string{"keygen"})
	err = rootCmd.Execute()
	if err != nil {
		t.Fatalf("keygen failed: %v", err)
	}

	if _, err := os.Stat("envisible.key"); os.IsNotExist(err) {
		t.Error("envisible.key not created")
	}
	if _, err := os.Stat("envisible.pub"); os.IsNotExist(err) {
		t.Error("envisible.pub not created")
	}
}

func contains(s, substr string) bool {
	return bytes.Contains([]byte(s), []byte(substr))
}

func TestEncryptDecryptV2Workflow(t *testing.T) {
	tmpDir := t.TempDir()
	t.Chdir(tmpDir)

	// Generate a local RSA key and swap GCP's registry entries to use it.
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	resource := "projects/test/locations/us/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"
	restore := withFakeKMSProvider(t, kmspkg.GCP, priv, resource)
	defer restore()

	// Bootstrap envisible.pub via `kms init` against the fake.
	resetRoot(nil)
	rootCmd.SetArgs([]string{"kms", "init", "--provider", "gcp", "--resource", resource})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("kms init: %v", err)
	}

	// Encrypt a file. No envisible.key should be needed.
	if _, err := os.Stat("envisible.key"); err == nil {
		t.Fatalf("envisible.key should not exist in v2-only project")
	}
	confFile := "config.yaml"
	os.WriteFile(confFile, []byte("password: ENC[hello-kms]\napi: ENC[long-cert-data]"), 0644)

	resetRoot(nil)
	rootCmd.SetArgs([]string{"encrypt", "-i", confFile})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	encrypted, _ := os.ReadFile(confFile)
	if !bytes.Contains(encrypted, []byte("ENC[v2:")) {
		t.Errorf("expected v2 marker, got: %s", string(encrypted))
	}
	if bytes.Contains(encrypted, []byte("hello-kms")) {
		t.Errorf("plaintext leaked into encrypted file: %s", string(encrypted))
	}

	// Decrypt to stdout via the fake unwrapper.
	b := &bytes.Buffer{}
	resetRoot(b)
	rootCmd.SetArgs([]string{"decrypt", confFile})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Contains(b.Bytes(), []byte("password: ENC[hello-kms]")) || !bytes.Contains(b.Bytes(), []byte("api: ENC[long-cert-data]")) {
		t.Errorf("decrypt output missing recovered values: %q", b.String())
	}
}

func TestEncryptDecryptWorkflow(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "envisible-workflow")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	t.Chdir(tmpDir)

	// 1. Keygen
	resetRoot(nil)
	rootCmd.SetArgs([]string{"keygen"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("keygen failed: %v", err)
	}

	// 2. Create file
	confFile := "config.yaml"
	os.WriteFile(confFile, []byte("password: ENC[hello]"), 0644)

	// 3. Encrypt
	resetRoot(nil)
	rootCmd.SetArgs([]string{"encrypt", "-i", confFile})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}

	encrypted, _ := os.ReadFile(confFile)
	if !bytes.Contains(encrypted, []byte("ENC[v3:")) {
		t.Errorf("file was not encrypted: %s", string(encrypted))
	}

	// 4. Decrypt to stdout
	b := bytes.NewBufferString("")
	resetRoot(b)
	rootCmd.SetArgs([]string{"decrypt", confFile})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}

	if !bytes.Contains(b.Bytes(), []byte("password: ENC[hello]")) {
		t.Errorf("decrypted output mismatch. Got: %q", b.String())
	}
}

func TestCheck(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "envisible-check")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	t.Chdir(tmpDir)

	confFile := "config.yaml"

	// Case 1: Unencrypted
	os.WriteFile(confFile, []byte("password: ENC[hello]"), 0644)
	resetRoot(nil)
	rootCmd.SetArgs([]string{"check", confFile})
	if err := rootCmd.Execute(); err == nil || !contains(err.Error(), "found 1 unencrypted values in config.yaml") {
		t.Errorf("expected the unencrypted value to be reported, got %v", err)
	}

	// Case 2: Has a v1: prefix but is structurally too short to be a real ciphertext.
	// Pre-step-11 this would have passed; the structure check should now flag it.
	os.WriteFile(confFile, []byte("password: ENC[v3:fake]"), 0644)
	resetRoot(nil)
	rootCmd.SetArgs([]string{"check", confFile})
	if err := rootCmd.Execute(); err == nil || !contains(err.Error(), "found 1 malformed markers in config.yaml") {
		t.Errorf("expected check to flag truncated v1: marker as malformed, got %v", err)
	}

	// Case 3: A real encrypted value — must pass the default structure check.
	resetRoot(nil)
	rootCmd.SetArgs([]string{"keygen"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("keygen: %v", err)
	}
	os.WriteFile(confFile, []byte("password: ENC[real-secret]"), 0644)
	resetRoot(nil)
	rootCmd.SetArgs([]string{"encrypt", "-i", confFile})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	resetRoot(nil)
	rootCmd.SetArgs([]string{"check", confFile})
	if err := rootCmd.Execute(); err != nil {
		t.Errorf("check should pass for a real v1 ciphertext: %v", err)
	}
}

func TestRun(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "envisible-run")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	t.Chdir(tmpDir)

	// 1. Keygen
	mustRun(t, "keygen")

	// 2. Create .env
	os.WriteFile(".env", []byte("MY_VAR=ENC[secret-value]"), 0644)

	// 3. Encrypt .env
	mustRun(t, "encrypt", "-i", ".env")

	// 4. Run 'env' and check for MY_VAR
	// Note: We use 'env' command as it's common on unix.
	b := bytes.NewBufferString("")
	resetRoot(b)
	// We need to pass -- because cobra might try to parse child flags
	rootCmd.SetArgs([]string{"run", "--", "env"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("run failed: %v", err)
	}

	if !contains(b.String(), "MY_VAR=secret-value") {
		t.Errorf("MY_VAR not found in environment. Output: %s", b.String())
	}
}

// Child-command flags must pass through without '--': flag parsing stops at
// the first positional, so e.g. `envisible run sh -c ...` works as-is.
func TestRunChildFlagsWithoutDashDash(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "envisible-run-flags")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	t.Chdir(tmpDir)

	mustRun(t, "keygen")

	b := bytes.NewBufferString("")
	resetRoot(b)
	rootCmd.SetArgs([]string{"run", "sh", "-c", "echo child-flags-ok"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("run with child flags failed: %v", err)
	}
	if !contains(b.String(), "child-flags-ok") {
		t.Errorf("expected child command output, got: %s", b.String())
	}
}

func TestGitIntegration(t *testing.T) {
	// Skips, visibly, only when git is not installed; a failing `git init` is a
	// failure.
	initGitRepo(t)

	// Test git setup
	resetRoot(nil)
	rootCmd.SetArgs([]string{"git", "setup"})
	if err := rootCmd.Execute(); err != nil {
		t.Errorf("git setup failed: %v", err)
	}

	// Test git install-hook
	resetRoot(nil)
	rootCmd.SetArgs([]string{"git", "install-hook"})
	if err := rootCmd.Execute(); err != nil {
		t.Errorf("git install-hook failed: %v", err)
	}

	if _, err := os.Stat(".git/hooks/pre-commit"); os.IsNotExist(err) {
		t.Error("pre-commit hook not installed")
	}
}

func TestEdit(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "envisible-edit")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	t.Chdir(tmpDir)

	// 1. Keygen
	mustRun(t, "keygen")

	// 2. Create file
	confFile := "config.yaml"
	os.WriteFile(confFile, []byte("password: ENC[old]"), 0644)

	// 3. Encrypt it first
	mustRun(t, "encrypt", "-i", confFile)

	// 4. Edit it using a mock editor
	// Our mock editor will just append " - edited" to the file.
	// We need to use a shell script or similar.
	// In Go test, we can use 'sed' or similar if available, or just a small go program.
	// Simplest: use 'sed -i ...' if on unix, or write a small script.

	mockEditor := filepath.Join(tmpDir, "mock-editor.sh")
	os.WriteFile(mockEditor, []byte("#!/bin/sh\nsed -i '' 's/old/new/g' \"$1\" 2>/dev/null || sed -i 's/old/new/g' \"$1\""), 0755)

	t.Setenv("EDITOR", mockEditor)

	resetRoot(nil)
	rootCmd.SetArgs([]string{"edit", confFile})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("edit failed: %v", err)
	}

	// 5. Decrypt and check
	b := bytes.NewBufferString("")
	resetRoot(b)
	rootCmd.SetArgs([]string{"decrypt", confFile})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}

	if !contains(b.String(), "password: ENC[new]") {
		t.Errorf("edit did not update content correctly: %s", b.String())
	}
}

func TestDecryptTextconv(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "envisible-textconv")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	t.Chdir(tmpDir)

	confFile := "config.yaml"
	content := "secret: ENC[v3:something]"
	os.WriteFile(confFile, []byte(content), 0644)

	// Try decrypt without keys but with --textconv
	b := bytes.NewBufferString("")
	resetRoot(b)
	rootCmd.SetArgs([]string{"decrypt", "--textconv", confFile})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("decrypt --textconv failed: %v", err)
	}

	if b.String() != content {
		t.Errorf("expected original content, got %q", b.String())
	}
}

// setupRunFixture builds a tmp dir with keys and an encrypted .env containing
// MY_VAR=ENC[secret-value], and chdirs into it for the rest of the test.
func setupRunFixture(t *testing.T) {
	t.Helper()
	t.Chdir(t.TempDir())

	resetRoot(nil)
	rootCmd.SetArgs([]string{"keygen"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("keygen: %v", err)
	}
	os.WriteFile(".env", []byte("MY_VAR=ENC[secret-value]"), 0644)
	resetRoot(nil)
	rootCmd.SetArgs([]string{"encrypt", "-i", ".env"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("encrypt: %v", err)
	}
}

// captureStdStreams swaps os.Stdout / os.Stderr for pipes, runs fn, and returns
// what was written to each. The cobra writer (rootCmd.SetOut/SetErr via
// resetRoot) is independent of these — anything written via ui.* goes through
// os.Stderr; child-process output set in runCmd goes through cobra's writer.
func captureStdStreams(t *testing.T, fn func()) (stdout, stderr string) {
	t.Helper()
	rOut, wOut, _ := os.Pipe()
	rErr, wErr, _ := os.Pipe()
	origOut, origErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = wOut, wErr

	fn()

	wOut.Close()
	wErr.Close()
	os.Stdout, os.Stderr = origOut, origErr
	outBytes, _ := io.ReadAll(rOut)
	errBytes, _ := io.ReadAll(rErr)
	return string(outBytes), string(errBytes)
}

func TestBannerGoesToStderrNotStdout(t *testing.T) {
	setupRunFixture(t)

	b := bytes.NewBufferString("")
	resetRoot(b)
	rootCmd.SetArgs([]string{"run", "--", "env"})

	var runErr error
	stdout, stderr := captureStdStreams(t, func() {
		runErr = rootCmd.Execute()
	})
	if runErr != nil {
		t.Fatalf("run failed: %v", runErr)
	}

	if contains(stdout, "Loading environment") || contains(stdout, "Starting:") {
		t.Errorf("banner text leaked onto stdout:\n%s", stdout)
	}
	if !contains(stderr, "Loading environment") || !contains(stderr, "Starting:") {
		t.Errorf("banner missing from stderr:\n%s", stderr)
	}
}

func TestQuietFlagSuppressesBanner(t *testing.T) {
	setupRunFixture(t)

	b := bytes.NewBufferString("")
	resetRoot(b)
	rootCmd.SetArgs([]string{"-q", "run", "--", "env"})

	var runErr error
	_, stderr := captureStdStreams(t, func() {
		runErr = rootCmd.Execute()
	})
	if runErr != nil {
		t.Fatalf("run failed: %v", runErr)
	}

	if contains(stderr, "Loading environment") || contains(stderr, "Starting:") {
		t.Errorf("banner text was not suppressed by --quiet:\n%s", stderr)
	}
	if !contains(b.String(), "MY_VAR=secret-value") {
		t.Errorf("env value missing from child output:\n%s", b.String())
	}
}

func TestPartialEncryptionWorkflow(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "envisible-partial")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	t.Chdir(tmpDir)

	// 1. Keygen. A v1 project: VAR1's marker is crafted below with the v1 encoder.
	mustRun(t, "keygen", "--format", "v1")

	// 2. Create a partially encrypted file
	// We'll use a fake v1: marker for VAR1, and plain for VAR2.
	// Actually, better to use a real one so we can decrypt later.

	// Encrypt just VAR1 manually first
	pubKeyData, _ := os.ReadFile("envisible.pub")
	pubKey, _ := crypto.DecodeKey(string(pubKeyData))

	val1Enc, _ := crypto.Encrypt([]byte("val1"), pubKey)
	marker1 := "ENC[v1:" + val1Enc + "]"

	os.WriteFile("mixed.env", []byte(fmt.Sprintf("VAR1=%s\nVAR2=ENC[val2]", marker1)), 0644)

	// 3. Run encrypt command
	resetRoot(nil)
	rootCmd.SetArgs([]string{"encrypt", "-i", "mixed.env"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}

	// 4. Verify content
	finalContent, _ := os.ReadFile("mixed.env")
	if !bytes.Contains(finalContent, []byte(marker1)) {
		t.Error("Pre-existing encrypted marker was modified or lost")
	}
	if !bytes.Contains(finalContent, []byte("VAR2=ENC[v1:")) {
		t.Error("New marker was not encrypted")
	}

	// 5. Decrypt and check
	b := bytes.NewBufferString("")
	resetRoot(b)
	rootCmd.SetArgs([]string{"decrypt", "mixed.env"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}

	if !contains(b.String(), "VAR1=ENC[val1]") || !contains(b.String(), "VAR2=ENC[val2]") {
		t.Errorf("decryption failed to recover both values correctly. Got: %q", b.String())
	}
}

func TestEnvisibleFileEnvVar(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "envisible-envvar")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	t.Chdir(tmpDir)

	// 1. Keygen
	mustRun(t, "keygen")

	// 2. Create custom env file (not .env)
	customEnvFile := "custom.env"
	os.WriteFile(customEnvFile, []byte("CUSTOM_VAR=ENC[custom-secret]"), 0644)

	// 3. Encrypt the custom file
	mustRun(t, "encrypt", "-i", customEnvFile)

	// 4. Set ENVISIBLE_FILE env var and run without specifying file
	t.Setenv("ENVISIBLE_FILE", customEnvFile)

	b := bytes.NewBufferString("")
	resetRoot(b)
	rootCmd.SetArgs([]string{"run", "--", "env"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("run failed: %v", err)
	}

	if !contains(b.String(), "CUSTOM_VAR=custom-secret") {
		t.Errorf("CUSTOM_VAR not found in environment when using ENVISIBLE_FILE. Output: %s", b.String())
	}
}

func TestFilePathFlagOverridesEnvVar(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "envisible-override")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	t.Chdir(tmpDir)

	// 1. Keygen
	mustRun(t, "keygen")

	// 2. Create two env files with different content
	envFromEnvVar := "from-envvar.env"
	envFromFlag := "from-flag.env"
	os.WriteFile(envFromEnvVar, []byte("SOURCE=ENC[envvar]"), 0644)
	os.WriteFile(envFromFlag, []byte("SOURCE=ENC[flag]"), 0644)

	// 3. Encrypt both files
	mustRun(t, "encrypt", "-i", envFromEnvVar)

	mustRun(t, "encrypt", "-i", envFromFlag)

	// 4. Set ENVISIBLE_FILE to one file, but use -f flag for the other
	t.Setenv("ENVISIBLE_FILE", envFromEnvVar)

	b := bytes.NewBufferString("")
	resetRoot(b)
	// Use the -f flag to override the env var
	rootCmd.SetArgs([]string{"-f", envFromFlag, "run", "--", "env"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("run failed: %v", err)
	}

	// Flag should win over env var
	if !contains(b.String(), "SOURCE=flag") {
		t.Errorf("Expected SOURCE=flag (from -f flag), got output: %s", b.String())
	}
	if contains(b.String(), "SOURCE=envvar") {
		t.Errorf("Got SOURCE=envvar (from env var) but -f flag should have overridden it")
	}
}

func TestDefaultFileUsedWhenNoArgProvided(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "envisible-default")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	t.Chdir(tmpDir)

	// 1. Keygen
	mustRun(t, "keygen")

	// 2. Create and encrypt custom.env
	customFile := "custom.env"
	os.WriteFile(customFile, []byte("VALUE=ENC[test-value]"), 0644)

	mustRun(t, "encrypt", "-i", customFile)

	// 3. Test encrypt command uses global filePath when no arg provided
	// First encrypt the custom file with -f flag, no positional arg
	os.WriteFile(customFile, []byte("NEW_VALUE=ENC[new-test]"), 0644)

	resetRoot(nil)
	rootCmd.SetArgs([]string{"-f", customFile, "encrypt", "-i"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("encrypt with -f flag failed: %v", err)
	}

	encrypted, _ := os.ReadFile(customFile)
	if !bytes.Contains(encrypted, []byte("ENC[v3:")) {
		t.Errorf("file was not encrypted when using -f flag: %s", string(encrypted))
	}

	// 4. Test decrypt command uses global filePath when no arg provided
	b := bytes.NewBufferString("")
	resetRoot(b)
	rootCmd.SetArgs([]string{"-f", customFile, "decrypt"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("decrypt with -f flag failed: %v", err)
	}

	if !contains(b.String(), "NEW_VALUE=ENC[new-test]") {
		t.Errorf("decrypted output mismatch. Got: %q", b.String())
	}

	// 5. Test check command uses global filePath when no arg provided
	resetRoot(nil)
	rootCmd.SetArgs([]string{"-f", customFile, "check"})
	if err := rootCmd.Execute(); err != nil {
		t.Errorf("check with -f flag failed: %v", err)
	}
}

func TestMissingFileErrorsWhenExplicitlySet(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "envisible-missing")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	t.Chdir(tmpDir)

	// 1. Keygen
	mustRun(t, "keygen")

	// 2. Test that missing file via -f flag produces an error for run
	resetRoot(nil)
	rootCmd.SetArgs([]string{"-f", "nonexistent.env", "run", "--", "echo", "hello"})
	err = rootCmd.Execute()
	if err == nil || !contains(err.Error(), "failed to read env file") || !contains(err.Error(), "nonexistent.env") {
		t.Errorf("expected a read error naming the file given via -f, got %v", err)
	}

	// 3. Test that missing file via ENVISIBLE_FILE env var produces an error
	t.Setenv("ENVISIBLE_FILE", "also-nonexistent.env")
	resetRoot(nil)
	rootCmd.SetArgs([]string{"run", "--", "echo", "hello"})
	err = rootCmd.Execute()
	if err == nil || !contains(err.Error(), "failed to read env file") || !contains(err.Error(), "also-nonexistent.env") {
		t.Errorf("expected a read error naming the file given via ENVISIBLE_FILE, got %v", err)
	}
}

func TestMissingDefaultFileAllowedForRun(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "envisible-missing-default")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	t.Chdir(tmpDir)

	// Clear ENVISIBLE_FILE to ensure we're using the default
	t.Setenv("ENVISIBLE_FILE", "")

	// 1. Keygen
	mustRun(t, "keygen")

	// 2. Run without any .env file - should succeed (no env vars loaded)
	b := bytes.NewBufferString("")
	resetRoot(b)
	rootCmd.SetArgs([]string{"run", "--", "echo", "hello"})
	err = rootCmd.Execute()
	if err != nil {
		t.Errorf("run should succeed even when default .env doesn't exist: %v", err)
	}
}

func TestPositionalArgOverridesGlobalFlag(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "envisible-positional")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	t.Chdir(tmpDir)

	// 1. Keygen
	mustRun(t, "keygen")

	// 2. Create two files
	fileFromFlag := "from-flag.yaml"
	fileFromArg := "from-arg.yaml"
	os.WriteFile(fileFromFlag, []byte("FLAG_VAL=ENC[flag-value]"), 0644)
	os.WriteFile(fileFromArg, []byte("ARG_VAL=ENC[arg-value]"), 0644)

	// 3. Encrypt both
	mustRun(t, "encrypt", "-i", fileFromFlag)

	mustRun(t, "encrypt", "-i", fileFromArg)

	// 4. Use -f for one file but provide positional arg for another
	// Positional arg should win for commands that accept it
	b := bytes.NewBufferString("")
	resetRoot(b)
	rootCmd.SetArgs([]string{"-f", fileFromFlag, "decrypt", fileFromArg})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}

	// Should get content from positional arg, not from -f flag
	if !contains(b.String(), "ARG_VAL=ENC[arg-value]") {
		t.Errorf("Expected content from positional arg file, got: %q", b.String())
	}
	if contains(b.String(), "FLAG_VAL") {
		t.Errorf("Got content from -f flag file, but positional arg should have overridden it")
	}
}

func TestAllCommandsUseGlobalFilePath(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "envisible-all-cmds")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	t.Chdir(tmpDir)

	// 1. Keygen
	mustRun(t, "keygen")

	// 2. Create and prepare a test file
	testFile := "test-config.yaml"
	os.WriteFile(testFile, []byte("SECRET=ENC[my-secret]"), 0644)

	// Test encrypt with -f
	resetRoot(nil)
	rootCmd.SetArgs([]string{"-f", testFile, "encrypt", "-i"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("encrypt with -f failed: %v", err)
	}

	encrypted, _ := os.ReadFile(testFile)
	if !bytes.Contains(encrypted, []byte("ENC[v3:")) {
		t.Errorf("encrypt with -f didn't work: %s", string(encrypted))
	}

	// Test check with -f
	resetRoot(nil)
	rootCmd.SetArgs([]string{"-f", testFile, "check"})
	if err := rootCmd.Execute(); err != nil {
		t.Errorf("check with -f failed: %v", err)
	}

	// Test decrypt with -f
	b := bytes.NewBufferString("")
	resetRoot(b)
	rootCmd.SetArgs([]string{"-f", testFile, "decrypt"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("decrypt with -f failed: %v", err)
	}

	if !contains(b.String(), "SECRET=ENC[my-secret]") {
		t.Errorf("decrypt with -f didn't work: %s", b.String())
	}

	// Test run with -f
	b = bytes.NewBufferString("")
	resetRoot(b)
	rootCmd.SetArgs([]string{"-f", testFile, "run", "--", "env"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("run with -f failed: %v", err)
	}

	if !contains(b.String(), "SECRET=my-secret") {
		t.Errorf("run with -f didn't load env vars: %s", b.String())
	}
}

// setupKeyedTempDir chdirs into a fresh temp dir with an envisible keypair.
func setupKeyedTempDir(t *testing.T) {
	t.Helper()
	tmpDir := t.TempDir()
	t.Chdir(tmpDir)

	resetRoot(nil)
	rootCmd.SetArgs([]string{"keygen"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("keygen: %v", err)
	}
}

// TestCheckFailsOnEvidenceTableRows walks the four inputs from
// docs/plans/01-marker-scanner.md that `check` used to report as clean.
func TestCheckFailsOnEvidenceTableRows(t *testing.T) {
	setupKeyedTempDir(t)

	// The first two are whole markers nobody encrypted; the last two never
	// close on their line and are reported as defects.
	const unencrypted, malformed = "found 1 unencrypted values in ", "found 1 malformed ENC[ marker(s)"
	rows := map[string]struct{ content, wantErr string }{
		"truncated_by_trailing_bracket": {"password: ENC[ab]cd]\n", unencrypted},
		"bracketed_structure":           {`sa: ENC[{"scopes":["a","b"]}]` + "\n", unencrypted},
		"multi_line_value":              {"key: ENC[-----BEGIN KEY-----\nMIIEv\n-----END KEY-----]\n", malformed},
		"unterminated_marker":           {"key: ENC[oops-no-close\n", malformed},
	}

	for name, row := range rows {
		content := row.content
		t.Run(name, func(t *testing.T) {
			confFile := name + ".yaml"
			if err := os.WriteFile(confFile, []byte(content), 0644); err != nil {
				t.Fatal(err)
			}
			resetRoot(nil)
			rootCmd.SetArgs([]string{"check", confFile})
			err := rootCmd.Execute()
			if err == nil {
				t.Fatalf("check passed on %q — it must not", content)
			}
			if !contains(err.Error(), row.wantErr) {
				t.Errorf("check on %q failed with %q, want it to say %q", content, err, row.wantErr)
			}
		})
	}
}

// The row-5 control: a file that was always handled correctly must still pass.
func TestCheckStillPassesOnTwoMarkersPerLine(t *testing.T) {
	setupKeyedTempDir(t)

	confFile := "two.yaml"
	if err := os.WriteFile(confFile, []byte("a: ENC[one] b: ENC[two]\n"), 0644); err != nil {
		t.Fatal(err)
	}
	resetRoot(nil)
	rootCmd.SetArgs([]string{"encrypt", "-i", confFile})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	encrypted, _ := os.ReadFile(confFile)
	if n := bytes.Count(encrypted, []byte("ENC[v3:")); n != 2 {
		t.Fatalf("expected 2 encrypted markers, got %d: %s", n, encrypted)
	}

	resetRoot(nil)
	rootCmd.SetArgs([]string{"check", confFile})
	if err := rootCmd.Execute(); err != nil {
		t.Errorf("check should pass for two real ciphertexts on one line: %v", err)
	}
}

func TestEncryptErrorsOnUnterminatedMarkerInCode(t *testing.T) {
	setupKeyedTempDir(t)

	confFile := "broken.yaml"
	content := []byte("key: ENC[oops-no-close\n")
	if err := os.WriteFile(confFile, content, 0644); err != nil {
		t.Fatal(err)
	}

	resetRoot(nil)
	rootCmd.SetArgs([]string{"encrypt", "-i", confFile})
	err := rootCmd.Execute()
	if err == nil {
		t.Fatal("encrypt should refuse to write a file with an unterminated marker")
	}
	if !contains(err.Error(), "broken.yaml:1:6") {
		t.Errorf("error should point at file:line:col; got %v", err)
	}

	after, _ := os.ReadFile(confFile)
	if !bytes.Equal(after, content) {
		t.Errorf("nothing should have been written; file is now %q", after)
	}
}

func TestEncryptSucceedsWithUnterminatedMarkerInComment(t *testing.T) {
	setupKeyedTempDir(t)

	confFile := "prose.yaml"
	content := []byte("# TODO: wrap this in ENC[\npassword: ENC[real]\n")
	if err := os.WriteFile(confFile, content, 0644); err != nil {
		t.Fatal(err)
	}

	resetRoot(nil)
	rootCmd.SetArgs([]string{"encrypt", "-i", confFile})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("an unterminated ENC[ inside a comment is prose, not a defect: %v", err)
	}

	after, _ := os.ReadFile(confFile)
	if !bytes.Contains(after, []byte("# TODO: wrap this in ENC[")) {
		t.Errorf("comment was rewritten: %s", after)
	}
	if !bytes.Contains(after, []byte("password: ENC[v3:")) {
		t.Errorf("real value was not encrypted: %s", after)
	}
}

// Read paths warn and carry on: a stray ENC[ in a config file must not take
// down a deploy.
func TestDecryptWarnsButSucceedsOnUnterminatedMarker(t *testing.T) {
	setupKeyedTempDir(t)

	confFile := "mixed.yaml"
	if err := os.WriteFile(confFile, []byte("password: ENC[real]\n"), 0644); err != nil {
		t.Fatal(err)
	}
	resetRoot(nil)
	rootCmd.SetArgs([]string{"encrypt", "-i", confFile})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	encrypted, _ := os.ReadFile(confFile)
	if err := os.WriteFile(confFile, append(encrypted, []byte("note: ENC[oops\n")...), 0644); err != nil {
		t.Fatal(err)
	}

	b := bytes.NewBufferString("")
	var stderr string
	_, stderr = captureStdStreams(t, func() {
		resetRoot(b)
		rootCmd.SetArgs([]string{"decrypt", confFile})
		if err := rootCmd.Execute(); err != nil {
			t.Errorf("decrypt should warn, not fail: %v", err)
		}
	})

	if !contains(b.String(), "password: ENC[real]") {
		t.Errorf("healthy marker was not decrypted: %q", b.String())
	}
	if !contains(stderr, "unterminated") {
		t.Errorf("expected a warning on stderr, got %q", stderr)
	}
}

func TestRunWarnsButSucceedsOnUnterminatedMarker(t *testing.T) {
	setupKeyedTempDir(t)

	if err := os.WriteFile(".env", []byte("MY_VAR=ENC[secret-value]\n"), 0644); err != nil {
		t.Fatal(err)
	}
	resetRoot(nil)
	rootCmd.SetArgs([]string{"encrypt", "-i", ".env"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	encrypted, _ := os.ReadFile(".env")
	if err := os.WriteFile(".env", append(encrypted, []byte("NOTE=ENC[oops\n")...), 0644); err != nil {
		t.Fatal(err)
	}

	b := bytes.NewBufferString("")
	_, stderr := captureStdStreams(t, func() {
		resetRoot(b)
		rootCmd.SetArgs([]string{"run", "--", "env"})
		if err := rootCmd.Execute(); err != nil {
			t.Errorf("run should warn, not fail: %v", err)
		}
	})

	if !contains(b.String(), "MY_VAR=secret-value") {
		t.Errorf("healthy value did not reach the child env: %s", b.String())
	}
	if !contains(stderr, "unterminated") {
		t.Errorf("expected a warning on stderr, got %q", stderr)
	}
}

// End-to-end for the file shapes that used to be silently mangled.
func TestEncryptDecryptRoundTripsBracketsAndMultiLineValues(t *testing.T) {
	setupKeyedTempDir(t)

	confFile := "config.yaml"
	original := "sa: ENC[{\"scopes\":[\"a\",\"b\"]}]\n" +
		"key: ENC[-----BEGIN KEY-----\\\nMIIEv\\\n-----END KEY-----]\n" +
		"pw: ENC[ab\\]cd]\n"
	if err := os.WriteFile(confFile, []byte(original), 0644); err != nil {
		t.Fatal(err)
	}

	resetRoot(nil)
	rootCmd.SetArgs([]string{"encrypt", "-i", confFile})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	encrypted, _ := os.ReadFile(confFile)
	for _, leak := range []string{"scopes", "MIIEv", "abcd", "ab]cd"} {
		if bytes.Contains(encrypted, []byte(leak)) {
			t.Errorf("plaintext %q survived encryption: %s", leak, encrypted)
		}
	}

	resetRoot(nil)
	rootCmd.SetArgs([]string{"check", confFile})
	if err := rootCmd.Execute(); err != nil {
		t.Errorf("check should pass after a clean encrypt: %v", err)
	}

	// --strip recovers the exact plaintexts, brackets and newlines intact.
	b := bytes.NewBufferString("")
	resetRoot(b)
	rootCmd.SetArgs([]string{"decrypt", "--strip", confFile})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("decrypt --strip: %v", err)
	}
	wantPlain := "sa: {\"scopes\":[\"a\",\"b\"]}\n" +
		"key: -----BEGIN KEY-----\nMIIEv\n-----END KEY-----\n" +
		"pw: ab]cd\n"
	if b.String() != wantPlain {
		t.Errorf("stripped round trip mismatch.\ngot:\n%q\nwant:\n%q", b.String(), wantPlain)
	}

	// Keeping the markers re-emits values in the canonical escaped form, which
	// must re-encrypt to the same secrets (the `edit` round trip).
	b = bytes.NewBufferString("")
	resetRoot(b)
	rootCmd.SetArgs([]string{"decrypt", confFile})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	editable := b.String()
	if err := os.WriteFile(confFile, []byte(editable), 0644); err != nil {
		t.Fatal(err)
	}
	resetRoot(nil)
	rootCmd.SetArgs([]string{"encrypt", "-i", confFile})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("re-encrypt: %v", err)
	}
	b = bytes.NewBufferString("")
	resetRoot(b)
	rootCmd.SetArgs([]string{"decrypt", "--strip", confFile})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("decrypt --strip after edit: %v", err)
	}
	if b.String() != wantPlain {
		t.Errorf("edit round trip lost data.\ngot:\n%q\nwant:\n%q", b.String(), wantPlain)
	}
}

// --- review regressions -----------------------------------------------------

// The pre-commit hook's job: a cleartext password below a line of prose that
// happens to contain "ENC[" must still be reported. The stray opener used to
// swallow the real marker, and because it was itself commented out the whole
// span was discarded — check counted zero markers and exited 0.
func TestCheckFailsWhenACommentBracketPrecedesACleartextSecret(t *testing.T) {
	setupKeyedTempDir(t)

	rows := map[string]string{
		"ambiguous_victim":   "# TODO: wrap this in ENC[\npassword: ENC[ab]cd]\n",
		"well_formed_victim": "# TODO: wrap this in ENC[\npassword: ENC[hunter2]\nargs: ]\n",
	}
	for name, content := range rows {
		t.Run(name, func(t *testing.T) {
			confFile := name + ".yaml"
			if err := os.WriteFile(confFile, []byte(content), 0644); err != nil {
				t.Fatal(err)
			}
			resetRoot(nil)
			rootCmd.SetArgs([]string{"check", confFile})
			if err := rootCmd.Execute(); err == nil || !contains(err.Error(), "found 1 unencrypted values in "+confFile) {
				t.Errorf("check should report the cleartext secret in %q, got %v", content, err)
			}

			resetRoot(nil)
			rootCmd.SetArgs([]string{"encrypt", "-i", confFile})
			if err := rootCmd.Execute(); err != nil {
				t.Fatalf("encrypt: %v", err)
			}
			after, _ := os.ReadFile(confFile)
			if bytes.Contains(after, []byte("hunter2")) || bytes.Contains(after, []byte("ENC[ab]")) {
				t.Errorf("encrypt was a no-op on the real marker: %s", after)
			}
		})
	}
}

// Adding prose around an already-encrypted value must not hide it: decrypt used
// to emit the literal ciphertext and check used to pass with zero markers.
func TestEncryptedValueStaysVisibleUnderProseWithABracket(t *testing.T) {
	setupKeyedTempDir(t)

	confFile := "prose-bracket.yaml"
	if err := os.WriteFile(confFile, []byte("password: ENC[hunter2]\n"), 0644); err != nil {
		t.Fatal(err)
	}
	resetRoot(nil)
	rootCmd.SetArgs([]string{"encrypt", "-i", confFile})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	encrypted, _ := os.ReadFile(confFile)
	withProse := append([]byte("# old form was ENC[pw[1\n"), encrypted...)
	withProse = append(withProse, []byte("# ...and it ended with ]]\n")...)
	if err := os.WriteFile(confFile, withProse, 0644); err != nil {
		t.Fatal(err)
	}

	resetRoot(nil)
	rootCmd.SetArgs([]string{"check", confFile})
	if err := rootCmd.Execute(); err != nil {
		t.Errorf("check should still see a healthy ciphertext: %v", err)
	}

	b := bytes.NewBufferString("")
	resetRoot(b)
	rootCmd.SetArgs([]string{"decrypt", "--strip", confFile})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !contains(b.String(), "password: hunter2") {
		t.Errorf("the ciphertext was invisible to decrypt: %q", b.String())
	}
}

// A plaintext body that balances across lines used to be spliced into a single
// new marker, collapsing the file and moving pre-existing ciphertext bytes.
// encrypt must refuse and leave the file alone.
func TestEncryptRefusesAPlaintextMarkerThatRunsOverACiphertext(t *testing.T) {
	setupKeyedTempDir(t)

	confFile := "runon.yaml"
	if err := os.WriteFile(confFile, []byte("api_key: ENC[api]\n"), 0644); err != nil {
		t.Fatal(err)
	}
	resetRoot(nil)
	rootCmd.SetArgs([]string{"encrypt", "-i", confFile})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	ciphertextLine, _ := os.ReadFile(confFile)

	content := append([]byte("password: ENC[p@ss[word]\n"), ciphertextLine...)
	content = append(content, []byte("pw2: ENC[ab]cd]\n")...)
	if err := os.WriteFile(confFile, content, 0644); err != nil {
		t.Fatal(err)
	}

	resetRoot(nil)
	rootCmd.SetArgs([]string{"encrypt", "-i", confFile})
	err := rootCmd.Execute()
	if err == nil {
		t.Fatal("encrypt must refuse a plaintext marker that runs over a ciphertext")
	}
	if !contains(err.Error(), "runon.yaml:1:11") {
		t.Errorf("error should point at the run-on marker; got %v", err)
	}
	after, _ := os.ReadFile(confFile)
	if !bytes.Equal(after, content) {
		t.Errorf("nothing should have been written; file is now %q", after)
	}
}

// --- plan 03: "-" as a stdin target -----------------------------------------

// resetRootWithStdin wires a canned reader onto the root command so tests can
// drive "-" without a real pipe on the process. Restored to os.Stdin after the
// test so later cases are unaffected.
func resetRootWithStdin(t *testing.T, out io.Writer, in string) {
	t.Helper()
	resetRoot(out)
	rootCmd.SetIn(bytes.NewBufferString(in))
	t.Cleanup(func() { rootCmd.SetIn(os.Stdin) })
}

// dirEntries lists the names in dir, so a test can assert that a stdin run
// wrote nothing to the filesystem.
func dirEntries(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	names := ""
	for _, e := range entries {
		names += e.Name() + "\n"
	}
	return names
}

func TestEncryptReadsStdin(t *testing.T) {
	setupKeyedTempDir(t)
	before := dirEntries(t, ".")

	out := bytes.NewBufferString("")
	resetRootWithStdin(t, out, "password: ENC[hello]\n")
	rootCmd.SetArgs([]string{"encrypt", "-"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("encrypt -: %v", err)
	}

	if !contains(out.String(), "ENC[v3:") {
		t.Errorf("expected ciphertext on stdout, got %q", out.String())
	}
	if contains(out.String(), "hello") {
		t.Errorf("plaintext leaked into stdout: %q", out.String())
	}
	if after := dirEntries(t, "."); after != before {
		t.Errorf("encrypt - touched the filesystem: before %q after %q", before, after)
	}
}

func TestDecryptReadsStdinRoundTrip(t *testing.T) {
	setupKeyedTempDir(t)
	plaintext := "password: ENC[hello]\napi: ENC[second-value]\n"

	encrypted := bytes.NewBufferString("")
	resetRootWithStdin(t, encrypted, plaintext)
	rootCmd.SetArgs([]string{"encrypt", "-"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("encrypt -: %v", err)
	}

	decrypted := bytes.NewBufferString("")
	resetRootWithStdin(t, decrypted, encrypted.String())
	rootCmd.SetArgs([]string{"decrypt", "-"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("decrypt -: %v", err)
	}

	if decrypted.String() != plaintext {
		t.Errorf("round trip through stdin mismatch:\n got %q\nwant %q", decrypted.String(), plaintext)
	}
}

func TestCheckReadsStdinAndNamesStdin(t *testing.T) {
	setupKeyedTempDir(t)

	// An unencrypted marker fails, and the message names <stdin>, not "-".
	resetRootWithStdin(t, nil, "password: ENC[hello]\n")
	rootCmd.SetArgs([]string{"check", "-"})
	err := rootCmd.Execute()
	if err == nil {
		t.Fatal("check - should fail on an unencrypted marker")
	}
	if !contains(err.Error(), "<stdin>") {
		t.Errorf("check error should name <stdin>; got %v", err)
	}

	// A real ciphertext passes, and the success line also names <stdin>.
	ciphertext := bytes.NewBufferString("")
	resetRootWithStdin(t, ciphertext, "password: ENC[hello]\n")
	rootCmd.SetArgs([]string{"encrypt", "-"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("encrypt -: %v", err)
	}

	resetRootWithStdin(t, nil, ciphertext.String())
	rootCmd.SetArgs([]string{"check", "-"})
	var checkErr error
	_, stderr := captureStdStreams(t, func() { checkErr = rootCmd.Execute() })
	if checkErr != nil {
		t.Fatalf("check - should pass on real ciphertext: %v", checkErr)
	}
	if !contains(stderr, "<stdin>") {
		t.Errorf("check success line should name <stdin>; got %q", stderr)
	}
}

// Empty stdin is a legitimate (if boring) input: an empty file is encryptable,
// so an empty pipe must not be an error here.
func TestEmptyStdinIsNotAnError(t *testing.T) {
	setupKeyedTempDir(t)

	out := bytes.NewBufferString("")
	resetRootWithStdin(t, out, "")
	rootCmd.SetArgs([]string{"encrypt", "-"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("encrypt - on empty stdin: %v", err)
	}
	if out.String() != "" {
		t.Errorf("expected empty output, got %q", out.String())
	}

	resetRootWithStdin(t, nil, "")
	rootCmd.SetArgs([]string{"check", "-"})
	if err := rootCmd.Execute(); err != nil {
		t.Errorf("check - on empty stdin: %v", err)
	}
}

func TestInplaceWithStdinIsRejected(t *testing.T) {
	setupKeyedTempDir(t)

	for _, args := range [][]string{
		{"encrypt", "-i", "-"},
		{"decrypt", "--inplace", "-"},
	} {
		resetRootWithStdin(t, nil, "password: ENC[hello]\n")
		rootCmd.SetArgs(args)
		err := rootCmd.Execute()
		if err == nil {
			t.Fatalf("%v should be rejected", args)
		}
		if !contains(err.Error(), "--inplace") {
			t.Errorf("%v: error should mention --inplace; got %v", args, err)
		}
	}
}

// `-f -` feeds the same variable as a positional "-", so it must behave the
// same way.
func TestFileFlagDashBehavesLikePositionalDash(t *testing.T) {
	setupKeyedTempDir(t)

	out := bytes.NewBufferString("")
	resetRootWithStdin(t, out, "password: ENC[hello]\n")
	rootCmd.SetArgs([]string{"-f", "-", "encrypt"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("encrypt -f -: %v", err)
	}
	if !contains(out.String(), "ENC[v3:") {
		t.Errorf("expected ciphertext on stdout, got %q", out.String())
	}

	resetRootWithStdin(t, nil, "password: ENC[hello]\n")
	rootCmd.SetArgs([]string{"-f", "-", "check"})
	err := rootCmd.Execute()
	if err == nil {
		t.Fatal("check -f - should fail on an unencrypted marker")
	}
	if !contains(err.Error(), "<stdin>") {
		t.Errorf("check -f - should name <stdin>; got %v", err)
	}
}

func TestEditRejectsStdin(t *testing.T) {
	setupKeyedTempDir(t)

	for _, args := range [][]string{
		{"edit", "-"},
		{"-f", "-", "edit"},
	} {
		resetRootWithStdin(t, nil, "password: ENC[hello]\n")
		rootCmd.SetArgs(args)
		err := rootCmd.Execute()
		if err == nil {
			t.Fatalf("%v should be rejected", args)
		}
		if !contains(err.Error(), "stdin") || !contains(err.Error(), "encrypt -") {
			t.Errorf("%v: error should explain and point at `encrypt -`; got %v", args, err)
		}
	}
}

func TestRunRejectsStdinEnvFile(t *testing.T) {
	setupKeyedTempDir(t)

	resetRootWithStdin(t, nil, "SECRET=ENC[hello]\n")
	rootCmd.SetArgs([]string{"-f", "-", "run", "--", "true"})
	err := rootCmd.Execute()
	if err == nil {
		t.Fatal("run -f - should be rejected")
	}
	if !contains(err.Error(), "stdin") {
		t.Errorf("run -f - error should mention stdin; got %v", err)
	}
}

// The TTY refusal goes through the isTerminal seam, so it is exercisable
// without allocating a pty.
func TestStdinRefusesATerminal(t *testing.T) {
	setupKeyedTempDir(t)

	orig := isTerminal
	isTerminal = func(*os.File) bool { return true }
	t.Cleanup(func() { isTerminal = orig })

	resetRoot(nil)
	// An *os.File input is what the seam is consulted about; a buffer never
	// reaches it.
	rootCmd.SetIn(os.Stdin)
	t.Cleanup(func() { rootCmd.SetIn(os.Stdin) })
	rootCmd.SetArgs([]string{"encrypt", "-"})
	err := rootCmd.Execute()
	if err == nil {
		t.Fatal("encrypt - on a terminal should be refused, not hang")
	}
	if !contains(err.Error(), "refusing to read from a terminal") {
		t.Errorf("unexpected error: %v", err)
	}
}

// The converse of the seam test: a regular *os.File on stdin is not a terminal
// and must be read normally.
func TestStdinAcceptsARedirectedFile(t *testing.T) {
	setupKeyedTempDir(t)

	if err := os.WriteFile("piped.yaml", []byte("password: ENC[hello]\n"), 0644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open("piped.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	out := bytes.NewBufferString("")
	resetRoot(out)
	rootCmd.SetIn(f)
	t.Cleanup(func() { rootCmd.SetIn(os.Stdin) })
	rootCmd.SetArgs([]string{"encrypt", "-"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("encrypt - from a redirected file: %v", err)
	}
	if !contains(out.String(), "ENC[v3:") {
		t.Errorf("expected ciphertext on stdout, got %q", out.String())
	}
}

// A file literally named "-" becomes unreachable by that name — the universal
// Unix convention — but "./-" still works.
func TestFileNamedDashIsReachableViaDotSlash(t *testing.T) {
	setupKeyedTempDir(t)

	original := []byte("password: ENC[from-the-file]\n")
	if err := os.WriteFile("-", original, 0644); err != nil {
		t.Fatal(err)
	}

	// "-" reads stdin, and leaves the file named "-" untouched.
	out := bytes.NewBufferString("")
	resetRootWithStdin(t, out, "password: ENC[from-stdin]\n")
	rootCmd.SetArgs([]string{"encrypt", "-"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("encrypt -: %v", err)
	}
	onDisk, _ := os.ReadFile("-")
	if !bytes.Equal(onDisk, original) {
		t.Errorf("the file named - should be untouched; got %q", onDisk)
	}

	// "./-" reaches the file.
	resetRoot(nil)
	rootCmd.SetArgs([]string{"encrypt", "-i", "./-"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("encrypt -i ./-: %v", err)
	}
	onDisk, _ = os.ReadFile("-")
	if !bytes.Contains(onDisk, []byte("ENC[v3:")) {
		t.Errorf("./- should have been encrypted in place; got %q", onDisk)
	}
}

// `run` hands the child the exact bytes that were encrypted, newlines and all.
// fmt.Sprintf("%s=%s", k, v) plus exec is byte-transparent — this asserts it
// rather than assuming it.
func TestRunReproducesAMultiLineValueExactly(t *testing.T) {
	setupKeyedTempDir(t)

	const pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADAN\n-----END PRIVATE KEY-----"
	if err := os.WriteFile("multi.env", []byte("KEY=ENC["+strings.ReplaceAll(pem, "\n", "\\\n")+"]\n"), 0644); err != nil {
		t.Fatal(err)
	}
	resetRoot(nil)
	rootCmd.SetArgs([]string{"encrypt", "-i", "multi.env"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	b := bytes.NewBufferString("")
	captureStdStreams(t, func() {
		resetRoot(b)
		rootCmd.SetArgs([]string{"-f", "multi.env", "run", "--", "printenv", "KEY"})
		if err := rootCmd.Execute(); err != nil {
			t.Errorf("run: %v", err)
		}
	})

	if got, want := b.String(), pem+"\n"; got != want {
		t.Errorf("child received %q, want %q", got, want)
	}
}

// The injection case end-to-end: a secret whose plaintext contains a newline
// followed by an assignment must not define that variable in the child.
func TestRunSecretCannotInjectAnEnvVar(t *testing.T) {
	setupKeyedTempDir(t)

	const secret = "hunter2\nPATH=/tmp/evil"
	if err := os.WriteFile("inject.env", []byte("PASSWORD=ENC["+strings.ReplaceAll(secret, "\n", "\\\n")+"]\n"), 0644); err != nil {
		t.Fatal(err)
	}
	resetRoot(nil)
	rootCmd.SetArgs([]string{"encrypt", "-i", "inject.env"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	printenv := func(name string) string {
		t.Helper()
		b := bytes.NewBufferString("")
		captureStdStreams(t, func() {
			resetRoot(b)
			rootCmd.SetArgs([]string{"-f", "inject.env", "run", "--", "printenv", name})
			if err := rootCmd.Execute(); err != nil {
				t.Errorf("run printenv %s: %v", name, err)
			}
		})
		return b.String()
	}

	if got, want := printenv("PASSWORD"), secret+"\n"; got != want {
		t.Errorf("PASSWORD = %q, want the whole two-line secret %q", got, want)
	}
	if got := printenv("PATH"); contains(got, "/tmp/evil") {
		t.Errorf("secret content took over PATH: %q", got)
	}
}

// --- plan 06 ------------------------------------------------------------------

// `check` used to render each defect via ui.Error and then again through the
// returned error main prints. Once is enough.
func TestCheckReportsEachDefectExactlyOnce(t *testing.T) {
	setupKeyedTempDir(t)
	if err := os.WriteFile("e.env", []byte("A=ENC[oops\n"), 0644); err != nil {
		t.Fatal(err)
	}

	resetRoot(nil)
	rootCmd.SetArgs([]string{"check", "e.env"})
	var err error
	_, stderr := captureStdStreams(t, func() { err = rootCmd.Execute() })
	if err == nil {
		t.Fatal("check must fail on an unterminated marker")
	}
	if n := strings.Count(stderr, "unterminated"); n != 0 {
		t.Errorf("check printed the defect %d time(s) itself; it belongs to the returned error only: %q", n, stderr)
	}
	if n := strings.Count(err.Error(), "unterminated"); n != 1 {
		t.Errorf("the error renders the defect %d time(s), want 1: %v", n, err)
	}
}

// Every in-place writer follows a symlink: the link stays a link and its target
// gets the new content. encrypt/decrypt/edit already did this via os.WriteFile;
// moving them onto the atomic writer must not regress it.
func TestInPlaceWritersFollowSymlinks(t *testing.T) {
	mockEditorScript := "#!/bin/sh\nsed -i '' 's/old/new/g' \"$1\" 2>/dev/null || sed -i 's/old/new/g' \"$1\""

	cases := []struct {
		name    string
		initial string
		args    []string
		want    string // substring expected in the resolved target afterwards
	}{
		{"encrypt -i", "password: ENC[old]\n", []string{"encrypt", "-i", "link.yaml"}, "password: ENC[v3:"},
		{"decrypt -i", "", []string{"decrypt", "-i", "link.yaml"}, "password: ENC[old]"},
		{"edit", "", []string{"edit", "link.yaml"}, "password: ENC[v3:"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setupKeyedTempDir(t)
			initial := tc.initial
			if initial == "" {
				// decrypt and edit need ciphertext to start from.
				if err := os.WriteFile("real.yaml", []byte("password: ENC[old]\n"), 0600); err != nil {
					t.Fatal(err)
				}
				resetRoot(nil)
				rootCmd.SetArgs([]string{"encrypt", "-i", "real.yaml"})
				if err := rootCmd.Execute(); err != nil {
					t.Fatalf("seed encrypt: %v", err)
				}
			} else if err := os.WriteFile("real.yaml", []byte(initial), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod("real.yaml", 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("real.yaml", "link.yaml"); err != nil {
				t.Fatalf("symlink: %v", err)
			}
			if tc.name == "edit" {
				mock := filepath.Join(t.TempDir(), "mock-editor.sh")
				if err := os.WriteFile(mock, []byte(mockEditorScript), 0755); err != nil {
					t.Fatal(err)
				}
				t.Setenv("EDITOR", mock)
			}

			resetRoot(nil)
			rootCmd.SetArgs(tc.args)
			if err := rootCmd.Execute(); err != nil {
				t.Fatalf("%v: %v", tc.args, err)
			}

			if info, err := os.Lstat("link.yaml"); err != nil || info.Mode()&os.ModeSymlink == 0 {
				t.Fatalf("link.yaml is no longer a symlink: the link was replaced instead of followed")
			}
			got, err := os.ReadFile("real.yaml")
			if err != nil {
				t.Fatal(err)
			}
			if !contains(string(got), tc.want) {
				t.Errorf("target not updated through the link: %q (want substring %q)", got, tc.want)
			}
			info, err := os.Stat("real.yaml")
			if err != nil {
				t.Fatal(err)
			}
			if mode := info.Mode().Perm(); mode != 0600 {
				t.Errorf("mode = %#o, want 0600 preserved", mode)
			}
		})
	}
}
