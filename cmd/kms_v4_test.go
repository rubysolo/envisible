package cmd

import (
	"context"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rubysolo/envisible/pkg/kms"
)

// fakeMLKEMKMS is one provider with two kinds of key: a resource containing
// "mlkem" is an ML-KEM-768 key, anything else an RSA-2048 key. Decapsulation
// and unwrapping run locally, and each is counted.
type fakeMLKEMKMS struct {
	rsa     *rsa.PrivateKey
	mlkem   map[string]*mlkem.DecapsulationKey768
	decaps  atomic.Int32
	failErr error

	// barrier, when set, makes each Decapsulate wait until that many calls
	// are in flight together, failing after a timeout: a command that opens
	// markers one at a time can never get past it.
	barrier  int
	mu       sync.Mutex
	inFlight int
	released chan struct{}
	failed   bool // after one timeout, every later call fails at once
}

func (f *fakeMLKEMKMS) wait() error {
	f.mu.Lock()
	if f.failed {
		f.mu.Unlock()
		return errors.New("KMS calls were made one at a time")
	}
	f.inFlight++
	if f.inFlight >= f.barrier {
		select {
		case <-f.released:
		default:
			close(f.released)
		}
	}
	f.mu.Unlock()
	select {
	case <-f.released:
		return nil
	case <-time.After(5 * time.Second):
		f.mu.Lock()
		f.failed = true
		f.mu.Unlock()
		return errors.New("KMS calls were made one at a time")
	}
}

func (f *fakeMLKEMKMS) key(resource string) *mlkem.DecapsulationKey768 {
	if k, ok := f.mlkem[resource]; ok {
		return k
	}
	k, err := mlkem.GenerateKey768()
	if err != nil {
		panic(err)
	}
	f.mlkem[resource] = k
	return k
}

type fakeDecap struct {
	f   *fakeMLKEMKMS
	key *mlkem.DecapsulationKey768
}

func (d fakeDecap) Decapsulate(_ context.Context, ct []byte) ([]byte, error) {
	d.f.decaps.Add(1)
	if d.f.barrier > 0 {
		if err := d.f.wait(); err != nil {
			return nil, err
		}
	}
	if d.f.failErr != nil {
		return nil, d.f.failErr
	}
	return d.key.Decapsulate(ct)
}

func withFakeMLKEMProvider(t *testing.T, kind kms.ProviderKind) *fakeMLKEMKMS {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeMLKEMKMS{rsa: priv, mlkem: map[string]*mlkem.DecapsulationKey768{}}
	oldUnwrap := kms.ReplaceUnwrapper(kind, func(context.Context, *kms.PublicKeyInfo) (kms.Unwrapper, error) {
		return &localUnwrapper{priv: priv}, nil
	})
	oldBootstrap := kms.ReplaceBootstrap(kind, func(_ context.Context, res string) (*kms.PublicKeyInfo, error) {
		if strings.Contains(res, "mlkem") {
			return &kms.PublicKeyInfo{Kind: kind, Resource: res, Alg: kms.MLKEM768, KEMKey: f.key(res).EncapsulationKey()}, nil
		}
		return &kms.PublicKeyInfo{Kind: kind, Resource: res, Alg: kms.RSAOAEPSHA256_2048, PubKey: &priv.PublicKey}, nil
	})
	oldDecap := kms.ReplaceDecapsulator(kind, func(_ context.Context, info *kms.PublicKeyInfo) (kms.Decapsulator, error) {
		return fakeDecap{f: f, key: f.key(info.Resource)}, nil
	})
	t.Cleanup(func() {
		kms.ReplaceUnwrapper(kind, oldUnwrap)
		kms.ReplaceBootstrap(kind, oldBootstrap)
		kms.ReplaceDecapsulator(kind, oldDecap)
	})
	return f
}

const (
	awsRSAKey   = "arn:aws:kms:us-east-1:123456789012:key/rsa-1"
	awsMLKEMKey = "arn:aws:kms:us-east-1:123456789012:key/mlkem-1"
	gcpMLKEMKey = "projects/p/locations/l/keyRings/r/cryptoKeys/mlkem/cryptoKeyVersions/1"
)

// A new project on an ML-KEM key: every value is v4, written with the public
// key alone and opened through the KMS, one call per value.
func TestKMSV4EndToEnd(t *testing.T) {
	for _, c := range []struct {
		kind     kms.ProviderKind
		resource string
	}{{kms.AWS, awsMLKEMKey}, {kms.GCP, gcpMLKEMKey}} {
		t.Run(string(c.kind), func(t *testing.T) {
			t.Chdir(t.TempDir())
			f := withFakeMLKEMProvider(t, c.kind)

			_, stderr, err := runRoot(t, "kms", "init", "--provider", string(c.kind), "--resource", c.resource)
			if err != nil {
				t.Fatalf("kms init: %v", err)
			}
			if got := strings.Contains(stderr, "Preview"); got != (c.kind == kms.GCP) {
				t.Errorf("Preview warning shown = %v for %s:\n%s", got, c.kind, stderr)
			}
			if pub := string(readFile(t, "envisible.pub")); !strings.Contains(pub, `"version": 4`) || !strings.Contains(pub, `"ML-KEM-768"`) {
				t.Fatalf("envisible.pub = %s", pub)
			}

			writeFile(t, ".env", "A=ENC[alpha]\n", 0o644)
			mustRun(t, "encrypt", "-i", ".env")
			if err, _, _ := runSet(t, "beta", ".env", "B", "-"); err != nil {
				t.Fatalf("set: %v", err)
			}
			if f.decaps.Load() != 0 {
				t.Errorf("writing values made %d KMS calls, want 0", f.decaps.Load())
			}
			env := string(readFile(t, ".env"))
			if strings.Count(env, "ENC[v4:") != 2 {
				t.Fatalf(".env = %.100q, want two v4 markers", env)
			}

			out, _, err := runRoot(t, "decrypt", "--strip", ".env")
			if err != nil || out != "A=alpha\nB=beta\n" {
				t.Fatalf("decrypt = %q, %v", out, err)
			}
			if n := f.decaps.Load(); n != 2 {
				t.Errorf("decrypting two values made %d KMS calls, want 2", n)
			}
			stdout, _, err := runRoot(t, "run", "-f", ".env", "--", "sh", "-c", `printf '%s %s' "$A" "$B"`)
			if err != nil || stdout != "alpha beta" {
				t.Errorf("run = %q, %v", stdout, err)
			}
			mustRun(t, "check", "--verify", "--min-version", "v3", ".env")
		})
	}
}

// A KMS failure is reported as itself, not as a generic decryption failure.
func TestKMSV4ReportsTheKMSError(t *testing.T) {
	t.Chdir(t.TempDir())
	f := withFakeMLKEMProvider(t, kms.AWS)
	mustRun(t, "kms", "init", "--provider", "aws", "--resource", awsMLKEMKey)
	writeFile(t, ".env", "A=ENC[alpha]\n", 0o644)
	mustRun(t, "encrypt", "-i", ".env")

	f.failErr = errors.New("AccessDeniedException: not authorized to perform kms:Decapsulate")
	_, _, err := runRoot(t, "decrypt", ".env")
	if err == nil || !strings.Contains(err.Error(), "kms:Decapsulate") {
		t.Errorf("err = %v, want the KMS error", err)
	}
}

// A v2 project adds an ML-KEM key: old values keep decrypting through the
// kept v2 key, new ones are v4, and check tracks what is left.
func TestKMSInitAddMovesAV2ProjectToV4(t *testing.T) {
	t.Chdir(t.TempDir())
	withFakeMLKEMProvider(t, kms.AWS)
	mustRun(t, "kms", "init", "--provider", "aws", "--resource", awsRSAKey)
	writeFile(t, ".env", "OLD=ENC[from-v2]\n", 0o644)
	mustRun(t, "encrypt", "-i", ".env")
	v2pub, v2env := readFile(t, "envisible.pub"), readFile(t, ".env")

	// Without --add the v2 key would be dropped: refused, nothing changed.
	_, _, err := runRoot(t, "kms", "init", "--provider", "aws", "--resource", awsMLKEMKey)
	if err == nil || !strings.Contains(err.Error(), "--add") {
		t.Fatalf("err = %v, want a refusal pointing at --add", err)
	}
	if string(readFile(t, "envisible.pub")) != string(v2pub) {
		t.Fatal("a refused kms init changed envisible.pub")
	}

	_, stderr, err := runRoot(t, "kms", "init", "--add", "--provider", "aws", "--resource", awsMLKEMKey)
	if err != nil {
		t.Fatalf("kms init --add: %v", err)
	}
	if !strings.Contains(stderr, awsRSAKey) {
		t.Errorf("output does not name the kept key:\n%s", stderr)
	}
	info, _, err := kms.LoadPublicKey("envisible.pub")
	if err != nil || info.Version() != 4 || info.Previous == nil || info.Previous.Resource != awsRSAKey {
		t.Fatalf("descriptor = %+v, %v", info, err)
	}
	if string(readFile(t, ".env")) != string(v2env) {
		t.Error("--add changed ciphertext")
	}

	if err, _, _ := runSet(t, "rotated", ".env", "NEW", "-"); err != nil {
		t.Fatalf("set: %v", err)
	}
	if out, _, err := runRoot(t, "decrypt", "--strip", ".env"); err != nil || out != "OLD=from-v2\nNEW=rotated\n" {
		t.Fatalf("decrypt = %q, %v", out, err)
	}
	mustRun(t, "check", "--verify", ".env")
	_, stderr, err = runRoot(t, "check", "--min-version", "v3", ".env")
	if err == nil || !strings.Contains(stderr, ".env:1:5: v2 marker (minimum is v3)") {
		t.Errorf("check --min-version v3: err = %v\n%s", err, stderr)
	}

	// Re-registering the same v4 key keeps the v2 key it carries.
	mustRun(t, "kms", "init", "--provider", "aws", "--resource", awsMLKEMKey)
	if info, _, _ := kms.LoadPublicKey("envisible.pub"); info.Previous == nil {
		t.Error("re-registering the v4 key dropped the kept v2 key")
	}
}

// Every refusal leaves envisible.pub as it was.
func TestKMSInitV4Refusals(t *testing.T) {
	cases := map[string]struct {
		setup func(t *testing.T)
		args  []string
		want  string
	}{
		"--add on an empty project": {
			setup: func(t *testing.T) {},
			args:  []string{"--add", "--resource", awsMLKEMKey},
			want:  "not a v2 KMS key descriptor",
		},
		"--add on a local v3 project": {
			setup: func(t *testing.T) { mustRun(t, "keygen") },
			args:  []string{"--add", "--resource", awsMLKEMKey},
			want:  "not a v2 KMS key descriptor",
		},
		"--add with an RSA key": {
			setup: func(t *testing.T) { mustRun(t, "kms", "init", "--provider", "aws", "--resource", awsRSAKey) },
			args:  []string{"--add", "--resource", "arn:aws:kms:us-east-1:123456789012:key/rsa-2"},
			want:  "not an ML-KEM key",
		},
		"replacing a v4 key with another": {
			setup: func(t *testing.T) { mustRun(t, "kms", "init", "--provider", "aws", "--resource", awsMLKEMKey) },
			args:  []string{"--resource", "arn:aws:kms:us-east-1:123456789012:key/mlkem-2"},
			want:  "already a v4 KMS key",
		},
		"replacing a v4 key with an RSA key": {
			setup: func(t *testing.T) { mustRun(t, "kms", "init", "--provider", "aws", "--resource", awsMLKEMKey) },
			args:  []string{"--resource", awsRSAKey},
			want:  "already a v4 KMS key",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			withFakeMLKEMProvider(t, kms.AWS)
			c.setup(t)
			before, _ := os.ReadFile("envisible.pub")
			_, _, err := runRoot(t, append([]string{"kms", "init", "--provider", "aws"}, c.args...)...)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want it to contain %q", err, c.want)
			}
			if after, _ := os.ReadFile("envisible.pub"); string(after) != string(before) {
				t.Error("a refused kms init changed envisible.pub")
			}
		})
	}
}

// kms create decides its refusals before provisioning, so no cloud key is
// orphaned by a run that was going to fail.
func TestKMSCreateMLKEM(t *testing.T) {
	t.Run("maps --algorithm and --add", func(t *testing.T) {
		t.Chdir(t.TempDir())
		withFakeMLKEMProvider(t, kms.AWS)
		mustRun(t, "kms", "init", "--provider", "aws", "--resource", awsRSAKey)
		got := stubProviderCreators(t, awsMLKEMKey)
		mustRun(t, "kms", "create", "--provider", "aws", "--algorithm", "ml-kem-768", "--add")
		if got.calls != 1 || got.aws.Algorithm != kms.MLKEM768 {
			t.Errorf("creator calls = %+v", *got)
		}
		if info, _, _ := kms.LoadPublicKey("envisible.pub"); info.Version() != 4 || info.Previous == nil {
			t.Errorf("descriptor = %+v", info)
		}
	})

	for name, c := range map[string]struct {
		setup func(t *testing.T)
		args  []string
		want  string
	}{
		"azure has no ML-KEM": {
			args: []string{"--provider", "azure", "--vault", "v", "--name", "n", "--algorithm", "ml-kem-768"},
			want: "no ML-KEM keys",
		},
		"unknown algorithm": {
			args: []string{"--provider", "aws", "--algorithm", "ml-kem-1024"},
			want: "unknown --algorithm",
		},
		"--add without ml-kem": {
			setup: func(t *testing.T) { mustRun(t, "kms", "init", "--provider", "aws", "--resource", awsRSAKey) },
			args:  []string{"--provider", "aws", "--add"},
			want:  "--algorithm ml-kem-768",
		},
		"ml-kem over a v2 key without --add": {
			setup: func(t *testing.T) { mustRun(t, "kms", "init", "--provider", "aws", "--resource", awsRSAKey) },
			args:  []string{"--provider", "aws", "--algorithm", "ml-kem-768"},
			want:  "Pass --add",
		},
		"anything over a v4 key": {
			setup: func(t *testing.T) { mustRun(t, "kms", "init", "--provider", "aws", "--resource", awsMLKEMKey) },
			args:  []string{"--provider", "aws"},
			want:  "already a v4 KMS key",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			withFakeMLKEMProvider(t, kms.AWS)
			if c.setup != nil {
				c.setup(t)
			}
			got := stubProviderCreators(t, awsMLKEMKey)
			_, _, err := runRoot(t, append([]string{"kms", "create"}, c.args...)...)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want it to contain %q", err, c.want)
			}
			if got.calls != 0 {
				t.Errorf("a refused kms create provisioned %d keys", got.calls)
			}
		})
	}
}

func TestKMSRotateRefusesV4(t *testing.T) {
	t.Run("from a v4 key", func(t *testing.T) {
		t.Chdir(t.TempDir())
		withFakeMLKEMProvider(t, kms.AWS)
		mustRun(t, "kms", "init", "--provider", "aws", "--resource", awsMLKEMKey)
		_, _, err := runRoot(t, "kms", "rotate", "--to", "arn:aws:kms:us-east-1:123456789012:key/mlkem-2")
		if err == nil || !strings.Contains(err.Error(), "only re-wraps v2") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("to an ML-KEM key", func(t *testing.T) {
		t.Chdir(t.TempDir())
		withFakeMLKEMProvider(t, kms.AWS)
		mustRun(t, "kms", "init", "--provider", "aws", "--resource", awsRSAKey)
		before := readFile(t, "envisible.pub")
		_, _, err := runRoot(t, "kms", "rotate", "--to", awsMLKEMKey)
		if err == nil || !strings.Contains(err.Error(), "kms init --add") {
			t.Errorf("err = %v", err)
		}
		if string(readFile(t, "envisible.pub")) != string(before) {
			t.Error("a refused rotate changed envisible.pub")
		}
	})
}

// keygen --add points a KMS project at the KMS path instead.
func TestKeygenAddOnAKMSProjectPointsAtKMSInitAdd(t *testing.T) {
	t.Chdir(t.TempDir())
	withFakeMLKEMProvider(t, kms.AWS)
	mustRun(t, "kms", "init", "--provider", "aws", "--resource", awsRSAKey)
	_, _, err := runRoot(t, "keygen", "--add")
	if err == nil || !strings.Contains(err.Error(), "kms init --add") {
		t.Errorf("err = %v", err)
	}
}

// decrypt, run and check --verify open a KMS file's values concurrently, so
// the wait is about one round trip rather than one per value.
func TestKMSCommandsOpenValuesConcurrently(t *testing.T) {
	t.Chdir(t.TempDir())
	f := withFakeMLKEMProvider(t, kms.AWS)
	mustRun(t, "kms", "init", "--provider", "aws", "--resource", awsMLKEMKey)
	var env strings.Builder
	for i := range 6 {
		env.WriteString("K" + string(rune('A'+i)) + "=ENC[value]\n")
	}
	writeFile(t, ".env", env.String(), 0o644)
	mustRun(t, "encrypt", "-i", ".env")

	for _, args := range [][]string{
		{"decrypt", "--strip", ".env"},
		{"run", "-f", ".env", "--", "true"},
		{"check", "--verify", ".env"},
	} {
		t.Run(args[0], func(t *testing.T) {
			f.barrier, f.inFlight, f.released, f.failed = 6, 0, make(chan struct{}), false
			if _, _, err := runRoot(t, args...); err != nil {
				t.Fatalf("%s: %v", args[0], err)
			}
		})
	}
}
