package processor

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// gateDecryptor stands in for a KMS: each call blocks until `want` calls are
// in flight at once, or fails after a timeout. Decrypting markers one at a
// time can never get two calls in flight, so a sequential path fails these
// tests deterministically, with no reliance on wall-clock speed.
type gateDecryptor struct {
	want int

	mu       sync.Mutex
	inFlight int
	maxSeen  int
	calls    map[string]int
	released chan struct{}
	once     sync.Once
	failed   bool // after one timeout, every later call fails at once
}

func newGate(want int) *gateDecryptor {
	return &gateDecryptor{want: want, calls: map[string]int{}, released: make(chan struct{})}
}

func (g *gateDecryptor) DecryptMarker(_ context.Context, inner string) ([]byte, error) {
	if !strings.HasPrefix(inner, "v4:") {
		return nil, ErrSkip
	}
	g.mu.Lock()
	if g.failed {
		g.mu.Unlock()
		return nil, errors.New("markers are being opened one at a time")
	}
	g.calls[inner]++
	g.inFlight++
	g.maxSeen = max(g.maxSeen, g.inFlight)
	if g.inFlight >= g.want {
		g.once.Do(func() { close(g.released) })
	}
	g.mu.Unlock()

	defer func() {
		g.mu.Lock()
		g.inFlight--
		g.mu.Unlock()
	}()
	select {
	case <-g.released:
	case <-time.After(5 * time.Second):
		g.mu.Lock()
		g.failed = true
		g.mu.Unlock()
		return nil, fmt.Errorf("only %d calls ever in flight together, want %d: markers are being opened one at a time", g.maxSeen, g.want)
	}
	if strings.HasSuffix(inner, "BAD") {
		return nil, errors.New("kms: AccessDenied for " + inner)
	}
	return []byte("pt-" + strings.TrimPrefix(inner, "v4:")), nil
}

// envFile has n v4 markers, one per line, in a shape both decrypt and run read.
func envFile(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "K%d=ENC[v4:%04d]\n", i, i)
	}
	return b.String()
}

// The regression: `decrypt` and `run` must open markers concurrently, so a
// KMS-backed file costs about one round trip, not one per value.
func TestDecryptOpensMarkersConcurrently(t *testing.T) {
	g := newGate(8)
	out, err := DecryptContent(context.Background(), []byte(envFile(8)), g, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "K0=pt-0000\n") || !strings.Contains(string(out), "K7=pt-0007\n") {
		t.Errorf("output = %q", out)
	}
}

func TestRunOpensMarkersConcurrently(t *testing.T) {
	g := newGate(8)
	env, err := ExtractEnv(context.Background(), []byte(envFile(8)), g)
	if err != nil {
		t.Fatal(err)
	}
	if env["K0"] != "pt-0000" || env["K7"] != "pt-0007" {
		t.Errorf("env = %v", env)
	}
}

// Concurrency is capped, so a large file doesn't hit KMS rate limits, and the
// output keeps file order.
func TestPrefetchIsCappedAndKeepsOrder(t *testing.T) {
	n := 3*MaxConcurrentDecrypts + 5
	g := newGate(MaxConcurrentDecrypts)
	out, err := DecryptContent(context.Background(), []byte(envFile(n)), g, false)
	if err != nil {
		t.Fatal(err)
	}
	if g.maxSeen != MaxConcurrentDecrypts {
		t.Errorf("max in flight = %d, want exactly %d", g.maxSeen, MaxConcurrentDecrypts)
	}
	var want strings.Builder
	for i := range n {
		fmt.Fprintf(&want, "K%d=pt-%04d\n", i, i)
	}
	if string(out) != want.String() {
		t.Error("output is not in file order")
	}
}

// Identical markers are opened once; errors and skipped versions come back
// exactly as the sequential loop reported them.
func TestPrefetchDedupesAndKeepsErrors(t *testing.T) {
	g := newGate(2)
	content := "A=ENC[v4:SAME]\nB=ENC[v4:SAME]\nC=ENC[v4:BAD]\nD=ENC[v3:other]\n"
	out, err := DecryptContent(context.Background(), []byte(content), g, false)
	if err == nil || !strings.Contains(err.Error(), "AccessDenied for v4:BAD") {
		t.Fatalf("err = %v, want the failing marker's error", err)
	}
	if g.calls["v4:SAME"] != 1 {
		t.Errorf("identical marker opened %d times, want 1", g.calls["v4:SAME"])
	}
	if want := "A=pt-SAME\nB=pt-SAME\nC=ENC[v4:BAD]\nD=ENC[v3:other]\n"; string(out) != want {
		t.Errorf("output = %q, want %q", out, want)
	}
	markers, _ := Scan([]byte("A=ENC[v4:AAAA]\nB=ENC[v4:AAAB]\n"))
	if p := Prefetch(context.Background(), KEMDecryptor{}, markers); !Handles(p, "v4") || Handles(p, "v3") {
		t.Error("Prefetch hides the wrapped decryptor's versions")
	}
}
