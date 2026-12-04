package processor

import (
	"context"
	"sync"
)

// MaxConcurrentDecrypts caps how many markers are opened at once. With a KMS
// key every marker is a network call, so opening them one after another made
// a file's decrypt time the sum of its round trips. The cap keeps a large file
// under KMS request-rate limits.
const MaxConcurrentDecrypts = 16

// Prefetch opens every encrypted marker in markers concurrently, at most
// MaxConcurrentDecrypts at a time, and returns a Decryptor that answers from
// those results. The callers' loops stay as they were, sequential and in file
// order, so output, error order and ErrSkip handling don't change; only the
// waiting overlaps. Identical markers are opened once.
//
// A result, including an error, is only returned when the caller asks for that
// marker, so a marker the caller never uses can't fail the operation. Markers
// it wasn't given fall through to dec.
func Prefetch(ctx context.Context, dec Decryptor, markers []Marker) Decryptor {
	var inners []string
	seen := map[string]bool{}
	for _, m := range markers {
		if m.Encrypted && !seen[m.Raw] {
			seen[m.Raw] = true
			inners = append(inners, m.Raw)
		}
	}
	if len(inners) < 2 {
		return dec
	}

	p := &prefetched{dec: dec, results: make(map[string]prefetchResult, len(inners))}
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		sem = make(chan struct{}, MaxConcurrentDecrypts)
	)
	for _, inner := range inners {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			pt, err := dec.DecryptMarker(ctx, inner)
			mu.Lock()
			p.results[inner] = prefetchResult{pt, err}
			mu.Unlock()
		}()
	}
	wg.Wait()
	return p
}

type prefetchResult struct {
	plaintext []byte
	err       error
}

type prefetched struct {
	dec     Decryptor
	results map[string]prefetchResult
}

func (p *prefetched) DecryptMarker(ctx context.Context, inner string) ([]byte, error) {
	if r, ok := p.results[inner]; ok {
		return r.plaintext, r.err
	}
	return p.dec.DecryptMarker(ctx, inner)
}

// HandlesVersion forwards to the wrapped decryptor, so Handles and
// Unopenable see through the wrapper.
func (p *prefetched) HandlesVersion(v string) bool { return Handles(p.dec, v) }
