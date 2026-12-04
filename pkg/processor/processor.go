package processor

import (
	"bytes"
	"context"
	stdcrypto "crypto"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"

	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/nacl/secretbox"

	"github.com/rubysolo/envisible/pkg/crypto"
	"github.com/rubysolo/envisible/pkg/kms"
)

var versionPrefix = regexp.MustCompile(`^v\d+:`)

// ErrSkip signals that a Decryptor does not handle a particular marker version.
// Callers (including CompositeDecryptor) treat this as "fall through" rather than failure.
var ErrSkip = errors.New("marker version not handled")

// IsEncryptedInner reports whether the contents of an ENC[...] marker carry a
// version prefix (e.g. "v1:", "v2:", "v3:" or "v4:").
func IsEncryptedInner(inner string) bool {
	return versionPrefix.MatchString(inner)
}

// StructureCheck validates that the inner bytes of an ENC[...] marker are
// shaped correctly without actually decrypting. Catches truncation, base64
// corruption, and obvious format mismatches at zero KMS-call cost — that's
// the default `envisible check` behavior.
//
// For v2 markers, v2WrappedSize should be the registered key's RSA modulus
// size in bytes (256 for RSA-2048). If the caller doesn't know the registered
// key (e.g. envisible.pub is missing), pass 256 as a floor — markers smaller
// than that are definitely truncated regardless of the actual key size.
func StructureCheck(inner string, v2WrappedSize int) error {
	switch {
	case strings.HasPrefix(inner, "v1:"):
		data, err := base64.StdEncoding.DecodeString(inner[3:])
		if err != nil {
			return fmt.Errorf("v1: base64 decode: %w", err)
		}
		// ephemeral pubkey (32) + nonce (24) + box.Overhead (16) = 72 bytes minimum
		min := 32 + 24 + box.Overhead
		if len(data) < min {
			return fmt.Errorf("v1: ciphertext truncated (%d bytes, need at least %d)", len(data), min)
		}
		return nil
	case strings.HasPrefix(inner, "v2:"):
		data, err := base64.StdEncoding.DecodeString(inner[3:])
		if err != nil {
			return fmt.Errorf("v2: base64 decode: %w", err)
		}
		min := v2MinBlobLen(v2WrappedSize)
		if len(data) < min {
			return fmt.Errorf("v2: ciphertext truncated (%d bytes, need at least %d)", len(data), min)
		}
		return nil
	case strings.HasPrefix(inner, "v3:"):
		data, err := base64.StdEncoding.DecodeString(inner[3:])
		if err != nil {
			return fmt.Errorf("v3: base64 decode: %w", err)
		}
		if len(data) < crypto.V3Overhead {
			return fmt.Errorf("v3: ciphertext truncated (%d bytes, need at least %d)", len(data), crypto.V3Overhead)
		}
		return nil
	case strings.HasPrefix(inner, "v4:"):
		data, err := base64.StdEncoding.DecodeString(inner[3:])
		if err != nil {
			return fmt.Errorf("v4: base64 decode: %w", err)
		}
		if len(data) < crypto.V4Overhead {
			return fmt.Errorf("v4: ciphertext truncated (%d bytes, need at least %d)", len(data), crypto.V4Overhead)
		}
		return nil
	case versionPrefix.MatchString(inner):
		return fmt.Errorf("unknown marker version: %s", inner[:strings.Index(inner, ":")+1])
	default:
		return fmt.Errorf("not a versioned marker")
	}
}

// Encryptor produces the inner (version-prefixed) string for a plaintext value.
type Encryptor interface {
	EncryptValue(plaintext []byte) (inner string, err error)
}

// Decryptor recovers plaintext from the inner string of an ENC[...] marker.
// Implementations return ErrSkip when the version prefix does not match. The
// context is plumbed through so KMS-backed implementations can be canceled.
type Decryptor interface {
	DecryptMarker(ctx context.Context, inner string) (plaintext []byte, err error)
}

// NaclEncryptor emits v1: markers using NaCl sealed box.
type NaclEncryptor struct{ PublicKey [32]byte }

func (e NaclEncryptor) EncryptValue(plaintext []byte) (string, error) {
	ct, err := crypto.Encrypt(plaintext, e.PublicKey)
	if err != nil {
		return "", err
	}
	return "v1:" + ct, nil
}

// NaclDecryptor handles v1: markers using NaCl sealed box. ctx is accepted for
// interface conformance but unused — v1 decryption is purely local.
type NaclDecryptor struct{ PrivateKey [32]byte }

func (d NaclDecryptor) DecryptMarker(_ context.Context, inner string) ([]byte, error) {
	if !strings.HasPrefix(inner, "v1:") {
		return nil, ErrSkip
	}
	return crypto.Decrypt(inner[3:], d.PrivateKey)
}

// HPKEEncryptor emits v3: markers: base64( enc || ciphertext ) from one HPKE
// seal per value, so every marker carries its own key material and needs only
// the public key to write.
type HPKEEncryptor struct{ PublicKey crypto.V3PublicKey }

func (e HPKEEncryptor) EncryptValue(plaintext []byte) (string, error) {
	blob, err := crypto.SealV3(e.PublicKey, plaintext)
	if err != nil {
		return "", err
	}
	return "v3:" + base64.StdEncoding.EncodeToString(blob), nil
}

// HPKEDecryptor handles v3: markers. Like v1, decryption is purely local.
type HPKEDecryptor struct{ PrivateKey crypto.V3PrivateKey }

func (d HPKEDecryptor) DecryptMarker(_ context.Context, inner string) ([]byte, error) {
	if !strings.HasPrefix(inner, "v3:") {
		return nil, ErrSkip
	}
	blob, err := base64.StdEncoding.DecodeString(inner[3:])
	if err != nil {
		return nil, fmt.Errorf("v3: base64 decode: %w", err)
	}
	return crypto.OpenV3(d.PrivateKey, blob)
}

// KEMEncryptor emits v4: markers: base64( enc || ciphertext ) from one HPKE
// seal with ML-KEM-768 per value. Like v2 and v3 it needs only the public key,
// so `set` works without KMS access.
type KEMEncryptor struct{ PublicKey *mlkem.EncapsulationKey768 }

func (e KEMEncryptor) EncryptValue(plaintext []byte) (string, error) {
	blob, err := crypto.SealV4(e.PublicKey, plaintext)
	if err != nil {
		return "", err
	}
	return "v4:" + base64.StdEncoding.EncodeToString(blob), nil
}

// KEMDecapsulator is a remote ML-KEM decapsulation, normally a cloud KMS call
// (kms.Decapsulator satisfies it).
type KEMDecapsulator interface {
	Decapsulate(ctx context.Context, ciphertext []byte) ([]byte, error)
}

// KEMDecryptor handles v4: markers. Each marker costs one KMS call: every
// value carries its own encapsulation, so there is nothing to cache.
type KEMDecryptor struct {
	PublicKey *mlkem.EncapsulationKey768
	KMS       KEMDecapsulator
}

func (d KEMDecryptor) DecryptMarker(ctx context.Context, inner string) ([]byte, error) {
	if !strings.HasPrefix(inner, "v4:") {
		return nil, ErrSkip
	}
	blob, err := base64.StdEncoding.DecodeString(inner[3:])
	if err != nil {
		return nil, fmt.Errorf("v4: base64 decode: %w", err)
	}
	return crypto.OpenV4(kmsDecapsulator{ctx: ctx, d: d}, blob)
}

// kmsDecapsulator adapts a KEMDecryptor to crypto.Decapsulator, which has no
// context parameter, for the length of one DecryptMarker call.
type kmsDecapsulator struct {
	ctx context.Context
	d   KEMDecryptor
}

func (k kmsDecapsulator) Encapsulator() stdcrypto.Encapsulator { return k.d.PublicKey }

func (k kmsDecapsulator) Decapsulate(ct []byte) ([]byte, error) {
	ss, err := k.d.KMS.Decapsulate(k.ctx, ct)
	if err != nil {
		return nil, &crypto.DecapsulateError{Err: err}
	}
	return ss, nil
}

// v2NonceLen is the secretbox nonce length in a v2 blob.
const v2NonceLen = 24

// v2MinBlobLen is the length of the smallest valid v2 blob for a wrapped data
// key of wrappedSize bytes:
//
//	wrapped_DK[wrappedSize] || nonce[24] || secretbox_ct
//
// where secretbox_ct is at least secretbox.Overhead (16) bytes, the ciphertext
// of an empty plaintext. Decrypt, the structure check and rewrap all reject
// anything shorter; they share this so the three cannot drift apart.
func v2MinBlobLen(wrappedSize int) int {
	return wrappedSize + v2NonceLen + secretbox.Overhead
}

// EnvelopeEncryptor emits v2: markers via per-value envelope:
//
//	wire = base64( wrap(DK) || nonce[24] || secretbox.Seal(plaintext, nonce, DK) )
//
// Each value gets a fresh 32-byte data key, sealed locally with NaCl secretbox.
// The data key is then wrapped with the KMS public key via local RSA-OAEP — no
// network at encrypt time.
type EnvelopeEncryptor struct{ wrapper kms.Wrapper }

func NewEnvelopeEncryptor(w kms.Wrapper) *EnvelopeEncryptor {
	return &EnvelopeEncryptor{wrapper: w}
}

func (e *EnvelopeEncryptor) EncryptValue(plaintext []byte) (string, error) {
	var dk [32]byte
	if _, err := io.ReadFull(rand.Reader, dk[:]); err != nil {
		return "", fmt.Errorf("envelope: read data key: %w", err)
	}
	var nonce [24]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return "", fmt.Errorf("envelope: read nonce: %w", err)
	}
	wrapped, err := e.wrapper.Wrap(dk[:])
	if err != nil {
		return "", fmt.Errorf("envelope: wrap data key: %w", err)
	}
	ct := secretbox.Seal(nil, plaintext, &nonce, &dk)

	blob := make([]byte, 0, len(wrapped)+len(nonce)+len(ct))
	blob = append(blob, wrapped...)
	blob = append(blob, nonce[:]...)
	blob = append(blob, ct...)
	return "v2:" + base64.StdEncoding.EncodeToString(blob), nil
}

// EnvelopeDecryptor consumes v2: markers, calling the configured Unwrapper to
// recover the data key for each value. Within the lifetime of one decryptor, the
// same wrapped data key resolves to the same plaintext DK via an internal cache —
// cheap insurance against duplicate ENC[...] blocks paying a second KMS call.
type EnvelopeDecryptor struct {
	unwrapper   kms.Unwrapper
	wrappedSize int

	mu    sync.Mutex
	cache map[string][]byte
}

func NewEnvelopeDecryptor(u kms.Unwrapper, wrappedSize int) *EnvelopeDecryptor {
	return &EnvelopeDecryptor{
		unwrapper:   u,
		wrappedSize: wrappedSize,
		cache:       map[string][]byte{},
	}
}

func (d *EnvelopeDecryptor) DecryptMarker(ctx context.Context, inner string) ([]byte, error) {
	if !strings.HasPrefix(inner, "v2:") {
		return nil, ErrSkip
	}
	blob, err := base64.StdEncoding.DecodeString(inner[3:])
	if err != nil {
		return nil, fmt.Errorf("envelope: base64 decode: %w", err)
	}
	const nonceLen = v2NonceLen
	minLen := v2MinBlobLen(d.wrappedSize)
	if len(blob) < minLen {
		return nil, fmt.Errorf("envelope: ciphertext too short (%d < %d)", len(blob), minLen)
	}

	wrapped := blob[:d.wrappedSize]
	var nonce [24]byte
	copy(nonce[:], blob[d.wrappedSize:d.wrappedSize+nonceLen])
	ct := blob[d.wrappedSize+nonceLen:]

	dkBytes, err := d.unwrapCached(ctx, wrapped)
	if err != nil {
		return nil, err
	}
	var dk [32]byte
	copy(dk[:], dkBytes)

	pt, ok := secretbox.Open(nil, ct, &nonce, &dk)
	if !ok {
		return nil, errors.New("envelope: secretbox open failed (corrupt or wrong key)")
	}
	return pt, nil
}

func (d *EnvelopeDecryptor) unwrapCached(ctx context.Context, wrapped []byte) ([]byte, error) {
	key := string(wrapped)
	d.mu.Lock()
	if cached, ok := d.cache[key]; ok {
		d.mu.Unlock()
		return cached, nil
	}
	d.mu.Unlock()

	dk, err := d.unwrapper.Unwrap(ctx, wrapped)
	if err != nil {
		return nil, fmt.Errorf("envelope: unwrap data key: %w", err)
	}

	d.mu.Lock()
	d.cache[key] = dk
	d.mu.Unlock()
	return dk, nil
}

// MarkerVersion returns the version prefix of a ciphertext marker's inner
// text, without the colon ("v3" for "v3:..."), or "" if it has none.
func MarkerVersion(inner string) string {
	if !versionPrefix.MatchString(inner) {
		return ""
	}
	return inner[:strings.Index(inner, ":")]
}

// versionHandler is implemented by the decryptors in this package. Every one
// of them chooses markers by version prefix alone, so it can say which
// versions it opens without decrypting anything — and, for v2, without a KMS
// call.
type versionHandler interface {
	HandlesVersion(version string) bool
}

// Handles reports whether dec can open markers of the given version (for
// example "v3"). A Decryptor from outside this package that doesn't say is
// assumed to handle everything, which is what it did before this existed.
func Handles(dec Decryptor, version string) bool {
	if h, ok := dec.(versionHandler); ok {
		return h.HandlesVersion(version)
	}
	return true
}

func (NaclDecryptor) HandlesVersion(v string) bool      { return v == "v1" }
func (*EnvelopeDecryptor) HandlesVersion(v string) bool { return v == "v2" }
func (HPKEDecryptor) HandlesVersion(v string) bool      { return v == "v3" }
func (KEMDecryptor) HandlesVersion(v string) bool       { return v == "v4" }

func (c CompositeDecryptor) HandlesVersion(v string) bool {
	for _, d := range c.Decryptors {
		if Handles(d, v) {
			return true
		}
	}
	return false
}

// Unopenable returns the effective ciphertext markers in content whose version
// dec cannot open. Read paths would otherwise pass such a marker through
// as-is, and `run` would hand the ciphertext to the child as its value.
func Unopenable(content []byte, dec Decryptor) []Marker {
	markers, _ := Scan(content)
	var out []Marker
	for _, m := range markers {
		if m.Encrypted && !Handles(dec, MarkerVersion(m.Raw)) {
			out = append(out, m)
		}
	}
	return out
}

// CompositeDecryptor tries each decryptor in order; ErrSkip falls through.
// The first non-skip result (success or hard error) is returned. This is how
// mixed v1/v2 files are supported — pass a NaclDecryptor and an EnvelopeDecryptor.
type CompositeDecryptor struct{ Decryptors []Decryptor }

func (c CompositeDecryptor) DecryptMarker(ctx context.Context, inner string) ([]byte, error) {
	for _, d := range c.Decryptors {
		pt, err := d.DecryptMarker(ctx, inner)
		if errors.Is(err, ErrSkip) {
			continue
		}
		return pt, err
	}
	return nil, ErrSkip
}

// EncryptContent scans for ENC[plaintext] markers and rewrites each to ENC[<inner>]
// using enc. Already-encrypted markers (any ENC[vN:...]) are left untouched, which
// makes the operation idempotent and preserves foreign-version ciphertexts. Markers
// appearing inside a comment (a '#' at line start or preceded by whitespace, in the
// YAML/TOML/.env convention) are also left alone so old values kept for reference
// don't get silently re-encrypted.
//
// Malformed marker tokens are reported by EncryptContentWithDefects; this
// wrapper discards them.
func EncryptContent(content []byte, enc Encryptor) ([]byte, error) {
	out, _, err := EncryptContentWithDefects(content, enc)
	return out, err
}

// EncryptContentWithDefects is EncryptContent plus the defects the scanner
// found outside comments. Write paths (`encrypt`, `edit`) turn a non-empty
// defect list into a hard error rather than writing a file whose markers do not
// mean what they look like.
func EncryptContentWithDefects(content []byte, enc Encryptor) ([]byte, []Defect, error) {
	return encryptContent(content, enc, nil)
}

// Originals maps a plaintext that DecryptForEdit opened to the ciphertext
// (a marker's inner "vN:..." string) it was opened from.
type Originals map[string]string

// DecryptForEdit is the first half of an `edit` round trip: it decrypts with
// markers kept, exactly as DecryptContentWithDefects(..., true) does, and also
// records which ciphertext each plaintext came from. Pass the Originals to
// EncryptAfterEdit so values the user did not change keep their ciphertext.
func DecryptForEdit(ctx context.Context, content []byte, dec Decryptor) ([]byte, Originals, []Defect, error) {
	originals := Originals{}
	out, defects, err := decryptContent(ctx, content, dec, true, originals)
	return out, originals, defects, err
}

// EncryptAfterEdit is the second half of an `edit` round trip. A plaintext
// marker whose value is byte-identical to one DecryptForEdit opened is written
// back with that original ciphertext; only new or changed values are
// encrypted, in whatever format enc writes.
//
// Re-encrypting unchanged values would make every edit look like it changed
// every secret, and once a newer format exists it would silently convert the
// whole file to it — the migration ADR 0002 rules out. Matching is by value,
// not position, because an edit can move lines; two markers sharing a value
// may end up sharing a ciphertext, which reveals nothing the plaintext file
// did not.
func EncryptAfterEdit(content []byte, enc Encryptor, originals Originals) ([]byte, []Defect, error) {
	return encryptContent(content, enc, originals)
}

func encryptContent(content []byte, enc Encryptor, originals Originals) ([]byte, []Defect, error) {
	markers, defects := Scan(content)

	var (
		out     bytes.Buffer
		lastErr error
		cursor  int
	)
	out.Grow(len(content))
	for _, m := range markers {
		if m.Encrypted {
			continue
		}
		inner, kept := originals[m.Value]
		if !kept {
			var err error
			inner, err = enc.EncryptValue([]byte(m.Value))
			if err != nil {
				lastErr = err
				continue
			}
		}
		out.Write(content[cursor:m.Start])
		out.WriteString(wrapMarker(inner))
		cursor = m.End
	}
	out.Write(content[cursor:])
	return out.Bytes(), defects, lastErr
}

// DecryptContent scans for ENC[vN:...] markers and rewrites each using dec.
// If keepMarkers is true, the result wraps the plaintext back in ENC[...]; otherwise
// the wrapper is stripped. Markers the decryptor doesn't recognize (ErrSkip) are left
// untouched, which lets mixed v1/v2 files round-trip safely. Markers inside comments
// are also skipped — mirroring EncryptContent — so a ciphertext kept in a comment for
// reference is never sent to the KMS and never leaked back into the comment text.
//
// With keepMarkers, the plaintext is re-escaped on the way out, so an `edit`
// round-trip is lossless for values containing '[', ']' or '\\'.
func DecryptContent(ctx context.Context, content []byte, dec Decryptor, keepMarkers bool) ([]byte, error) {
	out, _, err := DecryptContentWithDefects(ctx, content, dec, keepMarkers)
	return out, err
}

// DecryptContentWithDefects is DecryptContent plus the defects the scanner
// found outside comments. Read paths (`decrypt`, `run`) warn on them and carry
// on: a stray ENC[ in a config file must not take down a deploy.
func DecryptContentWithDefects(ctx context.Context, content []byte, dec Decryptor, keepMarkers bool) ([]byte, []Defect, error) {
	return decryptContent(ctx, content, dec, keepMarkers, nil)
}

// decryptContent records each opened marker's ciphertext in originals when it
// is non-nil. The first ciphertext seen for a plaintext wins; any of them
// decrypts to the same value.
func decryptContent(ctx context.Context, content []byte, dec Decryptor, keepMarkers bool, originals Originals) ([]byte, []Defect, error) {
	markers, defects := Scan(content)
	dec = Prefetch(ctx, dec, markers)

	var (
		out     bytes.Buffer
		lastErr error
		cursor  int
	)
	out.Grow(len(content))
	for _, m := range markers {
		if !m.Encrypted {
			continue
		}
		plaintext, err := dec.DecryptMarker(ctx, m.Raw)
		if errors.Is(err, ErrSkip) {
			continue
		}
		if err != nil {
			lastErr = err
			continue
		}
		replacement := string(plaintext)
		if originals != nil {
			if _, seen := originals[replacement]; !seen {
				originals[replacement] = m.Raw
			}
		}
		if keepMarkers {
			replacement = wrapMarker(escapeMarkerValue(replacement))
		}
		out.Write(content[cursor:m.Start])
		out.WriteString(replacement)
		cursor = m.End
	}
	out.Write(content[cursor:])
	return out.Bytes(), defects, lastErr
}
