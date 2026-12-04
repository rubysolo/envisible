# Wire-format exemplars

**A failing exemplar test means the wire format changed; fix the code, never the
exemplar. Add a new exemplar only alongside a new format version.**

These files are ciphertext written by old releases of envisible, plus the fixed
keys that open it. `exemplar_test.go` decrypts them on every `go test ./...`,
which is the only test in the repo that holds bytes today's encoder did not
produce. Every other test encrypts and decrypts with the same build, so a change
that moves the encoder and the decoder together passes all of them and strands
every file ever committed.

| file | what it is |
|------|------------|
| `exemplars.env` | one `v1:` marker written by `v0.0.1` (c7038ff) and one `v2:` marker written by `v0.0.5` (9eec89c) |
| `exemplar_v1.key` | the NaCl private key the v1 marker is sealed to (base64, as `keygen` writes it) |
| `exemplar_v2_rsa.pem` | the RSA-2048 private key (PKCS#8) the v2 data key is wrapped to; it stands in for a cloud KMS key |
| `exemplar_v3.env` | one `v3:` marker written by the first v3 encoder, commit e97e8b9 (kept in its own file so the v1/v2 tests above are untouched) |
| `exemplar_v3.key` | the v3 private key line (`v3:` + base64 32-byte X-Wing seed) the v3 marker is sealed to |
| `exemplar_v4.env` | one `v4:` marker written by the first v4 encoder, commit ad47b7a |
| `exemplar_v4.key` | base64 of the 64-byte ML-KEM-768 seed the v4 marker is sealed to. In real use this key lives in AWS or Google Cloud KMS; here it stands in for the KMS so the test can decapsulate locally |

The keys are test-only. They were generated for this directory, have never
protected anything, and are the only `*.key` / `*.pem` / `*.env` files exempted
from the repo's `.gitignore`.

## Never regenerate

One exemplar per format *version*, not per release: `pkg/crypto/crypto.go` is
byte-identical from `v0.0.1` through `v0.0.7`, so a second v1 exemplar would be
the same evidence twice. Each one comes from the **first release that wrote that
format**, which makes it evidence about files in the wild rather than a
restatement of today's code. Regenerating one with the current tree would
destroy exactly that property. The `v3:` and `v4:` exemplars were added with their formats
themselves; the v1 and v2 exemplars were left alone.

## Plaintexts

All four values carry a NUL, multi-byte UTF-8, a `]`, a `[` and a newline, so
decrypting them also exercises today's output escaping. As Go string literals:

```go
"v1 exemplar: nul=\x00 utf8=héllo-日本語 bracket=a]b[c\nsecond line"
"v2 exemplar: nul=\x00 utf8=héllo-日本語 bracket=a]b[c\nsecond line"
"v3 exemplar: nul=\x00 utf8=héllo-日本語 bracket=a]b[c\nsecond line"
"v4 exemplar: nul=\x00 utf8=héllo-日本語 bracket=a]b[c\nsecond line"
```

## How they were produced

Each tag was extracted with `git archive <tag> | tar -x -C <dir>` and a
throwaway module outside the repo pointed at it with a `replace` directive, so
the encoder that ran is the tagged source and nothing else. The generators call
the encryptors directly rather than the CLI: both tags predate the marker
scanner, so their CLIs cannot express a plaintext containing `]` or a newline.
The ciphertext is the same either way.

Each generator printed the marker inner (`v1:...` / `v2:...`); the surrounding
`NAME=` and marker brackets in `exemplars.env` were added around that output
unchanged. The generators are recorded here and deliberately not committed as
code. Built with go1.27.1.

### v1, from `v0.0.1`

```
module exemplargen

go 1.24.0

require github.com/rubysolo/envisible v0.0.1

require (
	golang.org/x/crypto v0.47.0 // indirect
	golang.org/x/sys v0.40.0 // indirect
)

replace github.com/rubysolo/envisible => ../v001
```

```go
// Generates the v1 exemplar with envisible v0.0.1's own encoder.
package main

import (
	"fmt"
	"os"

	"github.com/rubysolo/envisible/pkg/crypto"
)

const plaintext = "v1 exemplar: nul=\x00 utf8=héllo-日本語 bracket=a]b[c\nsecond line"

func main() {
	pub, priv, err := crypto.GenerateKeypair()
	if err != nil {
		panic(err)
	}
	ct, err := crypto.Encrypt([]byte(plaintext), pub)
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile("exemplar_v1.key", []byte(crypto.EncodeKey(priv)), 0o600); err != nil {
		panic(err)
	}
	// The marker inner: the version prefix plus the encoder's base64 output.
	fmt.Println("v1:" + ct)
}
```

### v2, from `v0.0.5`

```
module exemplargen

go 1.25.0

require github.com/rubysolo/envisible v0.0.5

require (
	golang.org/x/crypto v0.51.0 // indirect
	golang.org/x/sys v0.44.0 // indirect
)

replace github.com/rubysolo/envisible => ../v005
```

```go
// Generates the v2 exemplar with envisible v0.0.5's own encoder.
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"

	"github.com/rubysolo/envisible/pkg/kms"
	"github.com/rubysolo/envisible/pkg/processor"
)

const plaintext = "v2 exemplar: nul=\x00 utf8=héllo-日本語 bracket=a]b[c\nsecond line"

func main() {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		panic(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile("exemplar_v2_rsa.pem", keyPEM, 0o600); err != nil {
		panic(err)
	}
	// kms.NewRSAWrapper is the RSA-OAEP-SHA256 wrapper every provider shares.
	enc := processor.NewEnvelopeEncryptor(kms.NewRSAWrapper(&priv.PublicKey))
	inner, err := enc.EncryptValue([]byte(plaintext))
	if err != nil {
		panic(err)
	}
	// EncryptValue already returns the full marker inner, "v2:" included.
	fmt.Println(inner)
}
```

### v3, from e97e8b9

The v3 format was introduced on a branch, so its exemplar comes from the commit
that first contained the encoder rather than from a tag. That commit is what
the first v3 release ships, so the exemplar is still evidence about files in the
wild. `git archive e97e8b9 | tar -x -C ../src`, then:

```
module exemplargen

go 1.26.0

require github.com/rubysolo/envisible v0.0.0

replace github.com/rubysolo/envisible => ../src
```

```go
// Generates the v3 exemplar with the first v3 encoder (envisible e97e8b9).
package main

import (
	"fmt"
	"os"

	"github.com/rubysolo/envisible/pkg/crypto"
	"github.com/rubysolo/envisible/pkg/processor"
)

const plaintext = "v3 exemplar: nul=\x00 utf8=héllo-日本語 bracket=a]b[c\nsecond line"

func main() {
	pub, priv, err := crypto.GenerateV3Keypair()
	if err != nil {
		panic(err)
	}
	line, err := crypto.EncodeV3PrivateKey(priv)
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile("exemplar_v3.key", []byte(line+"\n"), 0o600); err != nil {
		panic(err)
	}
	inner, err := processor.HPKEEncryptor{PublicKey: pub}.EncryptValue([]byte(plaintext))
	if err != nil {
		panic(err)
	}
	// EncryptValue already returns the full marker inner, "v3:" included.
	fmt.Println(inner)
}
```

The marker inner went into `exemplar_v3.env` as `EXEMPLAR_V3=ENC[<inner>]`,
unchanged. Built with go1.27.1.

### v4, from ad47b7a

Like v3, introduced on a branch: `git archive ad47b7a | tar -x -C ../src`, the
same `go.mod` as for v3, then:

```go
// Generates the v4 exemplar with the first v4 encoder (envisible ad47b7a).
package main

import (
	"crypto/mlkem"
	"encoding/base64"
	"fmt"
	"os"

	"github.com/rubysolo/envisible/pkg/processor"
)

const plaintext = "v4 exemplar: nul=\x00 utf8=héllo-日本語 bracket=a]b[c\nsecond line"

func main() {
	// Stands in for the KMS key: the 64-byte ML-KEM-768 seed, so the test
	// can decapsulate locally.
	k, err := mlkem.GenerateKey768()
	if err != nil {
		panic(err)
	}
	seed := base64.StdEncoding.EncodeToString(k.Bytes())
	if err := os.WriteFile("exemplar_v4.key", []byte(seed+"\n"), 0o600); err != nil {
		panic(err)
	}
	inner, err := processor.KEMEncryptor{PublicKey: k.EncapsulationKey()}.EncryptValue([]byte(plaintext))
	if err != nil {
		panic(err)
	}
	// EncryptValue already returns the full marker inner, "v4:" included.
	fmt.Println(inner)
}
```

The marker inner went into `exemplar_v4.env` as `EXEMPLAR_V4=ENC[<inner>]`,
unchanged. Built with go1.27.1.

## One-time cross-check against `v0.0.7`

`pkg/processor/processor.go` changed between `v0.0.5` and `v0.0.7`, so when the
exemplars were generated they were also decrypted with `v0.0.7` (01bf6de), the
last release before the marker scanner:

- the `v0.0.7` binary, `envisible decrypt --key exemplar_v1.key`, recovered the
  v1 plaintext;
- `v0.0.7`'s `CompositeDecryptor{NaclDecryptor, EnvelopeDecryptor}`, driven from
  a scratch module with an RSA-OAEP-SHA256 unwrapper over `exemplar_v2_rsa.pem`,
  recovered both. The v2 half could not go through the binary: its CLI only
  unwraps through a cloud KMS.
