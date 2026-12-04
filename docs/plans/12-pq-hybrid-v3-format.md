# Plan 12 — A post-quantum `v3:` format for local keys

**Kind:** feature, **security** (new wire format)
**Status:** done (follow-ups below)
**Depends on:** [ADR 0002](../adr/0002-no-format-migration-command.md) (no format-migration
command); 07 (wire-format exemplars, landed)

---

## Problem

Both wire formats wrap their per-value key with public-key crypto that a large quantum
computer breaks:

| Format | Key wrap | Payload | Breakable by a quantum computer? |
|---|---|---|---|
| `v1:` | X25519 (NaCl box) | XSalsa20-Poly1305 | **yes**, via the wrap |
| `v2:` | RSA-OAEP-SHA256-2048 | XSalsa20-Poly1305 (secretbox) | **yes**, via the wrap |

The payload layer is fine. 256-bit symmetric keys survive Grover's algorithm. The problem
is the wrap, and envisible's ciphertext is built to be committed, often publicly. That is
the harvest-now-decrypt-later case: anyone can copy the ciphertext today and open it once a
large enough quantum computer exists. NSA's CNSA 2.0 timeline and the general push to move
to post-quantum crypto now both point the same way.

This plan adds a hybrid post-quantum format for **local keys**. KMS-backed keys are a
separate plan (see Follow-ups), because provider support is uneven.

## Decisions already made

- **One KEM encapsulation per value, about 1.5 KB per marker.** Each marker carries its own
  1,120-byte `enc`, produced offline from the public key, and decrypts on its own. This is
  the same structure as v1 (a 32-byte ephemeral key per marker) and v2 (a 256-byte wrapped
  data key per marker), with heavier key material. The alternative, one encapsulation per
  file stored in a header, shrinks markers to about 100 chars but means adding a value needs
  the *private* key.
  That breaks "encrypt with `envisible.pub` alone", which `set` and the no-decrypt
  developer workflow rely on. Long lines are a cost, not a security issue.
- **ML-KEM-768 + X25519**, not ML-KEM-1024 + P-384. It's the general-purpose recommendation
  and the TLS hybrid. CNSA 2.0 alignment isn't a goal: it applies to US national security
  systems, and CNSA itself specifies pure ML-KEM-1024 anyway.
- **No migration command** ([ADR 0002](../adr/0002-no-format-migration-command.md)). Legacy
  markers become v3 when their credential is rotated and rewritten with `set`. Nothing in
  this plan may re-encrypt an existing value as a side effect (see step 1).

## Goals

1. `keygen` produces a v3 keypair by default. `encrypt`, `set` and `edit` write `ENC[v3:...]`
   when `envisible.pub` is a v3 key.
2. `decrypt`, `run`, `edit` and `check --verify` open v1 and v3 markers in the same file, and
   v2 too where a KMS descriptor is configured.
3. One project can hold the v1 and v3 private keys together while its secrets are rotated
   over time.
4. `check --min-version v3` lists every marker older than v3, so CI can track what's left and
   block new legacy markers.
5. `edit` stops re-encrypting values that didn't change (a prerequisite, see step 1).
6. Older envisible binaries fail **loudly** on v3 markers and keys, never silently.

### Non-goals

- KMS-backed v3 (Follow-ups).
- Any command that converts existing markers (ADR 0002).
- Cryptographic agility inside v3. The suite is fixed by the version prefix. A different
  suite would be `v4:`.
- Removing v1 or v2. Reading them stays supported indefinitely.

## Design

### Primitive: HPKE with X-Wing, from the standard library

Go 1.26 added `crypto/hpke` (go#75300), with `MLKEM768X25519()`: the X-Wing hybrid KEM,
HPKE KEM ID `0x647a`. Using it means envisible implements **no cryptographic combiner of its
own**. The KEM, key schedule and AEAD are all standard library code following RFC 9180.

Fixed suite for `v3:`:

| Component | Choice |
|---|---|
| KEM | `hpke.MLKEM768X25519()` |
| KDF | `hpke.HKDFSHA256()` |
| AEAD | `hpke.ChaCha20Poly1305()` |
| `info` | the ASCII bytes `envisible v3` (domain separation) |

`hpke.Seal` is single-shot: the encapsulated key and the ciphertext are authenticated
together. That removes the v2 caveat in the README, where the wrap and the payload "aren't
authenticated as a unit".

**Toolchain:** `go.mod` moves from `go 1.25.0` to `go 1.26.0`. CI's matrix is
`stable` / `oldstable`, currently 1.27 and 1.26, so both already have `crypto/hpke`.

### Measured sizes

Measured with Go 1.27.1, not taken from the spec:

| Item | Bytes | Base64 |
|---|---|---|
| Private key (X-Wing seed) | 32 | 44 chars, the same as v1 |
| Public key | 1,216 | 1,624 chars |
| Per-value overhead (`enc` + AEAD tag) | 1,136 | — |
| `ENC[v3:...]` holding a 7-byte secret | — | **1,532 chars** |

### Wire format

```
ENC[v3:base64( enc || ciphertext )]
  enc        = 1,120 bytes   (X-Wing encapsulated key)
  ciphertext = hpke.Seal(...) AEAD output, plaintext length + 16
```

Standard base64 with padding, the same alphabet as v1 and v2, so ADR 0001's ciphertext-mode
scanning is unchanged: `v3:` matches `^v\d+:`. `hpke.Seal` returns `enc || ct` already, so
the encoder adds nothing.

`StructureCheck` gets a `v3:` case with a minimum decoded length of 1,136 bytes.

### Key files

**`envisible.pub`** uses the existing JSON descriptor shape, with `version: 3` and no
provider:

```json
{
  "version": 3,
  "algorithm": "MLKEM768-X25519",
  "public_key": "<base64, 1,624 chars>"
}
```

`LoadPublicKey` grows a third result for this case. Today it rejects any version other than
2 (`pkg/kms/pubkey.go:85`), so an older binary fails with `unsupported public key file
version 3`, which is the loud failure Goal 6 asks for. The local key handling should
probably move out of `pkg/kms` while this is being changed. Decide that during the change
and don't let it grow the plan.

**`envisible.key` and `ENVISIBLE_KEY`** hold one key per line. Each line identifies its own
format:

```
v3:<base64 32-byte seed>
<bare base64 32 bytes>        ← v1, exactly as today
```

- A bare line is v1, so every existing key file and secret-store entry keeps working
  unchanged.
- The `v3:` prefix keeps a 32-byte v3 seed from being read as a v1 key: same length,
  different meaning. An older binary fails to base64-decode `v3:...` with a key-decode
  error, which is loud.
- Several lines let a project decrypt its v1 markers while their credentials are rotated
  (Goal 3). The order doesn't matter.
- Errors name the line number and format only, never content (same rule as plan 04).

### `keygen`

- The default is v3. `--format v1` writes a legacy keypair, for anyone who has to keep older
  binaries working.
- **New: `keygen --add`** generates a v3 keypair in a project that already has a v1 one. It
  **appends** the new private-key line to `envisible.key` (or prints only the new line with
  `--print-key`) and replaces `envisible.pub`. Existing private keys are never removed, and
  the existing no-overwrite guard stays as it is for the non-`--add` path. This is the only
  way into v3 for an existing project, and it changes no ciphertext.
- `--add` in a project whose `envisible.pub` is a KMS descriptor is refused, with a pointer
  to the KMS follow-up plan.

### Decryptor wiring (`cmd/keys.go`)

`loadDecryptor` builds a decryptor for each private-key line, plus the envelope decryptor
when a KMS descriptor is present, and wraps them in the existing `CompositeDecryptor`. Every
decryptor already returns `ErrSkip` for a prefix it doesn't own, so each marker reaches the
right key with no trial decryption. `loadEncryptor` picks the encryptor from `envisible.pub`
alone, as it does today.

### Step 1, a prerequisite: `edit` keeps unchanged values' ciphertext

`edit` decrypts the whole file with markers kept (`cmd/edit.go:45`), lets the user edit,
then runs `EncryptContentWithDefects` over **every** marker (`cmd/edit.go:87`). So:

- **Today:** every `edit` rewrites every ciphertext. The diff shows every secret as changed,
  which is the noisy-diff regression the README warns about under "`set` is not a sync
  primitive".
- **After v3:** editing one value in a v3 project would quietly rewrite every v1 marker in
  the file as v3. That's exactly the migration ADR 0002 rules out, with no way to opt out.

Fix: when decrypting for `edit`, record each marker's original ciphertext against its
decrypted plaintext. On the way back, a marker whose plaintext is byte-identical to one that
was decrypted is written with its **original ciphertext** instead of being re-encrypted. Only
new or changed values are encrypted, in the current format.

Match by value, not position. Edits move lines around, and two keys with the same secret
both getting the original ciphertext is harmless. This step ships first and by itself: it
fixes a real diff-noise bug today, independent of v3.

### `check --min-version`

```
envisible check --min-version v3 .env
```

- Reports each marker older than the given version as `file:line:col: v1 marker (minimum
  is v3): rotate this credential, then write it with \`envisible set\``. The wording follows
  ADR 0002 and must never suggest re-encrypting.
- Exits non-zero if any are found, like the other `check` failures, so CI and the
  pre-commit hook can use it.
- Needs no key at all: it reads only the version prefix.
- Plaintext markers are reported as they are today. `--min-version` only adds the version
  check.

### Interaction with existing commands

| Command | Behavior with a v3 `envisible.pub` |
|---|---|
| `encrypt` | new plaintext markers become `v3:`; existing ciphertext untouched (already true) |
| `set` | writes `v3:`; needs only `envisible.pub` (unchanged property) |
| `edit` | changed or new values become `v3:`; unchanged values keep their ciphertext (step 1) |
| `decrypt` / `run` / `check --verify` | v1 + v3 (+ v2 with a KMS descriptor) through the composite decryptor |
| `kms rotate` | unchanged; v2 only |
| `git` diff driver | unchanged; it uses `decrypt` |

## Implementation

1. **`edit` preserves unchanged ciphertext.** *Done:* `processor.DecryptForEdit` /
   `EncryptAfterEdit`. Separate PR. Test-first: edit one value in a
   three-value file and assert the other two markers are byte-identical afterwards. That
   test fails on today's code.
2. **Toolchain:** `go 1.26.0` in `go.mod`. *Steps 2–9 done: 2–6 (without `--add`), 8 and 9
   in one PR, then `--add` and step 7 in the next; see below for what landed beyond the
   plan.*
3. **`pkg/crypto` (or a new `pkg/crypto/v3`):** `GenerateV3`, `EncryptV3`, `DecryptV3`,
   key encode and decode with the `v3:` prefix. Thin wrappers over `crypto/hpke`.
4. **`pkg/processor`:** `HPKEEncryptor` and `HPKEDecryptor` (`ErrSkip` on non-`v3:`), plus
   the `StructureCheck` `v3:` case.
5. **Key loading:** `LoadPublicKey` handles `version: 3`. The private-key reader parses
   multiple lines, and `loadDecryptor` composes them.
6. **`keygen`:** v3 default, `--format v1`, `--add`.
7. **`check --min-version`.**
8. **Exemplar:** add a `v3:` marker and key to `pkg/processor/testdata/exemplars.env`,
   produced by the first release that writes v3 (per plan 07's rule: fix the code, never the
   exemplar). Until that release exists, generate it from this branch's build and record the
   commit in `testdata/README.md`.
9. **Docs:** README wire-format section and key-handling sections, the post-quantum
   paragraph in "Re-encrypting does not rotate a secret", `skills/envisible/SKILL.md`
   (keygen output, key format), and CHANGELOG. Flip ADR 0002 to **accepted**.

## Tests

- **Round trip:** v3 encrypt → decrypt for empty, 1-byte, multi-line, NUL-bearing and 64 KB
  values, plus the exemplar plaintext from plan 07.
- **Tamper and wrong key**, following plan 07's matrix: flip a bit in `enc`, flip one in the
  ciphertext, truncate below 1,136 bytes, use a v1 key on a v3 marker and a v3 key on a v1
  marker. All must be errors, never garbage plaintext.
- **Mixed file:** v1 + v3 markers with a two-line key file. Also each single-line key file
  alone, asserting the other version's markers fail as a reported decrypt error.
- **Key parsing:** bare line = v1, `v3:` line = v3, blank lines and a trailing newline
  ignored, an unknown `vN:` prefix rejected, and no key material in any error.
- **`ENVISIBLE_KEY`** with two lines behaves exactly like the two-line file.
- **`keygen --add`:** appends and never rewrites the existing line, replaces `envisible.pub`,
  is refused on a KMS descriptor, and with `--print-key` prints only the new line.
- **`check --min-version v3`:** reports v1 and v2 markers with positions, passes a v3-only
  file, needs no key, and its message never contains "re-encrypt".
- **Old-binary behavior (manual, recorded in the PR):** the latest release run against a v3
  file and a v3 `envisible.pub` fails loudly on both.
- **`TestDocumentedCommandsExist`** covers the new flags once the README uses them.

## Compatibility

- **Existing projects are unchanged** until someone runs `keygen --add`. The format is
  chosen by `envisible.pub`, and v1 and v2 projects keep writing v1 and v2.
- **New projects get v3.** Teammates running an older envisible can't read them. That's
  marked **Breaking** in CHANGELOG under the release that switches the `keygen` default.
- **Line length.** About 1.5 KB per marker can bother tools that assume short lines in
  `.env` files: some dotenv parsers, editors with line limits, and diff viewers. Check this
  with Docker's `--env-file`, `direnv`, and the dotenv libraries the skill recommends, and
  record any that break in the README.

## Done when

- `edit` leaves unchanged markers byte-identical (step 1, shipped separately).
- A fresh `keygen` → `encrypt` → `run` works end to end with v3, and `set` works with only
  `envisible.pub`.
- A v1 project can `keygen --add`, `set` one rotated secret, and then `run` with a mixed file.
- `check --min-version v3` reports the remaining v1 markers and exits non-zero.
- The v3 exemplar is committed and pinned.
- The older-release behavior is checked by hand and recorded in the PR.
- The docs are updated and ADR 0002 is accepted.

## What implementation added

- **`run` refuses markers no loaded key can open.** Testing a pre-v3 binary against a mixed
  project found that an old `run` with only the v1 key hands a `v3:` marker's raw ciphertext
  to the child, silently, and exits 0. Current releases had the same gap for any version
  without a loaded key, including `v2:` without a KMS descriptor. `run` now errors before
  starting the child; `decrypt` warns. Old releases can't be fixed, so the README tells
  projects to upgrade every reader before writing the first v3 value.
- **`keygen` ends `envisible.key` with a newline**, and a line holding two keys run together
  (`cat old.key new.key` over a file without one) gets its own error.
- **`keygen --add` refuses more than the plan listed:** a public key that is already v3, a
  missing `envisible.key` (pointing at `--add --print-key`), a key file that doesn't parse or
  already holds a v3 key, `ENVISIBLE_KEY` being set without `--print-key` (the appended line
  would never be read), and `--force` or `--format v1` alongside `--add`. It writes the
  private key before the public key, the reverse of a plain `keygen`, and restores the key
  file if the public key can't be written.
- **`check` takes one file**, as it always has; the plan's multi-file example was wrong.
- **One key per format version.** Every marker reaches exactly one key, with no trial
  decryption.
- The v3 exemplar lives in its own `exemplar_v3.env` / `exemplar_v3.key`, generated from
  commit e97e8b9, so the v1/v2 exemplar tests are untouched.

## Follow-ups

- **KMS-backed v3.** AWS KMS has supported ML-KEM since 2026-10 and can encapsulate locally
  against the public key, so "encrypt with the public key alone" can survive. Google Cloud
  KMS's ML-KEM support appears to still be in Preview, and Azure Key Vault support is
  unknown. Open questions: pure ML-KEM-768 or 1024 inside an HSM, or a hybrid that also
  needs a classical KMS key agreement (two KMS calls per value). Write it as a separate plan
  once a provider other than AWS is generally available, or sooner if an AWS user asks.
- **Pre-commit hook default.** Whether `envisible git install-hook` should write
  `--min-version` for projects whose `envisible.pub` is v3, so new legacy markers can't land.
