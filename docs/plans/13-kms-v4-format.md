# Plan 13 — A post-quantum `v4:` format for KMS-backed keys

**Kind:** feature, **security** (new wire format)
**Status:** done
**Depends on:** 12 (v3, the local post-quantum format), [ADR 0002](../adr/0002-no-format-migration-command.md)

---

## Problem

After plan 12, local keys are post-quantum, but KMS-backed projects still write `v2:`, whose
per-value data key is wrapped with RSA-2048. That ciphertext is committed, so it can be
harvested now and opened once RSA falls. Plan 12 left this as a follow-up.

## Decisions

Made with the user on 2026-12-03:

- **Pure ML-KEM-768, not a hybrid.** The KMS form both clouds can share. Hybrids were ruled
  out by what the providers and Go's standard library can actually do together:
  - AWS KMS has ML-KEM (512/768/1024, `Encapsulate`/`Decapsulate`) and ECDH key agreement
    on NIST curves, but no X25519. ML-KEM-768 + P-256 would work through
    `hpke.NewHybridPrivateKey`, at the cost of two KMS keys and two calls per value, and
    only on AWS.
  - Google Cloud KMS has ML-KEM-768/1024 and X-Wing, but no ECDH. An X-Wing key
    decapsulates as one opaque KEM, and `crypto/hpke` only drives a hybrid from its two
    halves (a `crypto.Decapsulator` and an `ecdh.KeyExchanger`), so using it would mean
    writing the X-Wing combiner and HPKE key schedule ourselves.
  - ML-KEM-1024 (what CNSA 2.0 specifies) was offered; 768 was chosen for the same
    strength as v3 and markers of about 1.5 KB rather than 2.1 KB.
- **Ship AWS and Google together.** Google's KEM support is Preview (announced 2025-09-23,
  no GA since) and offers ML-KEM keys at the SOFTWARE protection level only. The stored
  ciphertext is standard FIPS 203 output made locally, so a pre-GA API change costs a code
  fix, not data. The remaining risk, a Preview key becoming unusable, is recoverable only
  by rotating secrets; the README and `kms init`/`create` say so.
- **Default stays RSA.** `kms create` writes a v2 key unless `--algorithm ml-kem-768` is
  given: Azure has no ML-KEM, and defaulting to a Preview feature on Google would be wrong.

## Design

### Wire format

```
ENC[v4:base64( enc || hpke.Seal(pub, plaintext) )]
  KEM   ML-KEM-768 (HPKE KEM 0x0041)   enc = 1,088 bytes
  KDF   HKDF-SHA256
  AEAD  ChaCha20-Poly1305              tag = 16 bytes
  info  "envisible v4"
```

One fixed suite, as in v3. `crypto.SealV4` uses `hpke.NewMLKEMPublicKey`; `crypto.OpenV4`
uses `hpke.NewMLKEMPrivateKey` over a `crypto.Decapsulator` whose `Decapsulate` is the KMS
call. envisible implements no cryptography of its own.

ML-KEM rejects bad ciphertext implicitly: decapsulation returns a pseudo-random secret, not
an error. A wrong key or tampering therefore fails at the AEAD, as "decryption failed". An
error from the KMS call itself (permissions, network) is carried through
`crypto.DecapsulateError` and reported as itself.

### `envisible.pub`

```json
{
  "version": 4,
  "provider": "aws",
  "resource": "arn:aws:kms:...:key/...",
  "algorithm": "ML-KEM-768",
  "public_key": "<base64 of the 1,184-byte FIPS 203 encapsulation key>",
  "previous": { "version": 2, ... }
}
```

`previous` is optional and may only be a v2 descriptor. It is what lets a v2 project move
to v4 without stranding its v2 values: the decryptor opens v4 through the ML-KEM key and v2
through the kept key. It is the KMS counterpart of plan 12's two-line key file.

### Providers

- **AWS:** `GetPublicKey` returns DER SPKI; `crypto/x509` has no ML-KEM, so
  `crypto.ParseV4PublicKeySPKI` parses it with `encoding/asn1` and checks the
  id-alg-ml-kem-768 OID. Decrypt calls `Decapsulate` with `EncapsulationAlgorithm=ML_KEM`.
  `kms create --algorithm ml-kem-768` makes `ML_KEM_768` / `ENCAPSULATE_DECAPSULATE`.
- **Google:** the default `GetPublicKey` names the algorithm; for `ML_KEM_768` it is asked
  again in `NIST_PQC` format for the raw key, CRC32C-checked. `Decapsulate` sends a
  ciphertext CRC32C, requires `verified_ciphertext_crc32c`, and checks the secret's CRC32C.
  `kms create` makes purpose `KEY_ENCAPSULATION`, algorithm `ML_KEM_768`.
- Providers register a `kms.DecapsulatorFactory` beside their unwrapper. Azure registers
  none, and `OpenDecapsulator` says the provider has no ML-KEM keys.

### Commands

- `kms init` detects the key type. `kms init --add` / `kms create --add` keep the current
  v2 descriptor as `previous`.
- Refused, leaving `envisible.pub` untouched: an ML-KEM key over a v2 key without `--add`;
  any different key over a v4 key; `--add` when the project isn't on a v2 key or the new
  key isn't ML-KEM. Re-registering the same v4 key is allowed and keeps `previous`.
  `kms create` makes these checks before provisioning, so a refusal leaves no orphaned key.
- `kms rotate` refuses v4 in both directions. A v4 value has no data key to re-wrap.
- `check --min-version` accepts `v4`, but versions compare by number and v3 is not weaker
  than v4, so the docs use `--min-version v3` as the post-quantum threshold for v2 → v4
  moves too.
- `keygen --add` on a KMS descriptor points at `kms init --add`.

### Concurrent KMS calls

Review found that decryption had always been sequential (v2 included), despite the README
saying otherwise, which matters more for v4, where every value is a KMS call.
`processor.Prefetch` opens a file's well-formed markers concurrently, at most 16 at a time,
deduplicating identical markers, and the existing loops read the results in file order, so
output, error order and `ErrSkip` handling are unchanged. `decrypt`, `edit` (through
`decryptContent`), `run` (`ExtractEnv`) and `check --verify` use it. Measured with a fake
KMS at 100 ms per call: 20 values went from 2.02 s to 0.20 s.

## Testing

- `pkg/crypto/v4_test.go`: round trip over edge plaintexts, sizes, randomization, the
  tamper/wrong-key matrix, a KMS failure reported as itself, SPKI parsing and rejections.
- Provider tests drive the real v4 format through fakes backed by a local ML-KEM key:
  public key fetch and rejections, `Decapsulate` inputs, CRC32C checks (Google), errors.
- `cmd/kms_v4_test.go`: end to end on both providers (init → encrypt → set → decrypt → run
  → check, with KMS call counts), the v2 → v4 `--add` path, every refusal, `kms create`
  refusing before provisioning, `kms rotate` refusals.
- Exemplar `pkg/processor/testdata/exemplar_v4.env`, from commit ad47b7a.
- Concurrency regression tests: fakes that block until N calls are in flight together, so a
  sequential path fails deterministically (in 5 s) rather than on timing. They cover
  `DecryptContent`, `ExtractEnv`, the 16-call cap, file order, deduplication and error
  reporting, and, at command level, `decrypt`, `run` and `check --verify`.
- Mutation checks run during development: dropping `previous` on `--add`, skipping the
  pre-create check, hiding the KMS error, and ignoring `previous` in the decryptor each fail
  tests.

## Not verified

No live AWS or Google call was made; all provider tests use fakes. The first live run should
check that Google's default-format `GetPublicKey` succeeds for an ML-KEM key (the docs say
PEM is the default for these keys too) and that AWS's SPKI uses the NIST OID.

## Follow-ups

- **Live smoke test** against both clouds, as above.
- **Moving off a v4 key** (a v4 → v4 `previous`) once anyone needs to retire one.
- **Azure**, if Key Vault gains ML-KEM.
- **Google GA**: drop the Preview warning.
