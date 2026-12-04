# Envisible plans

Working plans for in-flight and proposed changes. Each file is self-contained: problem,
evidence, design, implementation steps, tests, and done criteria. `PLAN.md` at the repo
root stays the high-level roadmap; these are the detailed designs behind individual items.

## Current set

| # | Plan | Kind | Depends on |
|---|------|------|------------|
| 01 | [ENC[...] marker scanner](01-marker-scanner.md) | **Security fix** — silent plaintext leak & value corruption | — |
| 02 | [Env value fidelity in `run`](02-env-value-fidelity.md) | Correctness — `ExtractEnv` mangles values | — (but see the coupling with 01 below) |
| 03 | [`-` for stdin/stdout](03-stdin-stdout.md) | Feature — pipe support, no plaintext temp files | — |
| 04 | [Private key by value](04-key-material-by-value.md) | Feature — let a secret manager hold `envisible.key` | — |
| 05 | [`envisible set`](05-envisible-set.md) | Feature — write a secret into a file without the plaintext ever being in it | 03 (shares stdin intake) |
| 06 | [`set` command hardening](06-set-command-hardening.md) | Correctness — `set` diverges from the CLI's own conventions | 01–05 (all landed) |
| 07 | [Pin the wire formats and decrypt-failure semantics](07-core-crypto-test-hardening.md) | **Test hardening, security-critical** — no committed v1/v2 exemplar; tamper/wrong-key paths unasserted | — |
| 08 | [KMS test hardening](08-kms-test-hardening.md) | Test hardening — rotate atomicity, descriptor validation, provider request shapes | — |
| 09 | [AWS: region from the key ARN](09-aws-region-from-arn.md) | **Correctness fix** — AWS decrypt ignores the region in the ARN | — |
| 10 | [CLI contract tests](10-cli-contract-tests.md) | Test hardening — stream split, env/flag resolution, `check`/hook failure paths | — |
| 11 | [Test-suite hygiene](11-test-suite-hygiene.md) | Test hardening — tests that pass by returning early, leaked flag state | 10 |
| 12 | [Post-quantum `v3:` format for local keys](12-pq-hybrid-v3-format.md) | **Security feature** — hybrid ML-KEM-768 + X25519 via `crypto/hpke`; `edit` keeps unchanged ciphertext; `check --min-version` | ADR 0002, 07 |
| 13 | [Post-quantum `v4:` format for KMS keys](13-kms-v4-format.md) | **Security feature** — ML-KEM-768 in AWS KMS and Google Cloud KMS via `crypto/hpke`; `kms init --add` | 12, ADR 0002 |

## Suggested landing order

```
01 ──────────────► (ship alone, it is a security fix)
   │
02 ─┤ independent, any order after 01 lands
03 ─┤
04 ─┘
        05 ── after 03
             06 ── after 05 (cross-plan cleanup)
```

01 first and by itself. It is the only plan that fixes an active silent-failure path
(a secret that looks encrypted and is partly plaintext in a committed file, with
`envisible check` reporting success). Everything else is additive.

**One coupling to respect:** 01 makes multi-line plaintext creatable for the first time, and
`ExtractEnv` splits decrypted output on newlines — so a multi-line value in a `.env` would
let secret content inject extra variables into the child environment. Either ship 01 and 02
together, or include the one-line interim guard in 01 (step 5) that turns that case into a
loud error. Same applies to 05, which can also produce multi-line values.

## Plans 07–11: the test-coverage audit

Line coverage was already 85–94% in every package when these were written, and it was
hiding real gaps: the `ENVISIBLE_KEY` resolver had full line coverage and no test asserting
its behavior, because every command test ran it incidentally. The audit therefore asked
*would any test fail if this broke*, and answered it by mutation: each plan's Evidence table
lists single-line changes that leave `go test ./...` green. A plan is done when every
mutation in its table fails at least one test.

```
07 ─┐
08 ─┤ independent; 07 first — it guards the frozen wire formats
09 ─┘ (production fix; coordinates with 08 on the AWS fake)
10 ──► 11   (11 builds on 10's test-harness change)
```

## Motivation: secrets that live in an external store

Plans 03–05 came out of a question envisible does not currently answer well: if a
credential already lives somewhere safe — a cloud secret manager, Vault, an OS keychain, a
CI variable — how does it get into an envisible file without being written to disk in the
clear along the way?

The seam is a good one, because envisible encryption is a public-key operation. A developer
can seal secrets into a committable file while holding no decrypt capability at all. Two
directions, and what each needs:

**A. The store holds the envisible private key.** Today `envisible.key` is a plaintext
private key sitting on disk — the longest-lived unprotected artifact in a local-keypair
project. Needs **plan 04**, and nothing on the store's side beyond its ability to inject an
env var into a child process:

```sh
<store> exec envisible-key --as ENVISIBLE_KEY -- envisible run -- npm start
```

**B. Seal store-held secrets into an envisible file.** Needs **plan 05** (preferred — the
plaintext never enters the file) or **plans 01 + 03** (the pipe route, which requires the
marker grammar to survive arbitrary secret bytes):

```sh
<store> get my-project | envisible set .env --from-json -   # whole set, one unlock
```

Both examples are written against a generic store; nothing in these plans is specific to
one. Plans 01 and 02 are worth doing regardless of whether any such integration ships —
they are bugs, not features.

## Conventions

- Wire formats (`v1:` NaCl, `v2:` KMS envelope) are frozen. No plan here changes a byte of
  ciphertext or the meaning of an existing marker. Where a plan changes behavior, it says
  so explicitly under "Compatibility". Plan 12 *adds* `v3:` alongside them; it changes
  nothing about `v1:` or `v2:`.
- Decrypted content goes to **stdout**; everything informational goes to **stderr**.
- Tests live next to the code (`*_test.go`), per `AGENTS.md`.
