# ADR 0002 — No format-migration command

- **Status:** accepted
- **Date:** 2026-12-03
- **Related:** [plan 12](../plans/12-pq-hybrid-v3-format.md), the post-quantum `v3:` format; README
  ["Re-encrypting does not rotate a secret"](../../README.md#re-encrypting-does-not-rotate-a-secret)

## Context

Both of envisible's wire formats wrap their per-value key with public-key
crypto that a large quantum computer breaks:

| Format | Key wrap | Payload |
|---|---|---|
| `v1:` | X25519 (NaCl box) | XSalsa20-Poly1305 |
| `v2:` | RSA-OAEP-SHA256-2048 | XSalsa20-Poly1305 (secretbox) |

The 256-bit symmetric payload layer is fine; only the wrap is at risk. NSA's
CNSA 2.0 guidance, and the general push to move to post-quantum crypto now,
make a hybrid post-quantum `v3:` format worth adding. That work is separate.

This ADR covers the question that comes up as soon as `v3:` is mentioned:
**should envisible ship a command that converts existing `v1:` / `v2:` markers
to `v3:`?** That would be something like `envisible migrate`: decrypt each
marker and re-encrypt the same plaintext under the new format.

It sounds like the obvious companion to a new format. The problem is where
envisible ciphertext lives. The whole point of the tool is that the ciphertext
gets **committed**, often to public repositories. Once a `v1:` marker has been
pushed, it is in every clone, fork, CI cache, mirror and backup. "Harvest now,
decrypt later" is exactly this situation: an attacker doesn't need anything
from you in the future, only a copy of what you already published.

Re-encrypting a value changes who can read the file **from now on**. It never
changes who can read what was **already published**. If the reason to
re-encrypt is that the old ciphertext may someday be readable, re-encrypting
the same secret fixes nothing: the old ciphertext still exists, and it still
decrypts to the value that's in production.

## Decision

Envisible will **not** provide a command that re-encrypts existing values
under a new format, and the documentation will say why, up front.

A legacy marker is fixed by **rotating the credential**: get a new value from
whoever issues it, then write it with `envisible set`. Once `envisible.pub`
describes the new format, every value `set` writes is in that format, so the
format upgrade happens as a side effect of real secret rotation.

The supporting tooling, to be built with `v3:`:

- `envisible check` gains an option, something like `--min-version v3`, that
  reports every marker older than the required version with `file:line:col`.
  CI and the pre-commit hook can use it to stop *new* legacy markers from
  landing and to list the remaining ones.
- That report's wording points at the actual fix ("rotate this credential, then
  `envisible set KEY`"), not at a re-encryption step.
- Reading `v1:` and `v2:` stays supported indefinitely, as already required.

### Key rotation is a different thing, and stays

`envisible kms rotate` already re-wraps `v2:` data keys under a new KMS key
version without touching the payload. That command stays, because it answers a
different question:

- **Key hygiene or retirement.** The old key is fine, but policy says to move
  to a new version, or the old key needs to be retired. Nothing has leaked.
  Re-wrapping is a correct and complete answer here.
- **Compromise or cryptographic weakness.** The old key leaked, or the
  algorithm protecting the published ciphertext is considered breakable.
  Re-wrapping is *not* an answer, for the same reason `migrate` isn't. Every
  secret the old key protected has to be rotated.

The post-quantum case is always the second kind. The `kms rotate` docs and
help text should say which kind of rotation it is, so the project doesn't argue
against `migrate` in one place and quietly offer the same thing in another.

## Alternatives considered

### 1. Ship `envisible migrate`

Decrypt every `v1:` / `v2:` marker and re-encrypt it as `v3:`, all or nothing,
the same way `kms rotate` builds every file in memory before writing.

It's easy to build and it's what users will ask for. It also produces exactly
the wrong end state: a repository that *looks* migrated. `check` passes, every
marker says `v3:`, the diff reads like a security fix, and the protection is
unchanged, because the same secrets are still sitting in history under the old
wrap. A tool whose main claim is that secret changes are visible in review
shouldn't produce a large, reviewed diff that changes nothing that matters.
Rejected.

### 2. Ship `migrate` with a loud warning or an `--i-understand` flag

The same command, with the caveat printed or a confirmation required.

Warnings on a command people run once, usually from a migration checklist,
don't get read, and an acknowledgement flag gets copied into the checklist the
first time someone hits it. A command's existence is itself the
recommendation. Rejected.

### 3. A `migrate` that only accepts a *changed* value

Re-encrypt a marker only when the caller supplies a new value for it.

That's `envisible set`. It already exists, already writes in whatever format
`envisible.pub` describes, and already reports what changed. A second command
with the same behaviour and a more misleading name adds nothing.

### 4. A history-rewriting helper

Re-encrypt and also scrub old ciphertext from git history
(`git filter-repo` style).

This doesn't reach the copies that matter: clones, forks, CI caches and anyone
who has already pulled. It also rewrites shared history, which is far more
destructive than the problem it's trying to solve. It's out of scope for
envisible, and it wouldn't change the answer anyway: the secret still has to be
rotated.

## Consequences

- **People will do it by hand anyway.** `decrypt -i` followed by `encrypt -i`
  re-encrypts everything, and envisible can't detect that the plaintext didn't
  change without decrypt capability. Not shipping `migrate` doesn't prevent it;
  it means envisible doesn't recommend it. The README names this workaround and
  explains why it doesn't help, including for the cross-provider move it
  currently suggests decrypt + re-encrypt for.
- **Retiring an old key costs more.** An old `envisible.key`, or a KMS key
  version that has been `kms rotate`d away from, can only be destroyed once no
  live marker needs it. Without `migrate`, getting there for a weakness-driven
  change means rotating every secret it protected. That cost is real and
  intended: those secrets needed rotating anyway. For a value that truly can't
  be rotated, re-encrypting it never protected it either.
- **"Our repo is private" is expected pushback.** Anyone who ever had read
  access, every old clone and every CI cache already holds the old ciphertext.
  Private history narrows the audience; it doesn't make re-encryption
  meaningful. The README answers this directly so it doesn't keep coming back
  as an issue.
- **Mixed-format files are normal during a rotation and may stay that way for
  a long time.** The composite decryptor that already opens `v1:` and `v2:` in
  one file extends to `v3:`. `check --min-version` is how a project tracks what
  is left, not a gate that forces a deadline.
- **The decision is easy to reverse.** If a real use case for same-value
  re-encryption turns up, one that isn't covered by key hygiene through
  `kms rotate`, a command can be added later. Removing one after people depend
  on it would be much harder.
