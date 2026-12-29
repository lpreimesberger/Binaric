# Canon security: retractions, advisories, private disclosure (v0.25)

Cells are immutable and addressed by their BLAKE3 `core_hash` (64 lowercase hex), so a bad
cell is never edited or deleted. Instead, signed statements *about* a hash are published, and
tools refuse to accept a program that still reaches it.

All statements are `binaric-msg-v1` envelopes (`src/msg.rs`); implementation:
`src/advisory.rs`. Conventionally they are files named `*.bmsg.json` in an append-only advisory
directory.

## Payloads

Strict JSON: unknown and duplicate fields are rejected, and the payload `seq` must equal the
envelope `seq`.

| Envelope `kind` | Payload | Signer |
| :--- | :--- | :--- |
| `retract` | `target_hash`, `superseded_by?`, `severity`, `reason` (1..=1024 bytes), `seq` | the cell's author |
| `advisory` | `target_hash`, `severity`, `title` (1..=256), `description` (1..=16384), `seq`, `witness?` | an auditor |
| `advisory_response` | `advisory_hash`, `status`, `superseded_by?`, `rationale` (1..=4096), `seq` | the cell's author |

`severity` is `bug`, `security` or `critical`. `status` is `acknowledged` or `disputed`.
`advisory_hash` is the advisory's *message id*: BLAKE3 of its signed bytes, as printed by
`msg verify` and `advisory verify`.

## Who is believed

The trust ring is built from `--trust-dir` (or `--use-trust-store`), `--trust <bpub>` (role
`author`), `--trust-auditor <bpub>` (role `auditor`) and, for manifest commands, the keys in
`pkg-deps[].author_trust` (role `author`). A key named twice holds both roles.

- **Retraction:** valid signature, signer in the ring with role `author`, and the authorship
  rule below.
- **Response:** the same, with the authorship rule applied to the advisory's target. It must
  answer an advisory that is present and trusted.
- **Advisory:** signer in the ring with role `auditor`, or a ring key whose fingerprint is in
  `binaric.json` `trusted_auditors`. That list never adds a key to the ring.

**Authorship rule.** Signed package records (from the store's `.binaric/provenance/`, each
re-verified, or a bundle's embedded proofs) attribute cells to author keys:

1. if any record names the hash as one of its *roots*, only those records' authors may speak;
2. otherwise, if records reach it through their roots' calls, only those authors may;
3. otherwise (no record covers it) any `author`-role key may.

A message that fails the rule is ignored with a warning. Limits: a trusted author who publishes
another author's cell as their own root becomes an author of it; and a cell that arrived only
inside somebody else's package (vendored) is attributed to that packager, so the original
author's retraction is ignored there, with a warning. An auditor advisory is not subject to the
rule.

**Ordering.** Per (signer, target) the retraction with the highest `seq` is authoritative, so a
later one may raise or lower the severity (there is no full withdrawal; waive, or remove the
file). Equal `seq`s resolve to the most severe. Advisories are never superseded: each is a
separate finding. Per (advisory, signer) the response with the highest `seq` is shown.

Unreadable, unverifiable, untrusted or malformed files are ignored with a warning. A directory
that does not exist, holds more than 4096 messages, or has more than 16384 entries is an error.
Symlinks, non-regular files and files over 8 MiB are skipped with a warning.

## Enforcement

`binaric.json`:

```json
{
  "advisories": "advisories",
  "waivers": [{ "hash": "<64 hex>", "reason": "input length is bounded by the caller" }],
  "trusted_auditors": ["<64 hex fingerprint>"]
}
```

`advisories` is relative to the manifest; `--advisories <dir>` adds a directory. A waiver with a
blank reason or a malformed hash makes the manifest invalid.

The checked set is the exact-hash closure (through `call` and `spawn`) of the entry roots. An
unused cell in the same package does not trigger; the same graph under any other name or package
does. A callee that cannot be resolved is an error, never a pass.

| Severity | Result |
| :--- | :--- |
| `bug` | warning, exit 0 |
| `security`, `critical` | failure, unless the target hash is waived |

Each finding reports the target, severity, reason (or title), `superseded_by`, the target's
declared effects, and for every entry root that reaches it: name, effects and entry-signature
capabilities. Responses are shown with their advisory. A `disputed` response waives nothing; only
`waivers` does.

| Command | Entry roots | Callees and provenance |
| :--- | :--- | :--- |
| `project check [path]` | manifest roots and test roots | project store |
| `check <file> --advisories <dir> [--manifest <binaric.json>]` | the file's program | `--store` / `.binaric` |
| `pkg sync --advisories <dir>` | manifest roots; while any is missing from the store, also the synced packages' roots | store |
| `ota verify <app.bota> --advisories <dir> [--manifest <binaric.json>]` | the image's `core_hash` and call targets | `--bundle`, `--store` |

`pkg sync` checks after importing: a failure means the store now holds a flagged dependency.
`ota verify` takes the hashes the signed image declares; it does not recompile the store to prove
the image was built from them. `project build`, `project test`, `run`, `device check` and the
on-device OTA path do not enforce advisories.

## Retracting

```
binaric pkg retract <core_hash> --severity security --reason "..." [--superseded-by <hash>] \
    --key author.bkey.json --seq 1 -o advisories/leaf.bmsg.json
```

## Advisories and witnesses

```
binaric advisory create --target <hash> --severity critical --title T --description D \
    [--witness w.json] [--embed-bundle closure.bnr] --key auditor.bkey.json --seq 1 -o a.bmsg.json
binaric advisory respond a.bmsg.json --status disputed --rationale "..." \
    --key author.bkey.json --seq 1 -o r.bmsg.json
binaric advisory verify a.bmsg.json [--store <dir>] [--bundle <file.bnr>] \
    [--trust-auditor auditor.bpub.json] [--trust-dir <dir>] [--json]
```

`advisory verify` exits 0 only when the signature is valid, the signer holds the role its kind
needs, and any witness is `VERIFIED`. It checks a response's signature and role; authorship is
checked at enforcement time, where the target is known. Enforcement does not replay witnesses: a
trusted auditor's advisory counts with or without one.

A witness:

```json
{
  "target_hash": "<same as the advisory>",
  "store_bundle_hex": "<optional .bnr holding the closure>",
  "args": ["1"],
  "fuel": 1000,
  "expected": { "kind": "wrong_output", "detail": "results=[I64(2)]" }
}
```

`args` are spelled as for `binaric run`, one per parameter or one per non-capability parameter.
The closure comes from the embedded bundle, else `--bundle`, else `--store`; bundle object hashes
are verified and must include the target.

The replay runs the interpreter **and** the BIRC VM (no fast paths) against in-memory virtual
hosts: no OS, file system, network, environment or process access. `fuel` is at most 10,000,000
and cumulative allocation at most 64 MiB. It is `VERIFIED` only if both engines show the
expected outcome, else `NOT_REPRODUCED`:

| `expected.kind` | Holds when | `detail` |
| :--- | :--- | :--- |
| `trap` | execution fails other than by fuel (includes exceeding the 64 MiB sandbox budget) | substring of the error message, required |
| `out_of_fuel` | fuel runs out; replayed with at least 1,000,000 fuel whatever `fuel` says | ignored |
| `wrong_output` | the program returns exactly the advisory's claimed-wrong results | `results=[I64(2), Bool(true)]`, required |

`wrong_output` proves the program produces that output, not that the output is wrong; that is the
auditor's claim. Virtual hosts draw real randomness for cryptographic key and random-byte
contracts, so a witness depending on those bytes will not reproduce. There is no wall-clock limit
beyond fuel and memory.

## Embargoed disclosure

1. The author publishes a key with a disclosure KEM half:
   `binaric bundle keygen --with-disclosure-kem -o author`.
2. The auditor signs, then seals:
   `binaric advisory seal a.bmsg.json --to author.bpub.json -o a.bsealed.json`.
3. The author opens and checks it:
   `binaric advisory open a.bsealed.json --key author.bkey.json -o a.bmsg.json`, then
   `advisory verify`.
4. When the embargo ends, the same `a.bmsg.json`, byte for byte, goes in the advisory directory.

Sealing is `binaric-msg-sealed-v1` (ML-KEM-1024, AES-256-GCM). It hides the content, not who
sent it; `seal` and `open` both require the content to be a self-consistent signed envelope, and
`open` does not judge whether its signer is trusted.

## GitHub Security Advisories (GHSA) sync and bundle verification

GitHub Security Advisories act as an untrusted, CDN-backed transport for signed `binaric-msg-v1`
envelopes. Put the envelope JSON inside a fenced ```` ```binaric-msg-v1 ```` block in the GHSA
description (use `binaric advisory runtime-create --markdown` to format one):

```
binaric advisory sync [--source github:<owner>/<repo>|--source <url>]... \
    [--manifest binaric.json] [--cache <dir>] [--tls-ca <ca.pem>] [--force] [--json]
```

- Uses `If-None-Match` ETag caching (`304 Not Modified` does not consume GitHub API quota) and
  writes verified envelopes to `<cache>/messages/<message_id>.bmsg.json` (`$BINARIC_ADVISORY_CACHE`,
  else `%LOCALAPPDATA%\binaric\advisories` or `~/.cache/binaric/advisories`).
- `binaric.json` may list `"advisory_sources": ["github:lpreimesberger/bhttpd"]`.
- `binaric bundle verify <file.bnr> --advisories <dir> | --use-advisory-cache | --manifest binaric.json`
  enforces cell advisories across all roots in the bundle (blocking on unwaived `security`/`critical`).
- `binaric run` and `binaric-ui run` accept `--advisories <dir>`, `--use-advisory-cache`, and
  `--offline`; they print warnings to stderr and never block execution.

## Runtime advisories ("UPDATE ME", warn-only)

Host/runtime vulnerabilities (such as a Windows path-escape fix in `0.1+N`) target a release version
rather than a cell `core_hash` via `kind = "runtime_advisory"`:

```
binaric advisory runtime-create --component binaric|binaric-ui|binaric-embed|any \
    [--os any|linux|windows|macos] --affected-before 0.1+45 [--affected-from 0.1+10] \
    --severity critical [--effects fs] --title T --description D [--url https://...] \
    --key author.bkey.json --seq 1 [--markdown] -o r.md
binaric advisory check-runtime [--component binaric|binaric-ui|binaric-embed|any] \
    [--version 0.1+N] [--os any|linux|windows|macos] [--cache <dir>] [--sync] [--json]
```

- `0.1+DEV` builds never match `affected_before`.
- Signed `runtime_advisory` envelopes and raw GHSA vulnerability ranges targeting `binaric`,
  `binaric-ui`, or `binaric-embed` (`0.1+N`) are matched against the running version and OS.
- Release builds refresh `github:lpreimesberger/Binaric` at most once every 24 h (with 1 h error
  backoff and short timeouts; disabled by `--offline`, `--screenshot`, `CI`, or
  `BINARIC_NO_UPDATE_CHECK=1`).
- Runtime advisories **never block** execution — they only print a loud `UPDATE REQUIRED` banner
  on stderr pointing to Microsoft Store and GitHub Releases.
