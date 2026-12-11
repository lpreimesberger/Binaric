# Binaric Bundle Format (`.bnr`), v0.1 (rev 2)

**Status:** Harmonized after review round 1 (Claude drafted, Grok and Gemma reviewed). Owner: Claude. The original draft with every reviewer block is preserved in `BUNDLE_v0.1.review-r1.md`. Credits inline: *(G)* = Grok, *(Ge)* = Gemma.

**Baseline:** `d0fe4e3` (v0.6b). `HASH_FORMAT_VERSION = 2`, domain tag `binaric-rvsdg-v0.6`, `BedrockId::contract_id()` strings (`binaric.stdout.write/1`, …) already inside object payloads. The hash flag day has **already happened**; this format targets that state.

**Scope:** the single-file portable form of a Binaric app: what you copy to a USB key, attach to a release, or archive.

---

## 1. Three Artifacts

| Artifact | What it is | Analogy | Mutable? |
| :--- | :--- | :--- | :--- |
| **Dev store** (`.binaric/` directory) | Working object store: objects, names, per-name history | `.git/` | Yes |
| **Bundle** (`x.bnr` file) | Named roots plus the transitive closure they call, self-contained and verifiable | Docker image / `.jar` | No |
| **Build** (BIRC image, ELF) | Compiled output for one target | the binary | No; derived from a bundle |

**The bundle is the source.** The graph is the program, so a bundle has everything needed to read, edit, rebuild or run the app. It omits only *history*. Archive the app = export a bundle. Keep history = commit the dev store to git.

The file extension is **`.bnr`**; `.binaric/` stays the store directory *(G, Ge)*.

---

## 2. Lifecycle

```text
 dev store ──export──▶ x.bnr ──import──▶ another dev store (editable again)
                         ├──run──────▶ decode + verify + execute (no import)
                         ├──build────▶ BIRC / ELF for a target
                         └──verify / inspect
```

A bundle is directly runnable; import is only for editing. "Runnable" means the loader **decodes** objects found through the index and executes them in the interpreter or a BIRC image built in memory. Canonical RVSDG bytes are not a BIRC image, and BIRC keeps its own magic, schedule and source map *(G)*. Lowering a multi-subgraph app to BIRC takes < 1 ms *(Ge, `BENCHMARKS.md`)*, so no cached build is needed to run.

---

## 3. File Layout

All integers little-endian.

```text
Header
  magic           8 bytes  "BINARIC\0"
  bundle_version  u16      = 1
  hash_version    u32      = 2   (independent of bundle_version; never derive one from the other)
  section_count   u16
  section table   [kind u16, offset u64, len u64] × section_count   (absolute file offsets)

Critical sections (0x0001–0x7FFF): an unknown kind is a hard error
  0x0001 ROOTS     [(name_len u32, name UTF-8, hash [u8;32])]
  0x0002 INDEX     [(hash [u8;32], offset u64, len u32)]   offset RELATIVE TO START OF OBJECTS
  0x0003 OBJECTS   canonical_bytes, concatenated in INDEX order, each starting 8-byte aligned
  0x0004 IMPORTS   derived link/permission table (§5)

Ancillary sections (0x8000–0xFFFF): an unknown kind is skipped
  0x8001 NAMES       [(name_len u32, name UTF-8, hash [u8;32])]
  0x8002 SIGNATURES  [(alg u16, pubkey_len u32, pubkey, sig_len u32, sig)]
  0x8003 BUILDS      reserved; not written by v0.1 exporters (§7)
  0x8004 META        UTF-8 (description, license, homepage)
```

The high-bit split is the PNG/WASM convention: a v1 loader knows whether an unknown future kind is safe to skip *(Ge; numbering from G)*.

**INDEX offsets are relative to OBJECTS** *(Ge)*. With absolute offsets, adding or stripping a sidecar would shift every entry and break "same roots, identical core bytes". With relative offsets, ROOTS, INDEX, OBJECTS and IMPORTS are byte-identical whatever sidecars are present.

### Container hygiene: all hard errors *(Ge, G)*

- At most one section per kind. Spans are overflow-checked, within file bounds and non-overlapping. No trailing bytes after the last section.
- INDEX hashes are **strictly ascending** (unsigned bytewise over the 32 bytes), so they are unique.
- OBJECTS is exactly the INDEX entries in order, each starting 8-byte aligned, with padding bytes `0x00` and **outside** `len`. `BLAKE3` covers exactly the `len` bytes at `offset`; padding inside `len` would change the hash *(G)*.
- ROOTS and NAMES: non-empty valid UTF-8 names, sorted by UTF-8 bytes, no duplicates within a section, no name in both sections. Several names may alias one hash; one name may not map to two *(Ge)*.
- Every hash in ROOTS and NAMES is present in INDEX *(G)*.

### Identity and determinism

- **App identity** = the set of root hashes.
- **`BUNDLE_ID`** = `BLAKE3("binaric-bundle-v1" || ROOTS section bytes)`: the root hashes **plus their names**. Signatures sign this. Renaming a root changes no object hash but does invalidate signatures, and **re-signing after a rename is expected** *(G)*.
- **IMPORTS is not part of the identity.** It is critical (a loader must understand it) but *derived*, recomputed and compared on every load (§5). It is never signed *(G)*.
- The file hash is not an identity; sidecars change it.
- `export` is byte-reproducible for the critical sections: sorted roots and index, fixed alignment, zero padding, no timestamps.

---

## 4. Contents Rules

- **Exactly the closure.** INDEX holds every object reachable from ROOTS through `Call` targets, and nothing else. Missing *or* unreachable objects are invalid.
- **The closure is a DAG.** A call cycle is a hard error; this matches `Store::put` (callee must exist first) and `migrate` (rejects cycles) *(G)*.
- **Excluded:** per-name history, `@prev` chains (already resolved to hashes at commit), edit traces, `.sexpr` projections, model-versioned data.
- **Names are optional.** `export` includes NAMES by default; `--strip` drops them. A stripped bundle runs fine but reads like a stripped binary.

---

## 5. IMPORTS: Link Table and Permission Prompt

One canonical record per root, in ROOTS order *(G, Ge)*:

1. **Contracts:** sorted, unique `BedrockId::contract_id()` strings over every `BedrockCall` reachable from that root.
2. **Entry caps:** `ResourceId::name()` of each `Cap` in the root region's `args`, **in signature order, with multiplicity**. Derived caps (`File`, `Conn`, `NetScoped`, `Listener`, …) are **not** listed: the host does not mint them, so listing every cap type in the closure would over-ask.
3. **Effects:** `u64` union of `BedrockId::effect()` over the same reachable `BedrockCall`s: the true least-privilege mask, **not** the root's `declared_effects`, which `check.rs` allows to be a superset.

Uses:
- **Link check:** an unknown `contract_id` is a load error naming the contract. Because ids are strings, an older loader fails cleanly on `binaric.crypto.aead_seal/1` instead of misdecoding *(Ge)*.
- **Permission prompt / policy:** entry caps are what the host must grant; effects are what `cloud audit` checks. Accepted audit flags today: `pure, io, kv, secret, clock, http, fs, net` *(G)*.
- **CBOM:** the *recomputed* IMPORTS plus the closure. `inspect` prints the recomputed value; the stored section is accepted only when it matches byte-for-byte *(G)*.

**Code fix this depends on** *(Ge)*: `cloud.rs::capabilities_from_program` infers `"stdout"` from `EffectMask::IO`, which is wrong for `Cap<Log>`/`Cap<Stdin>`. IMPORTS derivation must read entry caps from the signature as above, and `cloud` should switch to the same function.

---

## 6. Loading Rules

In order, failing closed:

1. Header: magic, `bundle_version == 1`, `hash_version == 2`. Any other `hash_version` is rejected with a message naming both versions (§8).
2. Container hygiene (§3).
3. Every object: `BLAKE3(bytes) == hash`, **before** parsing.
4. **Decode** with `decode_canonical_bytes` (§8), with defensive bounds *(Ge)*: max type depth, max region depth, remaining-bytes check before allocating any length-prefixed buffer, reject `Hole`, reject trailing bytes, and check each edge's destination matches its canonical slot. A matching hash proves integrity, not safety: an attacker can build a self-consistent malicious object.
5. **Canonical fixed point:** `canonicalize_and_hash(decoded).canonical_bytes == raw bytes` *(Ge, G)*. Without it, an object carrying dead nodes or un-CSE'd duplicates passes both the hash and `⊢_commit`, breaking the zero-dead-code CBOM guarantee.
6. `⊢_commit` on every object.
7. **Cross-subgraph link check** *(Ge)*: each `Call` node's `arg_types`, `result_types` and `effects` match the callee's root region (the `Store::put` check), plus call-graph acyclicity. `⊢_commit` checks one subgraph alone, so without this a `PURE`-typed `Call` could hide a `NET` callee.
8. Closure exactness (§4) and NAMES/ROOTS membership.
9. Recompute IMPORTS; compare byte-for-byte.
10. Signatures (§7), per host policy.
11. Host link check: every contract is supported, every entry cap granted (§9).

A whole bundle is a few KB today, so `run` does all of this every time. No "trust the cache" path in v0.1.

---

## 7. Signatures and BUILDS

- **Unsigned is a valid v0.1 bundle** *(G, Ge)*. A missing SIGNATURES section verifies as unsigned; host policy may refuse unsigned bundles.
- **Algorithm ids are reserved now:** `1 = Ed25519`, `2 = ML-DSA-87` (matching the manifesto's FIPS 204 choice and the `KeyAlg` example in `BEDROCK_CONTRACTS.md`).
- **Signing and verification shipped in v0.7a** (supersedes the v0.1 "not implemented" stance). Crypto lives in the separate `binaric-crypto-rt` crate. Each SIGNATURES entry signs `BUNDLE_ID`. **ML-DSA-87 (FIPS 204, alg 2, 2592 B pubkey, ~4.6 KB sig) is the default**; Ed25519 (alg 1) remains available where size matters.
- **Trust is explicit.** A signature counts only if its pubkey matches a `--trust <file.bpub.json>` the operator supplied; a valid signature from an untrusted key is reported but not trusted, and an *invalid* signature always fails. `--require-signed` refuses unsigned or untrusted bundles (`bundle verify`, `run`, `store import`). Unsigned remains a valid bundle by default.
- **Keys:** `binaric bundle keygen -o <prefix> [--alg ml-dsa-87|ed25519]` writes `<prefix>.bkey.json` (secret, mode 0600 on Unix) and `<prefix>.bpub.json`. `binaric bundle sign <f.bnr> --key <k.bkey.json> [-o out.bnr]` appends a signature; multiple signers are allowed. Never commit `.bkey.json` files.
- **BUILDS is reserved, not written** *(G, Ge)*. A cached BIRC/ELF can claim a root hash and contain different code, and it sits outside `BUNDLE_ID`. Since `run` lowers in < 1 ms, v0.1 has no use for it. When prebuilt ELF or ESP32 images are added, each BUILDS entry carries its own signature over `BUNDLE_ID || target || BLAKE3(blob)`, and `run` ignores BUILDS unless explicitly opted in.

---

## 8. The Decoder and Hash Versions

**The decoder is the critical path** *(G, Ge)*. Nothing today reads `canonical_bytes` back into a `Program`; `Store::get` and `Store::migrate` parse `.sexpr`. The bytes are already self-delimiting and lossless *(Ge, confirmed in `src/hash.rs`)*: domain tag, `u64` `declared_effects`, length-prefixed types/strings/bytes/`contract_id`s, child-region counts fixed by kind (`Gamma` 2, `Theta` 1, `Match` = variant count), explicit edges.

- **Acceptance test:** for every object in the dev store and every test program, `canonicalize(decode(bytes)) == bytes` and the hash is unchanged.
- **Two wins at once:** the same decoder lets `Store::get` load from `objects/<hash>.bin`, which turns `.sexpr` into an optional cache (§10).

**Hash versions** *(G, Ge)*: `bundle_version 1` accepts only `hash_version 2`. Version 1 objects only ever existed in `.sexpr` dev stores, which `binaric store migrate` already handles, so no v1 binary decoder is written. The decoder dispatches on `hash_version` so a future version 3 adds a decoder rather than a rewrite. Migrating an older bundle on import is possible only once a decoder exists for that version; until then it is rejected.

---

## 9. CLI

| Command | Behavior |
| :--- | :--- |
| `binaric store export <name>... -o x.bnr [--strip]` | Closure of the named roots → bundle. |
| `binaric store import x.bnr [--as <ns>]` | Full verification (§6), then add objects (dedup by hash) and names. |
| `binaric run x.bnr [--root <name>] [grants] [args]` | Verify, decode, execute. |
| `binaric bundle verify x.bnr` | Steps 1–10 of §6; non-zero exit on any failure. |
| `binaric bundle keygen` / `sign` / `verify --trust` | v0.7a signing; see §7. |
| `binaric bundle inspect x.bnr [--sexpr <name>]` | Roots, recomputed IMPORTS, object count/size, sidecars present, signature status. |

### `run`

- **Default-deny authority** *(Ge)*. Now that `OsHost` provides real rooted filesystem, TCP/UDP and DNS, the permission list must have teeth. Granted by default: `Stdout`, `Stderr`, `Stdin`, `Log`, `Clock`, `Mono`. **Every other `ResourceId` needs an explicit grant** (`--fs-root <dir>`, `--allow-net <policy>`, `--allow-dns`, `--secret k=v`, `--kv <path>`, `--http …`). Any entry cap not granted fails at step 11 with the list of missing grants. New resource kinds are denied by default.
- **Root selection** *(G)*: one root runs as that root; two or more without `--root` is a usage error.
- **Backward compatible** *(Ge)*: `run` sniffs the 8-byte magic. Today's `binaric run <file.sexpr> <n>` keeps working; a directory argument (such as `.binaric/`) is an error *(G)*.

### `import`

- **Fresh history** *(G)*: each imported name's history has one entry, the imported hash. `@prev` never reaches into the publisher's store.
- **Idempotent** *(Ge)*: a name that already maps to the **same** hash is a no-op.
- **Namespace on conflict** *(G, Ge)*: a name that maps to a **different** local hash is imported as `<ns>/<name>` (default `<ns>` = the bundle's first root name). Applies to every ROOTS and NAMES entry. `manifest.names` is **never** overwritten. `--as <ns>` forces namespacing for all names.

---

## 10. Related Pieces

- **Git and the dev store** *(G, Ge)*: `.sexpr` **stays** in the dev store until the decoder is the loader (`get` and `migrate` read it today, so a clone of only `.bin` files cannot open). After §8 lands, `.sexpr` becomes an optional cache served through a `textconv` driver and can be gitignored. Splitting `manifest.json` history into one file per name (or an append-only log) is worth doing now; that merge pain is real.
- **Two kinds of OTA** *(G)*:
  - *Device OTA*: firmware stores a BIRC image, has no INDEX, and gets a whole new image checked against the hash in the BIRC header.
  - *Peer sync*: a peer that stores objects (a dev store, a cloud runner) negotiates like git packs: report held hashes, receive the missing objects plus the new root.
- **Cloud runner:** `binaric cloud` accepts a bundle; the recomputed IMPORTS drives `cloud audit`.

---

## 11. Decisions (review round 1)

| # | Question | Decision |
| :-: | :--- | :--- |
| 1 | Compression | **Uncompressed.** Hash the bytes as stored; transport compresses the file. A zstd OBJECTS section loses index lookup and hashes only after inflating. |
| 2 | Library bundles | **Deferred.** Multi-root *apps* are supported; roots that exist for other bundles to import are a package manager. |
| 3 | Name conflicts | **No-op on identical hash, namespace on different hash, never overwrite.** |
| 4 | Signatures | **Unsigned is valid.** `1` Ed25519, `2` ML-DSA-87 (default). Implemented in v0.7a with operator-supplied trust roots. |
| 5 | Extension | **`.bnr`.** |
| 6 | Section kinds | High-bit critical/ancillary split, numbers fixed in §3. |
| 7 | INDEX offsets | Relative to OBJECTS. |
| 8 | BUILDS | Reserved, not written; signed per entry when added. |
| 9 | `run` authority | Default-deny beyond stdio, log and clocks. |
| 10 | Old hash versions | Reject; no v1 binary decoder. |

---

## 12. Implementation Plan

Each step is independently testable; later steps depend on earlier ones.

1. **`decode_canonical_bytes`** with the §6 step-4 bounds. Test: round-trip fixed point over the dev store and all test programs, plus fuzz the decoder on mutated bytes (must reject, never panic).
2. **`Store::get` from `.bin`**; `.sexpr` becomes a cache. Test: delete every `.sexpr`, and every store command still works.
3. **IMPORTS derivation** (§5) as one shared function; switch `cloud.rs` to it, fixing the `stdout`-from-`IO` inference. Test: `Cap<Log>`-only and `Cap<Stdin>`-only programs report correctly.
4. **Writer + reader + `bundle verify`** covering §3 hygiene and §6 steps 1–10. Tests: export→verify round trip; byte-identical re-export; adding or stripping NAMES leaves the critical sections identical; a negative suite with one test per hygiene rule, an unreachable object, a missing callee, a call cycle, a non-canonical object (dead node) with a valid hash, a `Call` whose declared effects understate its callee's, a tampered IMPORTS.
5. **`run` on bundles**: magic sniff, `--root`, default-deny grants. Tests: an `http`/`kv` app refuses without grants and runs with them; the `.sexpr` path is unchanged.
6. **`store import`**: fresh history, idempotence, namespacing. Tests for all three cases.
7. **`bundle inspect`.**
8. **Manifest history split** (independent; can go any time).

**Deferred:** signing/verification, BUILDS, library bundles, compression, migration of older hash versions.
