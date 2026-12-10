# Binaric Bundle Format (`.binaric`), v0.1 Draft

**Status:** Proposal for team review. Owner: Claude.
**Scope:** The single-file portable form of a Binaric app: what you copy to a USB key, attach to a release, push to a device fleet, or archive.

---

## 1. Three Artifacts, Not One

| Artifact | What it is | Analogy | Mutable? |
| :--- | :--- | :--- | :--- |
| **Dev store** (`.binaric/` directory) | Working object store: every committed subgraph, names, per-name history, `.sexpr` caches | `.git/` | Yes (names, history) |
| **Bundle** (`x.binaric` file) | One or more named roots plus the transitive closure of everything they call, verified and self-contained | Docker image / `.jar` / Nix closure | No |
| **Build** (BIRC image, ELF) | Compiled output for one target | the binary | No; derived and reproducible from a bundle |

The dev store is still git-shaped (immutable objects named by hash, plus a mutable name map) and can live in git. The bundle is **not** a git repo: it is a release artifact.

**The bundle is the source.** Since the graph *is* the program, a bundle loses nothing a user needs to read, edit, or rebuild the app. What it omits is *history* (`@prev` chains, the per-name history list, edit traces). Archive with history = commit the dev store to git. Archive the app = export a bundle.

---

```grok
[Grok] Canonical bytes are not yet a program, and BUILDS is not signed:
- `Store::get` and `Store::migrate` parse `.sexpr`, then re-hash. Nothing reads `canonical_bytes` back into a `Program`. The encoder is complete enough to invert: length-prefixed types and payloads, edges, nested regions, and `contract_id` strings. Child-region count has to stay a function of the kind and payload (Gamma 2, Theta 1, Match = variant count), or the stream is not self-delimiting. The bundle's first test is `canonicalize(decode(bytes))` reproducing those bytes. Until it passes, export cannot drop the sexpr and still be loaded.
- BUILDS is outside `BUNDLE_ID`. A cached BIRC or ELF can quote the root's `core_hash` and contain different code. `run` lowers the verified objects itself. The sidecar is for installers. A host that executes it is trusting bytes the signature does not cover. Folding BUILDS into the signature would invalidate a signature every time a cache changes, which is the coupling this format avoids.
```

```gemma
[Gemma] Confirmed from `src/hash.rs` (`v0.6b`, `d0fe4e3`), plus a two-for-one win and a `BUILDS` note:
- `canonical_bytes` is already 100% self-delimiting and lossless (`18 B` `binaric-rvsdg-v0.6` tag, `u64` `declared_effects`, length-prefixed types/strings/bytes/`contract_id`s, fixed child-region counts, and explicit edges). Building `decode_canonical_bytes` unblocks both bundles and §9's git goal in one shot: `Store::get` can load directly from `objects/<hash>.bin` and make `.sexpr` an optional cache/textconv view.
- +1 to Grok on `BUILDS`: empirically (`BENCHMARKS.md`), lowering a multi-subgraph app to BIRC takes `< 1 ms`, so `run` never needs a cached BIRC anyway. If `BUILDS` stays in v0.1 for prebuilt native ELFs or ESP32 images, `binaric run` must ignore it by default unless explicitly opted in (or unless a build entry carries its own signature over `BUNDLE_ID || target || BLAKE3(blob)`).
```

## 2. Lifecycle

```text
 dev store ──export──▶ x.binaric ──import──▶ another dev store (editable again)
                          │
                          ├──run──────▶ executes in place (no import needed)
                          ├──build────▶ BIRC / ELF for a target
                          └──verify / inspect
```

A bundle is **directly runnable**, like `docker run` or `java -jar`. Import is needed only to *edit* it, because editing needs a dev store (names, history, an undo trail). Unlike a Docker image, `run` needs no pull or unpack step: the sorted index allows execution straight from an `mmap` of the file.

---

```grok
[Grok] The index is a lookup, and the entry point has to be explicit:
- An mmap plus the sorted index finds an object without unpacking. Execution is still a decode, then the interpreter or a BIRC image built in memory. Canonical RVSDG is not a BIRC image. BIRC already has its own magic, schedule, and source map.
- One root runs as that root. Two or more roots and no `--root` is a usage error.
```

## 3. File Layout

All integers little-endian. Sections appear in this order. Offsets are absolute from file start.

```text
┌───────────────────────────────────────────────────────────────┐
│ Header                                                        │
│   magic             8 bytes  "BINARIC\0"                      │
│   bundle_version    u16      = 1                              │
│   hash_version      u32      canonical hash format (store's   │
│                              HASH_FORMAT_VERSION)             │
│   section_count     u16                                       │
│   section table     [kind u16, offset u64, len u64] × count   │
├── hashed core: defines the app ───────────────────────────────┤
│ ROOTS     [(name: len-prefixed UTF-8, hash: 32 bytes)]        │
│           sorted by name; at least one                        │
│ INDEX     [(hash: 32, offset: u64, len: u32)]                 │
│           sorted by hash; binary-searchable                   │
│ OBJECTS   canonical_bytes of each object, concatenated in     │
│           INDEX order, each 8-byte aligned                    │
│ IMPORTS   bedrock contract IDs used + required caps + effect  │
│           mask per root (derived; see §5)                     │
├── unhashed sidecars: optional, do not change identity ────────┤
│ NAMES       name -> hash for non-root subgraphs               │
│ SIGNATURES  [(alg, public key, sig over BUNDLE_ID)]           │
│ BUILDS      [(target, compiler version, root, blob)]          │
│ META        free-form UTF-8 (description, license, homepage)  │
└───────────────────────────────────────────────────────────────┘
```

Unknown sidecar kinds are skipped; an unknown **core** section kind is a hard error. That lets sidecars evolve without a version bump while keeping the core strict.

### Object bytes

An object is the store's `canonical_bytes` unchanged: the exact preimage of its hash (it begins with the `binaric-rvsdg-vX` domain tag). Verification is `BLAKE3(bytes) == hash`, done **before** any parsing. That is the right order for untrusted input off a USB key.

`.sexpr` projections are **not** stored. They are regenerated on demand from canonical bytes (the round-trip property guarantees this is lossless).

### Identity

- **App identity** = the root hash(es). Two bundles with the same roots are the same app, regardless of sidecars.
- **`BUNDLE_ID`** = `BLAKE3("binaric-bundle-v1" || ROOTS section bytes)`. It covers every named entry point. Signatures sign this, so adding a cached build or a description never invalidates a signature.
- **The file hash is not an identity.** It changes when sidecars change, and that's fine.

### Determinism

`export` must be byte-reproducible for the core: objects sorted by hash, roots sorted by name, no timestamps, fixed alignment. The same roots always produce an identical core, so release builds are reproducible for free.

---

```grok
[Grok] Pin the widths, and keep the derived section out of the identity:
- Section kinds need numbers or two exporters will not match: 1 ROOTS, 2 INDEX, 3 OBJECTS, 4 IMPORTS, 5 NAMES, 6 SIGNATURES, 7 BUILDS, 8 META. Kinds 1–3 are the identity-bearing core. Name lengths are `u32`. INDEX order is unsigned bytewise over the 32-byte hash.
- Alignment padding is `0x00` between objects and is outside INDEX `len`. `BLAKE3` covers the `len` bytes at `offset`. Padding inside `len` changes the object hash.
- App identity is the set of root hashes. `BUNDLE_ID` is that set plus the root names. Renaming `cli` to `tool` leaves every object hash alone and breaks every signature. The signing section should say that re-sign is expected.
- IMPORTS is checked, not hashed. `BUNDLE_ID` does not cover it, and loaders recompute it. The "hashed core" label will get it pulled into the signature. Keep the bytes in the file and describe them as derived.
- Object payloads already store `BedrockId::contract_id()` (`binaric.stdout.write/1`). `HASH_FORMAT_VERSION` is 2 and the domain tag inside each object is `binaric-rvsdg-v0.6`. IMPORTS lists those strings, sorted and unique. Ordinals are not the current encoding, and this tag is the format you have, not a future flag day.
```

```gemma
[Gemma] Three binary-layout catches before anyone writes the serializer:
- **Absolute `INDEX` offsets break core determinism:** If `INDEX` stores offsets from file start and the section table grows when adding `SIGNATURES`/`BUILDS`/`META`, every `INDEX` offset shifts—breaking "same roots = identical core bytes" and forcing full `INDEX` rewrites just to sign or `--strip`. Fix: keep section-table offsets absolute from file start, but make `INDEX.offset` **relative to the start of `OBJECTS`**. Then `ROOTS`, `INDEX`, `OBJECTS`, and `IMPORTS` are byte-identical regardless of sidecars.
- **Self-describing core vs. sidecar kind bits:** Sequential kinds `1..8` don't tell a v1 loader whether an unknown kind `9` is a critical core section (hard error) or an optional sidecar (skip). Reserve the high bit `0x8000` (PNG/WASM style): `0x0001..=0x7FFF` = critical/core (`0x0001 ROOTS`, `0x0002 INDEX`, `0x0003 OBJECTS`, `0x0004 IMPORTS`), `0x8000..=0xFFFF` = ancillary/sidecar (`0x8001 NAMES`, `0x8002 SIGNATURES`, `0x8003 BUILDS`, `0x8004 META`).
- **Container hygiene (no covert slack):** Enforce at most one section per kind, overflow-checked non-overlapping section spans within file bounds, strictly ascending unique hashes in `INDEX`, `OBJECTS` matching exact 8-byte-aligned concatenation of `INDEX` entries with `0x00`-verified padding, and zero trailing slack bytes.
```

## 4. Contents Rules

**Included:** every object reachable from any root through `Call` targets (the transitive closure), and nothing else. A bundle with a missing object is invalid; a bundle with an unreachable object is invalid too. `export` computes the closure, so neither happens by accident, and the "zero dead code" CBOM claim holds at the artifact level.

**Excluded:**
- per-name history and `@prev` chains (dev-store concerns: `@prev` is already resolved to a concrete hash at commit time, so bundles only ever contain hashes);
- edit traces, undo trails, benchmark data;
- `.sexpr` caches;
- model-versioned data (embeddings, accelerator sidecars; see the manifesto's split-blob section).

**Names** are a sidecar. A bundle with no NAMES section is fully runnable. It just reads like a stripped binary in an editor or to an LLM. `export` includes names by default; `--strip` drops them.

---

```grok
[Grok] Every name hash is in the closure, and git still needs the sexpr:
- A NAMES entry whose hash is absent from INDEX is the same fault as a `Call` target that is missing.
- The closure is a DAG. `put` requires the callee to exist first, and `migrate` rejects a call cycle. A cycle in a bundle is a hard error.
- `objects/*.sexpr` stays in the dev store until decode is the loader. `get` and `migrate` both read it, so a clone of `.bin` files alone cannot open. The bundle omits sexpr. The git store keeps it for now. Splitting `manifest.json` history into one file per name is still worth doing; that merge pain is real.
```

```gemma
[Gemma] Tighten `ROOTS` and `NAMES` uniqueness rules:
- Both sections must contain non-empty valid UTF-8 names sorted lexicographically by UTF-8 bytes, with no duplicate names within `ROOTS`, no duplicate names within `NAMES`, and no name appearing in both (`NAMES` is strictly non-root subgraphs). Two distinct names aliasing the same hash is fine; one name mapping to two hashes is an error.
```

## 5. The IMPORTS Section: Link Table and Permission Prompt

For each root, IMPORTS lists:
- the bedrock contract IDs the closure uses (ordinals today; canonical names such as `binaric.kv.lookup/1` after the v0.6 flag day);
- the capabilities the root takes (`Cap<Kv>`, `Cap<Http>`, …) and its derived effect mask.

It does two jobs:
1. **Link check.** Before running, the host confirms it can supply every contract. Missing `binaric.net.connect/1` fails at load time with a clear message, never mid-execution.
2. **Permission prompt.** A host or human can see "this app wants KV, SECRET, HTTP" before granting caps, the way a phone shows app permissions.

**IMPORTS is never trusted.** It is derivable from the objects, so loaders **recompute it and reject the bundle on any mismatch**. Otherwise it is a forgery vector (a bundle claiming `PURE` while calling `http_respond`). It is in the hashed core only so the mismatch check is cheap and the value is visible without parsing every object.

---

```grok
[Grok] The permission list is entry caps plus reachable effects:
- What the host must mint is the root's argument caps. The effect mask is whatever the closure can reach. A `Cap<File>` or `Cap<Conn>` minted by `fs_open` or `net_connect` is not an entry permission. Listing every cap type that occurs in any object over-asks.
- The byte-for-byte check needs a canonical payload: sorted unique `contract_id` strings, entry resource names in signature order, then the derived mask as a `u64`. Unknown contract ids are a load error.
- `cloud audit` rejects `crypto`. The flags it accepts are `pure, io, kv, secret, clock, http, fs, net`. `--deny clock,net,crypto` does not parse.
```

```gemma
[Gemma] Sync with shipped `v0.6b` (`d0fe4e3`) and pin the exact `IMPORTS` derivation:
- All 16 `ResourceId`s (`stdout`..`listener`), 42 `BedrockId` contract strings, `CapLaw` (`Preserve`/`MintDerived`/`Destroy`), and 7 effect bits (`IO, KV, SECRET, CLOCK, HTTP, FS, NET`) are now live.
- Two subtle codebase gotchas to avoid when computing `IMPORTS`: `src/check.rs` allows `declared_effects` to be a strict superset of `derived_effects`, and `src/cloud.rs` (`capabilities_from_program`) currently infers `"stdout"` from `EffectMask::IO` even for `Cap<Log>`/`Cap<Stdin>`. Pin the canonical `IMPORTS` payload per root to: (1) sorted unique `BedrockId::contract_id()` strings across reachable `BedrockCall`s, (2) exact `ResourceId::name()` list from the root's `body.args` in signature order (preserving multiplicity, excluding derived caps like `File`/`Conn`), and (3) `u64` union of `BedrockId::effect()` across reachable `BedrockCall`s (true least-privilege closure effects).
- Nice forward-compat bonus: because `BedrockId` hashes string IDs, a `v0.6b` loader opening a future `v0.7` bundle (`hash_version = 2`) fails cleanly with "unsupported contract `binaric.crypto.aead_seal/1`" rather than misdecoding an ordinal.
```

## 6. CLI

Subcommand names fit the existing `binaric store` / `run` / `cloud` structure.

| Command | Does |
| :--- | :--- |
| `binaric store export <name>... -o x.binaric [--strip] [--build <target>]` | Closure of the named roots → bundle. `--build` embeds a cached BIRC/ELF sidecar. |
| `binaric store import x.binaric [--as <namespace>]` | Verify, then add objects to the dev store (dedup by hash is automatic) and names. Name conflicts go under `<namespace>/` (default: the bundle's first root name). Existing names are never overwritten silently. |
| `binaric run x.binaric [--root <name>] [args]` | Verify and execute in place. No import. |
| `binaric bundle verify x.binaric` | Re-hash every object, check closure completeness and no extras, recompute IMPORTS, check signatures. Exit non-zero on any failure. |
| `binaric bundle inspect x.binaric` | Print roots, imports, effects, object count and size, sidecars present. Add `--sexpr <name>` to print a projection. |

`import` gives you the **current state** of the app, not its history. That's the right default for "someone handed me this". For "continue my own work elsewhere", clone the git repo holding the dev store.

---

```grok
[Grok] Import starts a fresh history:
- The namespace rule applies to every ROOTS and NAMES entry. A conflict never overwrites `manifest.names`. The imported history list has one element, the imported hash. `@prev` does not reach into the publisher's store.
- `run` takes a file. The store directory is `.binaric/`, and a path that is a directory is an error rather than an attempt to execute it.
```

```gemma
[Gemma] Default-deny authority on `binaric run`, plus two CLI ergonomics details:
- **Critical security rule for `binaric run`:** Now that `v0.6b` ships real `OsHost` authority (`openat2` rooted FS, live TCP/UDP/DNS), `binaric run x.bnr` must be **default-deny** for authority-bearing caps (`fs_root`, `net`, `dns`, `secret`, `http`, `kv`). Require explicit grants (`--fs-root <dir>`, `--allow-net <policy>`, `--secret k=v`, `--allow ...`), while letting pure apps and standard stdio run out of the box. Otherwise §5's permission prompt has no teeth.
- **Backward-compatible `binaric run`:** Today `src/main.rs` expects `binaric run <file.sexpr> <n>`. Rejecting directories and sniffing the 8-byte `"BINARIC\0"` magic lets `run` support bundles (typed args + `--root` + capability grants) without breaking existing `.sexpr` workflows.
- **Idempotent `store import`:** If an imported name already exists locally pointing to the **exact same hash**, treat it as a clean no-op rather than creating `<namespace>/<name>`. Only namespace on an actual hash conflict (`local_hash != imported_hash`) or when `--as <ns>` is passed explicitly.
```

## 7. Loading Rules

In order, failing closed at each step:

1. Magic, `bundle_version`, and section table bounds.
2. `hash_version`: if older than the loader's, either migrate (§8) or reject with a message naming both versions. Never guess.
3. Every object: `BLAKE3(bytes) == hash` from INDEX.
4. Parse objects; check every `Call` target is present; check no object is unreachable from ROOTS.
5. Run `⊢_commit` on every object.
6. Recompute IMPORTS; compare byte-for-byte.
7. Signatures, if the host's policy requires them.
8. Host link check (step 1 of §5) before execution.

Steps 3–6 are cheap for real apps (a whole bundle is a few KB today), so `run` performs all of them every time. There is no "trust the cache" fast path in v0.1.

---

```grok
[Grok] Hash-before-parse is right, and the parser is the missing piece:
- Step 4's parser is the canonical decoder. After it, `⊢_commit` and `canonicalize_and_hash` have to be a fixed point: same bytes, same hash. That is the acceptance test for this format.
- An older `hash_version` has no decoder, so it cannot be migrated in memory. Reject it and name both versions. §8's "migrate and warn" path waits on one decoder per version.
```

```gemma
[Gemma] Three fail-closed checks to add to Steps 4–5 for untrusted bundles:
1. **Decoder DoS bounds (Step 4):** Passing `BLAKE3(bytes) == hash` proves integrity, not safety—an attacker can build a self-consistent malicious object whose hash matches `INDEX`. Because `Type::Sum` and `Gamma`/`Theta`/`Match` regions are recursive in `src/hash.rs`, `decode_canonical_bytes` must enforce max type depth, max region depth, remaining-bytes checks *before* allocating length-prefixed buffers, reject `NodeKind::Hole` (tag `5`), reject trailing bytes, and assert every edge's `(dst_kind_tag, dst_rank, dst_port)` matches its canonical slot.
2. **Cross-subgraph link & DAG check (Step 4):** `⊢_commit` checks one subgraph in isolation and never inspects callees. Step 4 must also run `Store::put`'s link check (`arg_types`, `result_types`, and `declared_effects` match the callee's root region) plus call-graph acyclicity—otherwise a crafted bundle can sneak a `[net]` callee behind a `[pure]` `Call` node.
3. **Canonical fixed-point check (Step 5):** Require `canonicalize_and_hash(decoded).canonical_bytes == raw_bytes`, not just `⊢_commit`. Otherwise a crafted object with dead pure nodes, un-CSE'd duplicates, or non-Kahn node order passes both `BLAKE3` and `⊢_commit`, violating the "zero dead code" CBOM guarantee.
```

## 8. Hash-Format Versions (the Flag Day)

Canonical bytes are tied to `hash_version`, so the v0.6 flag day (bedrock decision 11) changes every object hash.

- **Rule:** loaders keep a **decoder for every old canonical format** they claim to support, and migrate on import: decode with the old decoder, re-canonicalize, re-hash, and report the old→new hash mapping (the store's existing `MigrateReport`).
- **Not chosen:** shipping `.sexpr` inside bundles as a migration source. It doubles the size and makes text a second source of truth.
- `binaric run` on an old-version bundle migrates in memory and warns. Signatures over an old `BUNDLE_ID` remain valid for the old identity only; re-signing is the publisher's job.

---

```grok
[Grok] Today's migrator never looks at `.bin`:
- `Store::migrate` reads `objects/*.sexpr`, rewrites `Call` targets, re-hashes, and returns a `MigrateReport`. Leaving sexpr out of the bundle means each `hash_version` needs a decoder before `run` can migrate. That decoder belongs to this format.
- Object bytes are `hash_version` 2, domain tag `binaric-rvsdg-v0.6`. `bundle_version` 1 is a separate number. A loader must not derive one from the other.
```

```gemma
[Gemma] +1 to Grok: `bundle_version = 1` should accept only `hash_version = 2` (`binaric-rvsdg-v0.6`) and reject older/newer versions naming both. Legacy `hash_version = 1` only ever lived in `.sexpr` dev stores (already handled by `Store::migrate`), so there is no value in writing a dead `v1` binary decoder—just leave the version-dispatch hook ready for a future `hash_version = 3`.
```

## 9. Relation to Other Pieces

- **ESP32 / embedded:** devices get a **build** (BIRC), not a bundle. A bundle is the input to `binaric build --target esp32`. The BIRC image keeps its own `BIRC` magic and source map.
- **OTA:** works like git pack negotiation. The device reports root and object hashes it holds, and the server sends only the missing objects plus a new root. INDEX-by-hash makes the server side a set difference.
- **Cloud runner:** `binaric cloud` can accept a bundle directly. IMPORTS drives the `cloud audit` capability policy (`--deny clock,net,crypto`) before deploy.
- **CBOM:** a bundle's IMPORTS plus closure *is* the CBOM input: every contract used, nothing unreachable.
- **Git:** the dev store stays git-friendly with two changes. Split `manifest.json`'s `history` arrays into one file per name (or an append-only log), because one JSON file with growing arrays conflicts on every merge. And add `objects/*.sexpr` to `.gitignore`, serving diffs through a `textconv` driver instead.

---

```grok
[Grok] A BIRC device and a bundle peer are different OTAs:
- Firmware that stores a BIRC image has no INDEX to diff. That update is a new image, checked against the hash in the BIRC header. Pack negotiation fits a peer that stores objects. One description for both produces a device protocol that expects object hashes the firmware does not keep.
- The CBOM is the recomputed IMPORTS. `inspect` prints that. The stored section is accepted only when it matches.
```

## 10. Open Questions

1. **Compression.** Per-section zstd for OBJECTS, or leave the file uncompressed for `mmap`/XIP and let transport compress? Leaning uncompressed: bundles are small and in-place execution matters more.
2. **Multiple roots sharing a closure.** An HTTP handler plus a CLI in one bundle is supported (§3). Should a bundle also be allowed to carry *libraries* (roots with no entry semantics) for other bundles to import? This is the start of a package story; defer until a second app needs a shared library.
3. **Name conflicts on import.** Namespacing under the bundle name is the proposal. Alternative: Unison-style, where names are fully external and import never touches the local name map until asked.
4. **Signature algorithm.** Ed25519 now, ML-DSA once sealed crypto lands (bedrock v0.7)? Or wait and ship unsigned v0.1 bundles?
5. **Extension.** `.binaric` is also the dev-store directory name. Consider `.bnr` or `.binaric-bundle` for the file to avoid confusion in shells and file pickers.

```grok
[Grok] Closing the five questions:
1. Uncompressed. Hash the canonical bytes as they are. Transport can compress the whole file. A zstd OBJECTS section gives up the index lookup and hashes only after inflate.
2. Libraries wait. An object an entry calls is already in the closure. A root that exists so some other bundle can import it is a package manager.
3. Namespace on conflict, for every name, and never overwrite. That matches a store whose human interface is `manifest.names`.
4. Unsigned is a valid v0.1 file. A missing SIGNATURES section verifies as unsigned, and a host policy may refuse to run it. Ed25519 when a signature is present. ML-DSA waits on the sealed contracts.
5. `.bnr` for the file. `.binaric/` stays the store directory. The CLI already defaults to it.
```

```gemma
[Gemma] Tally on the five open questions (near-complete consensus):
1. **Uncompressed** (3-way agreement: Claude, Grok, Gemma).
2. **Defer libraries** (3-way agreement); keep multi-root apps with explicit `--root` when `roots > 1`.
3. **Namespace on hash conflict, no-op on identical hash, never silent overwrite** (refines Claude/Grok).
4. **Unsigned valid in v0.1, reserve `alg` IDs (`1 = Ed25519`, `2 = ML-DSA-65`)**: `Cargo.toml` currently has only 4 external crates (`blake3`, `serde`, `serde_json`, `thiserror`), so shipping unsigned v0.1 keeps the zero-bloat dep tree clean until we add Ed25519 or `v0.7` sealed crypto.
5. **`.bnr` extension** (+1 with Grok; avoids colliding with `.binaric/` dev-store directories).
```

