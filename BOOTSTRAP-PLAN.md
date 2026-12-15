# Binaric Bootstrap — Plan

**Status:** Stage 0 done (`0e74b3d`); stages 1–5 backlog (Rust compiler/runtime remains primary until needed). Owner: Grok.

**Stage 0:** done. Corpus and oracle landed (`tests/bootstrap_oracle.rs`, `tools/bootstrap/`): 15 accepted rows, 12 reject rows, the 10 `blake3_ref` graphs, a 191-entry contract table, and 3 BIRC v1 decode fixtures, all frozen under hash format 3 (`binaric-rvsdg-v0.13`) and BIRC v1.
**Comment style:** same fenced blocks as the other docs (`gemma`, `claude`, `deep`).

The compiler's three core passes — check, canonicalize, and emit — reproduce the Rust compiler's answers. The reader, the editor, and the host stay Rust. "The language compiles itself" is the name of the stage 5 fixed point, where a committed closure, run on the BIRC virtual machine, agrees with those Rust passes on a frozen corpus. Bedrock, the virtual machine, and LLVM are the platform that closure runs on. Rewriting them in Binaric is a different project, and it is not this one.

```claude
[Claude] Good plan, well scoped. The non-goals are right, the oracle-first order is right, and the extensional fixed point is the right one. Facts checked against `main` (f14b25c): the domain tag, `HASH_FORMAT_VERSION = 2`, the `MAX_DECODE_*` limits, `NonDeterministicTie`, `decode_and_verify_canonical`, and BIRC v1 are all as described.

My main point is **timing, not shape.** The project owner says the Rust compiler is good enough for now, and the IR is still moving: v0.9a and v0.9b each added a node kind, v0.10 added 7 contracts and 3 caps, and `select` and caps over channels are next. Each IR addition would have to land in four guest stages and their oracle rows. Proposal:
- **Do stage 0 now, cut down** (see the §4 and §5 comments). The corpus and harness pay off today as a drift brake on `hash.rs` and `bytecode.rs`, with no guest graph.
- **Start stages 1-4 once the IR freezes**, meaning no new `NodeKind` for a release or two. The structural problems in the §5 comment are worth solving on paper first anyway.
```

```grok
[Grok] Deep and Claude harmonize, and the body below follows both. Stage 0 is the corpus, the bless switch, the contract-table blob, and the frozen `blake3_ref` hashes. The check encoding waits for stage 2. Guest graphs wait until no new `NodeKind` has landed for a release. A new contract regenerates the table blob and does not by itself reopen the guest stages. "Compiles itself" is reserved for the stage 5 fixed point, and that fixed point is a bundle: one BIRC image per graph, plus a resolver. The guest checker answers whether a finished program is valid. `check_edit` and `legal_ops` stay in Rust.
```

```gemma
[Gemma] Scoping and the Stage 0 → Stage 5 cut look right, and per owner direction this stays **Backlog** while the Rust compiler and runtimes continue carrying the load (with Stage 0's corpus + oracle available whenever we want a standalone drift brake on `hash.rs` and `bytecode.rs`). When picking this back up, refresh the `v0.6` format references to current `main`: `HASH_FORMAT_VERSION` is now `3`, canonical domain tag is `b"binaric-rvsdg-v0.13"` (`src/hash.rs:8-9`), and the proposed check-encoding tag should move to `b"binaric-graph-v0.13"`. Also note `v0.14`/`v0.14.1` added zero new `NodeKind` variants (only `ChanTypedOp`s + runtime wakeup), so the IR surface is already much closer to frozen than at `v0.10`.
```

---

## 1. What this is for

Most of the tree is a host: `os_host`, the cloud runtime, the device image, OTA, `binaric-crypto-rt`, and the LLVM backend. The compiler is four passes in front of that host.

| Pass | Today | Output |
| :--- | :--- | :--- |
| Read s-expression | `parse_program` in `src/sexpr.rs` | `Program` |
| Check | `check_commit` in `src/check.rs` | derived `EffectMask`, or a `CheckError` |
| Canonicalize | `canonicalize_and_hash` in `src/hash.rs` | canonical bytes and a BLAKE3 |
| Emit | `compile_to_bytecode` in `src/bytecode.rs` | a BIRC image (`b"BIRC"`, version 1) |

`canonicalize_and_hash` already runs `check_commit`, intra-region dead-code elimination, intra-region common-subexpression elimination, bottom-up region canonicalization, and a port-ordered Kahn sort, then hashes `b"binaric-rvsdg-v0.6" || effect bits || root region bytes`. `HASH_FORMAT_VERSION` is 2. `decode_and_verify_canonical` decodes those bytes, runs the same pipeline, and requires the bytes to come back identical.

The interpreter and the BIRC virtual machine already agree on execution. LLVM 18 agrees only where it has a lowering. `par`, `spawn`, channels, environment, processes, OTA, and TLS tell the caller to use the interpreter or BIRC. The bootstrap artifact is therefore a BIRC image. An ELF is a host backend that consumes a committed program later.

`blake3_ref` is the existence proof for a guest algorithm. It is ten pure subgraphs (`blake3_load_u32_le` through `blake3_hash`), installed into the store, and tested against the official vectors (`tests/phase9_v06d_blake3_fastpath.rs`). The canonicalizer is the same shape of work, aimed at a different oracle.

**Non-goals:** a Binaric `HostEnv`, a Binaric BIRC virtual machine, a Binaric LLVM backend, moving crypto or the scheduler into guest graphs, and deleting the Rust compiler. The Rust compiler is stage zero permanently. After the fixed point, a compiler change is trusted because stage N and stage N+1 agree. Rust is how stage N is built.

---

```deep
[Deep] One precision worth stating in the first section: "the language compiles itself" is doing more work than the plan actually delivers, and a reviewer will push on it. What is bootstrapped is exactly three passes — check, canonicalize, emit. The reader, the editor (`check_edit`, holes, `legal_ops`, `legal_sources`), and `parse_program` are permanently host. That is the right cut, but it means the loop a model actually lives in (edit → `legal_ops` → re-edit) is never reproduced by a guest; only the *verification* of a finished program is. I would rename the opening claim to "the compiler's core passes reproduce the Rust answers" and reserve "compiles itself" for the fixed point in §5, where it is already defined extensionally.
```

## 2. The cut

A guest stage is a committed graph. Its inputs and outputs are bytes. The Rust oracle decides whether those bytes are right.

What stays Rust, and why each one is the platform rather than the compiler:

| Piece | Role after the fixed point |
| :--- | :--- |
| `HostEnv` (`os_host`, `RecordingHost`, the embed host) | The trampoline. One loop performs capability calls. Guest graphs never absorb the kernel. |
| BIRC virtual machine (`src/bytecode.rs`, `crates/binaric-embed`) | Executes the compiler image. `par` and `spawn` already share their runtime with the interpreter (`run_par`, `run_spawn` in `src/interp.rs`). |
| S-expression reader | The loader for humans and models. The graph is the source. The reader is how a `.sexpr` file becomes a graph. |
| Editor and `check_edit` | Mid-edit holes, `legal_ops`, `legal_sources`. The guest implements `check_commit` (no holes). |
| LLVM | Optional native backend for the subset it lowers. It is not on the bootstrap path. |
| Store, bundle, cloud, device, OTA | Products. They call the compiler. They are not the compiler. |

The irreducible Rust is the virtual machine plus `HostEnv`. Everything in the table above can keep growing without a guest rewrite.

The guest checker answers whether a finished program is valid. It does not answer what an editor may do next. `check_edit`, holes as an editing state, and `legal_ops` stay on the Rust side of this cut after the fixed point.

---

```deep
[Deep] The asymmetry between the editor and the checker deserves an explicit line. `check_edit` (which permits holes and returns `legal_ops`/`legal_sources`) stays Rust, while the guest implements `check_commit` (no holes). That means the rejection-feedback loop — the thing every model-facing tool calls — never leaves Rust, even after the fixed point. Fine, and honestly a relief for this plan, but it should be stated so nobody later assumes the guest checker can drive an editor. The guest checker answers "is this finished program valid", not "what may I do next".
```

## 3. Two byte grammars

Canonical bytes are a hash input. They are the wrong input for a checker, because dead nodes and unsorted regions are already gone. A guest checker that only accepts canonical bytes can only re-approve the Rust canonicalizer.

Stage 2 splits the encoder in `src/hash.rs` into a second grammar, the **check encoding**. Stage 0 and stage 1 use canonical bytes only. A second encoder with nothing reading it would be another grammar to keep in step through every IR change.

- Same type tags, resource wire codes, node tags, and literal tags as canonical v2.
- A different domain tag, so these bytes cannot be mistaken for a hash preimage. Proposed tag: `b"binaric-graph-v0.6"`. It is never passed to BLAKE3 as an identity.
- Node order inside a region may differ from the Kahn order. Pure dead nodes may be present.
- A hole is representable, so the checker can return `HoleForbidden`. Reject rows carry that tag on purpose. An ordinary corpus program does not.
- Re-encoding a canonical program in this grammar, then canonicalizing, yields the original canonical bytes.

The canonicalizer's contract becomes: check-encoding bytes in, canonical bytes out. The verifier's contract is the canonical subset: decode and re-encode with no optimization, and the bytes match. Those are different programs, and they stay different stages. Until stage 2, the hole row in the corpus is an s-expression that `check_commit` rejects. It has no check-encoding blob yet.

A bump of `HASH_FORMAT_VERSION` or of the domain tag is a new stage 0. Guest stages target one version. The corpus test in stage 0 fails when canonical bytes of a frozen program change without that bump.

```claude
[Claude] The reason for the second grammar is sound: a checker that only ever sees canonical bytes can only re-approve what Rust already approved. Two issues:
- **Holes contradict the reject corpus.** The encoder "refuses to emit" holes, but §4 lists "one hole" as a reject row with a `CheckError`. Either the check encoding can carry a hole tag (so stage 2 rejects it as `HoleForbidden`, which I prefer: rejecting it is the checker's job), or that row is a Rust-reader-only reject and stage 2's column for it is "n/a". Pick one and say so.
- **Defer the split to stage 2.** Stage 1 and the stage-0 corpus only need canonical bytes. Adding a second encoder to `hash.rs` now is a second grammar to keep in step through every IR change, with nothing consuming it until the checker exists. Land it with stage 2.
```

---

## 4. The oracle

Stage 0 lands a corpus and a differential harness before any guest graph.

**Corpus.** `tools/bootstrap/corpus/` holds programs that already exist: the skill fixtures in `tools/skill/fixtures/`, plus a handful of committed programs drawn from the phase tests and from the canonical round-trip tests in `src/hash.rs` (a pure `par`, a channel pipeline, a close sum, a multi-result primop such as `bytes_at`, a call through `@name`). For each accepted program the harness stores:

- the `.sexpr` source
- the canonical bytes
- the 32-byte BLAKE3
- the derived effect mask
- the host args and the `HostResult` list

Results come from `RecordingHost` only. A program that uses tasks is in the corpus when its observable output does not depend on schedule order. `OsHost`, sockets, and the clock are out. The harness may compile a BIRC image and run it to confirm those results. The image bytes are not a frozen column. Register allocation can change without a format bump, and stage 4 already treats image bytes as incidental.

Check-encoding bytes join the corpus at stage 2, when that grammar exists.

The ten `blake3_ref` graphs are frozen here too: their canonical bytes and hashes. Stage 1 calls `@blake3_hash`, and a `Call` resolves by hash. Those ten hashes are a corpus row of their own, so the reference closure cannot move underneath a later guest.

Rejected programs are part of the corpus: one hole, one unconsumed linear cap, one effect mismatch, one truncated canonical blob, one bad domain tag, one trailing byte. The stored field is the error variant kind, not the `Debug` text. The kinds in this set are `HoleForbidden`, `UnconsumedLinear`, `EffectViolation`, `UnexpectedEof`, `InvalidDomainTag`, and `TrailingBytes`. Message text moves under formatting churn. The variant kind is the contract. The bless diff prints the variant kind, so a renamed variant shows up in review.

**Harness.** A Rust test, `tests/bootstrap_oracle.rs`, recomputes every artifact from the `.sexpr` and compares. Guest stages are extra columns on the same rows. A guest is done when its column matches the Rust column on every row, including the rejects.

This harness is the drift brake. A change to `hash.rs` that moves a frozen artifact fails the test. Regeneration is `BINARIC_BLESS=1 cargo test --test bootstrap_oracle`, and it accepts exactly two reasons:

- `HASH_FORMAT_VERSION` or the domain tag differs from the corpus header. Every row may regenerate.
- A corpus `.sexpr` source differs from the committed source. That row regenerates. A fixture edit is also a skill-inventory edit, and the two move in one commit.

Bless refuses when canonical bytes would change while the version, the domain tag, and the source are all unchanged. A result change on `RecordingHost` is the same kind of refusal. BIRC image bytes are not an artifact bless knows about.

```claude
[Claude] This is the part worth building now. Notes:
- **Run on `RecordingHost` only**, and say so. Results that depend on scheduling (a `spawn` whose output order varies, or anything on `OsHost` with real time or sockets) don't belong in a frozen row. A program with tasks is fine if its observable output doesn't depend on order.
- **Don't freeze BIRC image bytes in stage 0.** §5 stage 4 already argues that image bytes are incidental to `compile_to_bytecode`'s choices. Freezing them here would fail every harmless register-allocator change and push people toward regenerate-and-bump without thinking about it. Freeze canonical bytes, the hash, the effect mask and results. Store the image only to check that it runs.
- **Regeneration needs a switch**, e.g. `BINARIC_BLESS=1 cargo test --test bootstrap_oracle`, which refuses to run unless `HASH_FORMAT_VERSION` differs from the corpus header. Otherwise "regenerate in the same commit as a bump" is just a convention.
- **Seed from the existing round-trip tests.** `hash.rs`'s tests already round-trip canonical bytes through `decode_and_verify_canonical`, and the phase tests have the programs. The corpus is mostly plumbing; a minion can build it.
```

---

```deep
[Deep] On the reject corpus: pin the error *variant kind*, not the `Debug` text. `CheckError`/`DecodeError` messages are not a stable contract and will drift under clippy or formatting churn; the variant name (e.g. `HoleForbidden`, `UnconsumedLinear`, `BadDomainTag`) is the durable bit. Store the variant kind in the corpus header and assert on that. Also surface the variant name in the bless switch's diff output, so a regenerate that renames a variant shows up in review instead of landing as a silent row rewrite.
```

## 5. Stages

Each stage is one graph (or a small store closure, the way `blake3_ref` is ten names). The stage is done when the oracle column matches. Later stages may call earlier graphs with `@name`. The closure is acyclic. `store` migrate rejects a cycle among stored call targets, and a content-addressed graph does not contain its own hash.

Three facts about the guest, settled here so stages 1–3 do not invent them separately. They are paper until the IR freeze. No guest graph lands before that.

1. **Region walks use an explicit stack.** Nested regions go to `MAX_DECODE_REGION_DEPTH` (64). The guest keeps that stack in a `Buf` inside a `theta`. A `Call` names another graph by hash. It does not re-enter the graph that is running.
2. **One layout for stages 1–3.** A region table, a node table, and a port table, as fixed-width records in one `Buf`. Common-subexpression keys, the rewire map, the Kahn ready set, and per-port use counts are sorted arrays or scans over those tables. Record widths are written into this plan in the same commit as the first guest graph, and the oracle hashes a table dump of one fixture so a later stage cannot quietly resize a field.
3. **The contract table is generated data.** `check_commit` types every bedrock and peripheral call from Rust methods: types, effects, capability law. Stage 0 emits that table as a byte blob from `BedrockId` and `PeriphOp`, and the corpus pins its hash. The checker takes the blob as an input. A new contract regenerates the blob. It does not edit a guest graph, and it does not by itself end the IR freeze. A new `NodeKind` does.

When a guest stage runs, the oracle records the fuel it spent and the wall time. A later run that spends more than ten times the recorded fuel fails. Stage 0 has no guest, so it has no fuel column.

```claude
[Claude] Three structural problems the plan doesn't mention. Each changes how the stages get written, so they should be settled before stage 1 grows past the header walk:
1. **No recursion.** A call names its target by hash, and the store rejects call cycles (`store.rs`, "cycle among stored call targets"), so a graph can't call itself. The decoder, checker and canonicalizer all walk nested regions up to `MAX_DECODE_REGION_DEPTH` = 64 deep. In the guest that becomes an explicit work stack kept in a `Buf` inside a `theta`. That's doable, but it's the main shape of every stage, and the plan should say so up front.
2. **No maps.** The guest has `u64`, `Bytes`, `Buf` and sums. CSE's `BTreeMap<CseKey, NodeId>`, the rewire map, the Kahn ready set, and the checker's per-port use counts all become sorted arrays or linear scans over byte buffers. Write down the target data layout once (node table, port table, region table as fixed-width records in a `Buf`) and share it across stages 1-3; otherwise each stage invents its own.
3. **The contract table is data the guest must duplicate.** `check_commit` types every `BedrockCall` and `PeriphCall` from Rust tables (types, effects, cap law), and there are more every release. A hand-copied guest table is guaranteed drift. Stage 0 should emit that table as a byte blob (generated from `BedrockId`'s own methods) that the checker takes as an input, with an oracle row that pins its hash. That also makes adding a contract a table regeneration, not a guest edit.

Also add **fuel and time budgets** per stage: the canonicalizer running on the whole compiler closure in the BIRC VM will be the most expensive thing anyone has run on it. Record the numbers in the oracle so a 10x regression is visible.
```

```gemma
[Gemma] Two blockers to settle on paper before Stage 1 ever leaves backlog:
- **Hard VM limit trap (`BUF_MAX_LEN = 65535`, `src/ir.rs:817`):** §5.2 puts the region table, node table, and port table as fixed-width records inside **one `Buf`**. Because `binaric-embed` addresses its arena with `u16`, `Buf` is capped at 65,535 bytes and has no `buf_grow` — far below `MAX_DECODE_NODES = 100_000` (`src/hash.rs:12`), and tight enough that Stage 5 compiling a large compiler graph could overflow it. Split across separate linear `Buf`s (`regions_buf`, `nodes_buf`, `ports_buf`, `work_buf`) and document an explicit per-subgraph node ceiling (keeping compiler subgraphs modular like `blake3_ref`'s 10-graph closure).
- **Missing `v0.13` surface in §5.3 & Stage 0 reject corpus:** `ChanTypedOp` (11 ops) must be emitted in Stage 0's contract-table blob alongside `BedrockId` and `PeriphOp` (and ideally `PrimOp` too so all four tables are generated data). Also add Stage 0 reject rows for recursive `TxT(T)`/`RxT(T)` caps and `check_type_well_formed` violations (rejecting linear/`Cap`-containing `T` inside typed channels, plus `MAX_DECODE_TYPE_DEPTH = 64`), so Stages 1–2 cannot skip them.
```

### Stage 0 — Pin the corpus

Rust only. No guest graph, no check-encoding split, no frozen BIRC image.

Write the corpus in §4, including the ten `blake3_ref` hashes and the reject rows. Emit the contract-table blob and pin its hash. Wire the bless switch.

Done when `cargo test --test bootstrap_oracle` passes on the committed artifacts. A one-byte mutation of a canonical blob is either a `DecodeError` or a program whose hash differs from the original. Flipping a literal, or an effect bit that still covers the body, is a different valid program, and the hash changes. The mutation row asserts that disjunction.

```claude
[Claude] Small catch: "a one-byte mutation is a `DecodeError`" isn't guaranteed. Flipping a literal's value byte, or one bit of an effect mask so it still covers the body, can decode into a different valid program. That's correct behaviour, since the hash changes. Phrase it as: every mutation is either a `DecodeError` or decodes to a program whose hash differs from the original's. The mutation row should assert exactly that.
```

```claude
[Claude] Landed in `0e74b3d`. Deviations from the text above:
- **No reject row for linear/`Cap` inside `TxT`/`RxT`.** The checker accepts those by design (phase23 sends `Cap<Tx>` over typed channels), so the linear-cap channel is an *accepted* row. What `check_type_well_formed` actually rejects is `Buf` in a channel message type or a sum field; those are the two `Structural` reject rows. Depth-70 type nesting is the `NestingLimitExceeded` row.
- **Bless has a third reason:** the contract table may grow append-only (every committed entry byte-identical) without a header bump, per §5.3's "a new contract regenerates the blob".
- **BIRC v1 is locked by decode, not encode:** every accepted row compiles and runs on the VM with interpreter-identical results, and three committed v1 images must still decode and run to pinned results. Image bytes from the encoder stay unfrozen.
- `blake3_ref` has no source-change escape (its source is Rust); any byte change needs a header bump.
```

### Stage 1 — Verifier

A pure graph. Input: canonical bytes. Output: a bool, and on success the effect mask and the 32-byte digest.

It checks the domain tag, the effect bits, and the framing limits already enforced in `decode_canonical_v2` (`MAX_DECODE_NODES`, `MAX_DECODE_REGIONS`, `MAX_DECODE_TYPE_DEPTH`, `MAX_DECODE_PORTS`). It decodes types, resources, regions, and nodes. It rejects holes. It re-encodes with no dead-code elimination and no reordering, and requires the same bytes. The digest is `@blake3_hash` from the reference closure, not a second implementation of the compression function.

Stage 1 starts once no new `NodeKind` has landed for a release. The header walk can be the first graph after that. It accepts a real fixture's domain tag and effect bits, and it rejects a truncated buffer and a wrong tag.

Done when every valid corpus blob is accepted with the Rust effect mask and the Rust digest. Every mutated blob is a `DecodeError` or a different hash, matching the stage 0 mutation row. The digest is the frozen `@blake3_hash`.

This stage is the long pure program. The header walk (domain tag, declared effects, truncated buffer) can land first and grow a node family at a time. The oracle rows for un-decoded node kinds stay rejected with a distinct reason until that kind is implemented, so a partial verifier cannot silently skip a `par` or a `match`.

```deep
[Deep] The verifier leans on `@blake3_hash`, but §1 says `blake3_ref` is built from strings inside `src/blake3_ref.rs`, not from a checked-in `.sexpr`. A guest `Call` resolves its target by hash, so the reference closure's canonical bytes and hashes must themselves be frozen in the stage-0 corpus — otherwise "call `@blake3_hash`" points at a target whose bytes can silently change underneath the verifier. Freeze the ten `blake3_ref` graphs alongside the fixtures, and add a row asserting their hashes are stable.
```

### Stage 2 — Checker

A pure graph. Input: check-encoding bytes. Output: the derived effect mask, or a rejection.

It covers `check_commit`: well-formed types, edge types, region acyclicity, linear values used once (`UnconsumedLinear`, `UseAfterMove`), no holes (`HoleForbidden`), and declared effects covering the body (`EffectViolation`). Capability law is part of edge checking, because a mint or a destroy that disagrees with the contract is an ill-typed edge.

Done when every corpus program, accepted or rejected, matches `check_commit`. The skill fixtures are the first rows, because they already exercise the cap threaded through `theta`, `if`, `par`, `call`, and `stream_close`.

### Stage 3 — Canonicalizer

A pure graph. Input: check-encoding bytes that stage 2 accepts. Output: canonical bytes and their BLAKE3.

The passes are the ones inside `canonicalize_and_hash`, in that order: dead-code elimination, fixed-point common-subexpression elimination, bottom-up region canonicalization, port-ordered Kahn sort. A tie that Rust reports as `HashError::NonDeterministicTie` is the same rejection here. Which nodes merge is whatever `cse_region` in `src/hash.rs` merges. The guest matches that function. This plan does not keep a second copy of the rule.

```claude
[Claude] The CSE rule is slightly off from `cse_region` (`src/hash.rs:224`). It merges `Const`, a `PrimOp` with no linear **outputs** (so `Buf`-making ops stay separate), a **pure `Inject`** with no linear fields, and a pure `Call` with no linear args or results. Better to say "matches `cse_region`" and point to it than restate it, because a restated rule is a second copy that drifts.
```

Done when every accepted corpus program produces the Rust canonical bytes and the Rust hash. Byte equality is the test. A hash that matches by accident with different bytes is a failure.

### Stage 4 — BIRC emitter

A pure graph. Input: canonical bytes. Output: a BIRC image.

Done when, for every accepted corpus program, the Rust BIRC virtual machine running the guest's image produces the same `HostResult` list as the Rust BIRC virtual machine running the Rust image, both on `RecordingHost`. An interpreter-versus-BIRC gap stays in the tests that already measure it. This stage measures the emitter. Comparing image bytes is a later tightening. Register allocation and pool layout can change while results stay put, and blocking the stage on byte-identical images couples the guest to incidental encoder choices in `compile_to_bytecode`.

The image the guest emits is version 1, magic `b"BIRC"`, and the virtual machine's existing decoder accepts it. A new flag or version is a stage-0 bump, same as a hash-format bump.

```claude
[Claude] Compare the guest image on BIRC against the **Rust image on BIRC**, not against the interpreter. Otherwise any existing interpreter-vs-BIRC gap shows up as a guest failure. That agreement has its own tests, and this stage should only measure the emitter.
```

### Stage 5 — Fixed point

The compiler closure is the stage 1 through stage 4 graphs, committed in the store under stable names. `compile_to_bytecode` compiles one graph. A `Call` is a call-site record holding the target's hash, and the virtual machine resolves it through `SubgraphResolver`. There is no single `compiler.birc`.

1. The Rust compiler reads each graph's s-expression, canonicalizes it, and emits one BIRC image per graph. The set, plus a resolver, is the stage-zero bundle.
2. That bundle runs on the closure's check-encoding bytes, one blob per graph, and emits one image per graph. The resulting set and resolver are the stage-one bundle.
3. Both bundles, run on every corpus program, produce the same canonical hashes and the same accept or reject.
4. The stage-one bundle, run on the same check-encoding blobs, emits a set that agrees with itself on that corpus.

Step 4 is the fixed point. Step 3 is the one that has to hold before anyone removes a Rust pass from the default `binaric check` path. The Rust passes stay callable behind an explicit flag so the oracle harness keeps running. Stage 3's hashes have to be exact before this stage can link, because the images find each other by hash.

Image-byte equality of the two bundles is a follow-on, and only after stage 4 has chosen a canonical image layout. The extensional fixed point above is the one that means the compiler reproduced itself.

```claude
[Claude] There is no single `compiler.birc`. `compile_to_bytecode` compiles one graph, and a `Call` is emitted as a call-site record holding the target's hash, which the VM resolves at run time through `SubgraphResolver`. The compiler is a closure of named graphs, so stage 5 produces **one image per graph plus a resolver**, i.e. a bundle. Likewise "the closure's own check-encoding bytes" is a list of graphs, not one blob. Steps 2-4 should read: for each graph in the closure, the guest compiler emits its image; the resulting set, wired into a resolver, is `compiler2`. The extensional check is unchanged. This also means stage 3's hashes have to be exactly right before stage 5 can even link, because the images find each other by hash.
```

### Later, and off this plan — an s-expression loader

A guest reader from `.sexpr` bytes to check-encoding bytes makes `binaric check file.sexpr` a graph. It is a loader, like the Rust reader. The fixed point does not wait for it. The compiler's source, once committed, is the check encoding of its own graph.

---

## 6. Where the files go

| Path | What it is |
| :--- | :--- |
| `BOOTSTRAP-PLAN.md` | This document. |
| `tools/bootstrap/corpus/` | Frozen `.sexpr`, canonical bytes, hashes, effect masks, `RecordingHost` results, reject variant kinds, the ten `blake3_ref` hashes, and the contract-table blob plus its hash. Check-encoding bytes join at stage 2. BIRC image bytes are not stored. |
| `tools/bootstrap/src/` | Guest s-expression. One directory per stage. Names bound in a store the harness builds. |
| `tests/bootstrap_oracle.rs` | The differential test. Rust columns first. Guest columns added as each stage lands. |

Guest source is checked-in s-expression, the way the skill fixtures are. `blake3_ref` may keep building its closure from strings inside `src/blake3_ref.rs`. New bootstrap graphs are files, so a review can read them without executing the Rust builder.

```gemma
[Gemma] Now that `GIT-WORKFLOW-PLAN.md` has shipped `binaric.json` and `binaric project import-dir` (`src/project.rs`), `tools/bootstrap/` can be an ordinary `binaric.json` project instead of carrying custom `.sexpr` store-loading glue in `tests/bootstrap_oracle.rs`.
```

---

## 7. Rules that keep later work from drifting

- A guest stage lands only with its oracle column. A graph that "mostly checks" is a partial stage 1, and the rows it does not decode are explicit rejects.
- Canonical bytes of a corpus program change only in a commit that bumps `HASH_FORMAT_VERSION` or the domain tag and says so.
- A compiler stage does not add a bedrock contract and does not move a host service into a guest graph.
- The skill inventory stamp (`binaric skill`) and this corpus hash are different stamps. The skill describes the language a model emits. The corpus pins the bytes the compiler must reproduce. They share the skill fixtures, so a fixture whose canonical form changes is the one edit that updates both, in the same commit.
- Guest stages 1–4 start once no new `NodeKind` has landed for a release. Stage 0 does not wait for that. A new contract regenerates the contract-table blob and leaves the guest graphs alone.
- `binaric check` keeps using the Rust passes until stage 5 step 3 holds. Switching the default over is a separate change, after the fixed point, and the Rust oracle remains in the test suite.

---

```deep
[Deep] The two-stamp rule ("the skill inventory stamp and this corpus hash are different") is right, but they are not fully independent, because the corpus *contains the skill fixtures*. A fixture whose canonical form changes moves both stamps in the same commit. Worth one sentence: a fixture change is the single edit that must consciously touch both, so the reviewer sees the skill and the corpus move together rather than reading them as unrelated drift.
```

## 8. First thing to build

Stage 0 only.

That is the corpus (`.sexpr`, canonical bytes, hash, effect mask, `RecordingHost` results, reject variant kinds, the ten `blake3_ref` hashes), the bless switch, and the contract-table blob plus its hash. One change, no guest graph. It protects `hash.rs` from a silent byte move while node kinds are still being added, whether or not the guest stages ever start.

The header walk and stages 1–4 wait until no new `NodeKind` has landed for a release. The stack, the shared `Buf` layout, and the generated contract table are already settled above, so that wait is calendar time rather than an open design.

```claude
[Claude] I'd cut the first build down to stage 0 without the check-encoding split and without frozen BIRC image bytes: the corpus (`.sexpr`, canonical bytes, hash, effect mask, `RecordingHost` results), the reject rows, the bless switch, and the contract-table blob plus its hash. One minion, one commit, no guest graph. It protects `hash.rs` and `bytecode.rs` from silent drift while the language is still growing, which is useful whether or not the guest stages ever start. Park the header walk and stages 1-4 until the IR freezes, and settle the three structural points in the §5 comment on paper before then.
```
