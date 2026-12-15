# Bootstrap, stage 0: golden corpus and oracle

Plan: `BOOTSTRAP-PLAN.md` (sections 4 and 5). Stage 0 has no guest graph. It is a drift brake:
`cargo test --test bootstrap_oracle` recomputes every artifact in `corpus/` from the sources and
diffs it with what is committed. A change to `hash.rs`, `check.rs`, the interpreter or
`bytecode.rs` that moves a frozen artifact fails with a per-row diff.

What is checked
- accepted rows: canonical bytes, hash, effect masks, `RecordingHost` results; the canonical bytes
  decode back to the same hash; the compiled BIRC image decodes and runs to the same results.
- reject rows: the error variant kind (`CheckError::HoleForbidden`, `DecodeError::UnexpectedEof`, ...).
- the ten `blake3_ref` graphs, and the generated contract-table blob.
- three committed BIRC v1 images decode and run to pinned results; BIRC magic and version are pinned.
- every one-byte mutation of two canonical blobs is a `DecodeError` or a different hash.

Bless: `BINARIC_BLESS=1 cargo test --test bootstrap_oracle bootstrap_oracle`
It regenerates only when
1. `corpus/HEADER` differs from `HASH_FORMAT_VERSION`, the domain tag, or the BIRC magic/version
   (everything may regenerate), or
2. a row's source changed (that row regenerates, and a changed fixture is copied into the corpus), or
3. the contract table only gained entries (a new contract; existing entries byte-identical).

Otherwise it refuses and writes nothing. It prints every reject row's variant kind, marking
changes, so a renamed variant is visible in review. Bless never touches BIRC encoder bytes
beyond the three decode fixtures, and those only follow a row or header change.

Adding a row: write `accept/<name>.sexpr` and a `.row` with `kind = accept`, optional `dep`,
`args` lines (`i64:6 bool:true cap:stdout bytes:<hex> str:<hex>`), then bless. Only
schedule-independent programs on `RecordingHost`; no `OsHost`, sockets or clock.
