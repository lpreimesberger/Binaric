# Bootstrap Stage 3: pure-Binaric canonicalizer

Pure Binaric (`effects = []`) cells that turn check-encoding bytes into the
canonical RVSDG object and its BLAKE3 digest.

Entry: `s3_canonicalize`

```sexpr
(program [] ((%blob bytes) (%contracts bytes)) -> (bool i64 bytes bytes))
```

`%blob` is a check-encoding object (`CHECK_FORMAT_VERSION = 3`, domain tag
`binaric-graph-v0.13`). `%contracts` is the Stage 0 BCT1 table
`tools/bootstrap/corpus/contract_table.bin`.

On success the result is `(true, 0, canonical_bytes, blake3_hash)`.
`canonical_bytes` matches `canonicalize_and_hash` and starts with
`binaric-rvsdg-v0.13`. The digest is `@blake3_hash(canonical_bytes)`.

On failure the result is `(false, err_code, #x"", #x"")`.
`s3_canonicalize` runs `@s2_check` first, so codes `1..=18` and `20..=27`
are the Stage 2 decode and semantic codes. Code `28` is
`HashError::NonDeterministicTie`.

Pass order matches `src/hash.rs::canonicalize_and_hash`:

1. Intra-region DCE, including recursive removal of dead child regions.
2. Intra-region fixed-point CSE for `Const`, pure non-linear `PrimOp`,
   pure `Inject`, and pure non-linear `Call`.
3. Bottom-up region canonicalization: consumer signatures, then a
   port-ordered Kahn sort keyed by structural key and consumer signature.
4. Canonical object bytes and the frozen BLAKE3 digest.

The cells call pure helpers from `blake3_ref`, `tools/bootstrap/stage1/`,
and `tools/bootstrap/stage2/`. Variable-length tables and region bytes use
chunked `Bytes` builders. `tests/bootstrap_stage3.rs` checks byte equality
against the Rust canonicalizer.
