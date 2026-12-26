# Bootstrap Stage 4: pure-Binaric BIRC v1 emitter

Pure Binaric (`effects = []`) cells that turn canonical RVSDG bytes into a
BIRC v1 image.

Entry: `s4_emit`

```sexpr
(program [] ((%blob bytes) (%contracts bytes)) -> (bool i64 bytes))
```

`%blob` is a canonical v3 object (`HASH_FORMAT_VERSION = 3`, domain tag
`binaric-rvsdg-v0.13`). `%contracts` is the Stage 0 BCT1 table
`tools/bootstrap/corpus/contract_table.bin`.

`s4_emit` runs `@s1_verify` first. A rejected blob returns
`(false, err_code, #x"")` with the Stage 1 error code. An accepted blob
returns `(true, 0, birc_bytes)`.

The image starts with `b"BIRC"` and version `1`. `BytecodeImage::from_bytes`
accepts it, and the decoded `(core_hash, declared_effects, arg_types,
result_types)` match the canonical program. Running that image on the Rust
BIRC VM with `RecordingHost` produces the same `HostResult` list and stdout
lines as `compile_to_bytecode`. Image bytes are not required to match the
Rust encoder: source maps are omitted, and registers are allocated in
monotonic SSA order.

Lowering walks each region in canonical node order with an explicit control
stack. `s4_load` decodes the canonical blob, and `s4_regroup` rebuilds
contiguous per-region node lists and per-node child lists. Pools intern
sums bottom-up, then strings, bytes, and call targets. `Par` branches are
compiled as separate frames and relocated after the root frame.

The cells call pure helpers from `blake3_ref`, `tools/bootstrap/stage1/`,
`tools/bootstrap/stage2/`, and `tools/bootstrap/stage3/`. Variable-length
tables and output bytes use chunked `Bytes` builders. `tests/bootstrap_stage4.rs`
checks the closed-form BCT1 bedrock index map, corpus execution parity, the
`blake3_ref` closure, instruction coverage, invalid blobs, and self-emission
of the Stage 1 through Stage 4 cells.
