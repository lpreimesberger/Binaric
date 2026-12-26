# Bootstrap Stage 5: self-hosting fixed point

The pure-Binaric compiler closure is 288 cells:

- 10 `blake3_ref`
- 36 Stage 1
- 83 Stage 2
- 42 Stage 3
- 116 Stage 4
- 1 Stage 5 entry, `s5_compile`

```sexpr
(program [] ((%check_blob bytes) (%contracts bytes)) -> (bool i64 bytes bytes bytes))
```

`%check_blob` is check-encoding bytes (`binaric-graph-v0.13`). `%contracts` is
the Stage 0 BCT1 table. `s5_compile` calls `@s3_canonicalize`, then `@s4_emit`.
Success returns `(true, 0, canonical_bytes, blake3_hash, birc_bytes)`. Failure
returns `(false, err_code, #x"", #x"", #x"")`. One call runs `blake3_ref`,
`@s1_verify`, `@s2_check`, `@s3_canonicalize`, and `@s4_emit`.

`tests/bootstrap_stage5_fixedpoint.rs` builds three compiler generations:

1. `compiler0` is `compile_to_bytecode` of all 288 cells.
2. `compiler1` is `compiler0` running `@s5_compile` on every cell's check bytes.
3. `compiler2` is `compiler1` running `@s5_compile` on those same check bytes.

The fixed point is bit-for-bit: generation 2 reproduces generation 1 canonical
bytes, hashes, and BIRC v1 images. The corpus rows agree across all three
generations, including non-canonical check encodings of `write_hi`,
`hello_loop`, and `par_pure`. Reject rows return the same error codes.
`compiler1` also recompiles `write_hi`, `par_pure`, `call_write_hi`, and
`s5_compile` with `enable_fastpath = false`, so `@blake3_hash` runs as the
Stage-4-emitted `blake3_ref` bytecode.

Every virtual-machine run uses a panicking `SubgraphResolver`, so calls resolve
only through that generation's `ImageCache`.

```sh
cargo test --test bootstrap_stage5_fixedpoint
```
