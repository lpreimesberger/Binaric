# Bootstrap Stage 2: check encoding and semantic checker

Pure Binaric (`effects = []`) cells that decode check-encoding bytes and run
the same semantic passes as `check_commit`.

Entry: `s2_check`

```sexpr
(program [] ((%blob bytes) (%contracts bytes)) -> (bool i64 i64))
```

`%blob` is a check-encoding object (`CHECK_FORMAT_VERSION = 3`, domain tag
`binaric-graph-v0.13`). `%contracts` is the Stage 0 BCT1 table
`tools/bootstrap/corpus/contract_table.bin`. On success the result is
`(true, 0, derived_effects)`. On failure the result is `(false, err_code, 0)`.

Decode codes `1..=18` match Stage 1, except code `5` is unused: node kind `5`
decodes a hole. Semantic codes match `src/check.rs::CheckError`:

| Code | Variant |
| ---: | --- |
| 20 | Structural |
| 21 | TypeMismatch |
| 22 | CycleDetected |
| 23 | InvalidHoleOutDegree |
| 24 | UseAfterMove |
| 25 | HoleForbidden |
| 26 | UnconsumedLinear |
| 27 | EffectViolation |

The checker reuses Stage 1 helpers (`s1_u8`, `s1_append`, and the rest) and
does not edit those cells. `s2_mask` returns the frozen Stage 0 table mask
when `%contracts` matches `contract_table.bin` byte for byte, and otherwise
scans the table so a later additive contract table still works. Types stay in canonical wire bytes, so
two types are equal when `bytes_eq` holds. Pass order is structural checks
over every region, then per-region edges, Kahn acyclicity, hole out-degree,
and affine use, then hole, unconsumed linear, and effect verdicts.

The `.sexpr` files in this directory are what `tests/bootstrap_stage2.rs`
loads. Generator scripts beside them are historical and are not required to
run the oracle.

```
cargo test --test bootstrap_stage2
```
