# Bootstrap Stage 1: canonical RVSDG verifier

Pure Binaric (`effects = []`) cells that decode canonical v3 object bytes and
recompute the declared effect mask and BLAKE3 digest.

Entry: `s1_verify`

```sexpr
(program [] ((%blob bytes) (%contracts bytes)) -> (bool i64 i64 bytes))
```

`%blob` is a canonical object (`HASH_FORMAT_VERSION = 3`, domain tag
`binaric-rvsdg-v0.13`). `%contracts` is the Stage 0 BCT1 table
`tools/bootstrap/corpus/contract_table.bin`. On success the result is
`(true, 0, declared_effects, blake3)`, and the digest comes from the frozen
`@blake3_hash` closure. On failure the result is `(false, err_code, 0, #x"")`.

Error codes match `src/hash.rs::DecodeError`:

| Code | Variant |
| ---: | --- |
| 0 | Ok |
| 1 | InvalidDomainTag |
| 2 | InvalidEffectBits |
| 3 | UnexpectedEof |
| 4 | TrailingBytes |
| 5 | ForbiddenHole |
| 6 | NestingLimitExceeded |
| 7 | ResourceLimitExceeded |
| 8 | InvalidUtf8 |
| 9 | UnknownTypeTag |
| 10 | UnknownResourceCode |
| 11 | UnknownParamResource |
| 12 | UnknownNodeKind |
| 13 | UnknownLitTag |
| 14 | UnknownPrimOp |
| 15 | UnknownContractId |
| 16 | InvalidBool |
| 17 | InvalidEdge |
| 18 | NonCanonical |

Types and regions are walked with explicit stacks in linear bufs. The decoder
re-emits every field and accepts the blob only when those bytes equal `%blob`.

`generate.py` and `generate_type.py` emit the cursor helpers and the type
step. The committed `.sexpr` files are what `tests/bootstrap_stage1.rs` loads.

```
cargo test --test bootstrap_stage1
```
