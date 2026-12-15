# Bootstrap golden corpus (stage 0)

Frozen artifacts the Rust compiler must keep reproducing. Driven by `tests/bootstrap_oracle.rs`;
see `../README.md` for the workflow. `HEADER` records `HASH_FORMAT_VERSION`, the domain tag and
the BIRC magic/version these artifacts were produced under.

- `accept/<row>.sexpr` + `.row`: source, canonical bytes (hex), BLAKE3, declared/derived effect
  masks, and the `RecordingHost` results for each `args` line. Hand-written keys (`kind`,
  `live_source`, `dep`, `args`) sit above the `# --- artifacts` line; everything below it is blessed.
- `reject/<row>.row`: the error *variant kind* only (never `Debug` text). `stage = commit` rows
  fail in `canonicalize_and_hash`; `stage = decode` rows decode canonical bytes (optionally
  mutated by a `mutate` recipe on a `base` accepted row).
- `blake3_ref.row`: canonical bytes and hashes of the ten `blake3_ref` graphs.
- `contract_table.bin` / `.row`: generated contract-table blob (bedrock, peripheral, typed-channel
  and primop metadata) and its pinned BLAKE3.
- `birc/*.birc`: three BIRC v1 images kept as *decode* fixtures. The encoder's output bytes are
  not frozen; these lock the wire format and decoder, and must run to the pinned results.

**Fixture rows.** Seven rows are copies of `tools/skill/fixtures/*.sexpr` (`live_source =
fixture:...`). A fixture edit and its corpus row (the `.sexpr` copy plus `.row`) move in one
commit, because the fixture is also a skill-inventory input. The oracle compares the live
fixture with the copy and fails if they differ.
