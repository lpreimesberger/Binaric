# Binaric LLM Token & Turn Reduction Plan (`v0.20` Target)

**Baseline:** `v0.19` 45-sandbox Pillar 5 benchmark (`516f51c`, [`benchmarks/results/lambda_llm_trials_v019.json`](benchmarks/results/lambda_llm_trials_v019.json), [`BENCHMARKS.md`](BENCHMARKS.md) §5.6).
**Guiding constraint:** All improvements target the **authoring surface, guide delivery, and CLI diagnostics**. Canonical RVSDG IR, `HASH_FORMAT_VERSION = 3`, BLAKE3 hashes, `BIRC` bytecode, and native ELF output remain **100% unchanged** (zero hash/wire breakage, zero oracle re-blessing required).

---

## 1. Measured Baseline (`v0.19`, `45 / 45 PASS`, `0` Isolation Violations)

### 1.1 Pillar 5 Ratios (Binaric / baseline, `< 1.0x` favors Binaric)

| Tier | Baseline | Geomean Turns | Geomean `WorkTok` | Pooled Turns | Pooled `WorkTok` |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `fast_tier` | Python 3.12 | `2.00x` | `3.52x` | `2.04x` | `3.52x` |
| `fast_tier` | Node.js v22 | `1.97x` | `3.38x` | `2.00x` | `3.36x` |
| `lite_tier` | Python 3.12 | `3.33x` | `4.44x` | `3.63x` | `4.69x` |
| `lite_tier` | Node.js v22 | `2.85x` | `3.89x` | `3.26x` | `4.26x` |

Per-cell highlights (`mean`, `3` reps per cell):
- **`fast_tier` Trial D** (`api_handler` v2): Binaric `9.3` turns / `46,825` `WorkTok` / `9,585` `OutTok` vs Python `5.0` / `12,888` / `2,537` and Node `5.0` / `12,869` / `2,368`.
- **`fast_tier` Trial E** (12-Lambda fleet): Binaric `10.7` turns / **`14.3` tools (`-35%`)** / `51,331` `WorkTok` / `8,979` `OutTok` vs Python `7.0` / `22.0` / `19,252` / `3,282` and Node `7.3` / `22.3` / `21,197` / `3,631`.
- **`fast_tier` Trial F** (`webhook_gate`): Binaric `16.0` turns / `69,327` `WorkTok` / `12,223` `OutTok` vs Python `5.7` / `15,441` / `3,283` and Node `5.7` / `15,856` / `3,543`.
- **`lite_tier` Trial D**: Binaric `25.7±12.0` turns / `115,680` `WorkTok` vs Python `9.3±2.1` / `29,801`.
- **`lite_tier` Trial E**: Binaric `82.0±25.9` turns / `308,514` `WorkTok` (`53–103` turns; `rep2` had an `81,320`-token mid-run prompt cache miss) vs Python `20.3±1.5` / `60,724`.

### 1.2 Where the Tokens and Turns Actually Went (Audit of All 15 Binaric Transcripts)

1. **`fast_tier` IR correctness is already solved:** **`0` `ir_unbound_var`, `0` `ir_type_mismatch`, and `0` `ir_linearity` errors** across all 9 `fast_tier` runs (`12` failed commands total: `6` `verify.py` logic iterations on Trial F, `4` CLI usage typos, `2` effect/syntax slips).
2. **Guide bloat (`~9.1K` tok cold read):**
   - `tools/skill/SKILL.md` is **`74,198 B` (`~18,549 tok`)**: stable prose **`19,036 B` (`~4,759 tok`)**, inventory **`48,804 B` (`~12,201 tok`)**, fixtures **`6,302 B` (`~1,575 tok`)**.
   - Even filtered with `--effects io,kv,secret,clock,http`, `BINARIC_GUIDE.md` is **`36,536 B` (`~9,134 tok`)** (`36,821 B` for Trial E), causing `~13.1K` `DeltaIn` on Turn 2 (~27% of the Trial D `WorkTok` gap before writing a single line of code).
3. **SSA verbosity drives `OutTok` (`3.5x–4.0x`):**
   - Requiring every literal and intermediate value to be bound to a separate `%var` line drove `fast_tier` `OutTok` to `8,979–12,223` vs Python's `2,537–3,283` (for example, `4,921` output tokens for a single `webhook_gate.sexpr` write).
4. **CLI & shell friction hits `lite_tier` hardest (`71 / 83` total failed `run_command` steps):**
   - `verify_fail`: `27` (plus `7` on `fast_tier` -> `34` total)
   - `other_cmd_err`: `14` (mostly bare `binaric store` usage dumps; `16` total)
   - `ir_parse_syntax`: `11` (mostly unquoted bash heredocs hitting `(`; `13` total)
   - `ir_unbound_var`: `5`, `ir_type_mismatch`: `3`, `ir_effect`: `3`, `cli_usage`: `1`, `ir_linearity`: `1`, `store_lookup`: `1` (plus `4` `cli_usage` on `fast_tier`, including `binaric check --help` trying to open `'--help'` as a file).

---

## 2. Target Metrics (`v0.20` Re-Benchmark)

| Metric | `v0.19` Baseline | `v0.20` Target |
| :--- | ---: | ---: |
| `fast_tier` `WorkTok` ratio vs Python (geomean) | `3.52x` | **`<= 1.8x`** |
| `fast_tier` Turns ratio vs Python (geomean) | `2.00x` | **`<= 1.4x`** |
| `fast_tier` Trial E work tools vs Python/Node | `14.3` vs `22.0 / 22.3` | **`<= 14.3`** (maintain edge) |
| `fast_tier` IR/type/linearity errors | `0` | **`0`** |
| `lite_tier` `WorkTok` ratio vs Python (geomean) | `4.44x` | **`<= 2.2x`** |
| `lite_tier` Turns ratio vs Python (geomean) | `3.33x` | **`<= 1.8x`** |
| Deployed runtime (`api_handler` v2 / `webhook_gate`) | `3.66–4.53 ms`, `7.4–7.8 MB` RSS, `0.9–1.3 KB` `BIRC`, CBOM `PASS` | Unchanged |

---

## 3. Prioritized Workstreams

### Workstream 1 (`perf01`): Tiered Skill Guide & On-Demand Lookup
- **Estimated impact:** **`-7.6K` to `-8.0K` `WorkTok`/run** (~85% guide size reduction: `~9.1K` tok -> `<= 1.5K` tok).
- **Changes:**
  - Add `binaric skill --compact [--effects <names>]` emitting a concise authoring card (~600–800 tok stable prose: 2 minimal examples, syntax rules, condensed Laws 1–10, terse CLI one-liners) plus filtered resources, 1-line-per-op Primop/Bedrock tables, and 1–2 matching fixtures — ending with a 1-line pointer to on-demand lookup flags.
  - Add `binaric skill --op <name>` (prints exact signature, cap law, effect, and notes for any single primop, bedrock, periph, or typed op).
  - Add `binaric skill --topic <project|pkg|session|cloud|key>` (prints detailed docs only when requested).
  - Add `--guide-mode compact|full` to `benchmarks/setup_lambda_llm_sandboxes.py` (default `full` preserved for historical comparability; `compact` used for `v0.20` A/B runs).
  - Preserve full backwards compatibility for `--guide`, `--inventory`, `--write`, and `--check`.

### Workstream 2 (`perf02`): Pure Surface Expression Sugar in `src/sexpr.rs`
- **Estimated impact:** **`-40%` to `-60%` `OutTok`** (`9.0K–12.2K` -> `~4K–6K`), **`-1` to `-3` turns** on Trial F.
- **Zero IR / hash / BIRC changes:** Everything desugars in the parser into the exact same flat SSA RVSDG graph; canonical CSE produces **bit-identical BLAKE3 hashes**.
- **Changes:**
  - **Inline literals in value positions:** `i64` (`0`, `-1`, `200`), `bool` (`true`, `false`), `str` (`"..."`), and `bytes` (`#x"..."`) automatically emit `NodeKind::Const` nodes in the current region.
  - **Nested strictly pure, single-output, non-linear-consuming expressions in value positions:** `(prim ...)`, `(const ...)`, and `(select ...)` desugar left-to-right into synthetic nodes in the current region before the enclosing node.
    - **Hard safety rail:** Never allow nesting `bedrock`, `call`, `theta`, `if`/`gamma`/`match`, `par`, `spawn`, `seq`, or any `buf_*` primop in value position. Effect ordering and linear capability/buffer threading remain 100% explicit.
  - **Variadic `str_concat` / `bytes_concat`:** 2+ arguments left-fold into binary `PrimOp::StrConcat` / `PrimOp::BytesConcat` nodes (collapsing 10–15 line JSON formatting blocks into a single line).
  - **Single-output destructuring:** Accept `((%x) expr)` alongside `(%x expr)` (fixes the `binaric-auth` syntax trap).
  - Keep `format_program` emitting canonical flat SSA so `bootstrap_oracle`, `diff`, and all snapshot tests stay untouched.

### Workstream 3 (`perf03`): Subcommand `--help`, Actionable Diagnostics, and Authoring Hygiene
- **Estimated impact:** Eliminates **~25–35% of `lite_tier` errors** and **~30% of `fast_tier` non-verify errors**.
- **Changes:**
  - Handle `--help` / `-h` cleanly (exit 0 with concise 3–6 line usage) on every top-level subcommand (`check`, `run`, `replay`, `store`, `cloud`, `project`, `bundle`, `diff`, `compile`, `emit-ll`, `bytecode`, `key`) so `--help` is never treated as a filename (`failed to read '--help'`).
  - Emit concise 1-line hints on missing/unknown `store` subcommands instead of dumping 40-line usage walls.
  - On `unbound value '%foo'` in `src/sexpr.rs`: append up to 12 in-scope `%var` names (plus a targeted note when referencing an outer `%var` across a `theta` boundary or a canonical `%r0_a*` name).
  - On `prim 'eq'` type mismatches: suggest `str_eq` for `str`, `bytes_eq` for `bytes`, and bool equality patterns for `bool`.
  - Add an explicit authoring rule in `SKILL.md` / compact guide: write `.sexpr` files using a file-write tool or single-quoted heredocs (`<<'EOF'`), never unquoted bash commands containing `(`.

### Workstream 4 (`perf04`, follow-up): `lite_tier` SFT / LoRA Fine-Tuning Corpus
- Curate verified `(task, .sexpr, cli)` pairs from the published Binaric library ecosystem (`binaric-primitives`, `binaric-http`, `binaric-json`, `binaric-cli`, `binaric-auth`, `bhttpd`) and clean passing `fast_tier` Pillar 5 runs.
- Purpose: overcome Python/JS muscle memory on small models (`Qwen` / `flash_lite`-class), targeting the `53–103`-turn `lite_tier` Trial E tail variance.

---

## 4. Verification & Re-Benchmark Protocol (`v0.20`)

1. Implement and merge `perf01`, `perf02`, and `perf03` (prompts in untracked `work-queue/perf01-*.md`..`perf03-*.md`), passing `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo check -p binaric-embed --no-default-features`, `cargo run -- skill --check`, `cargo test --workspace`, and rebuilding `target/release/binaric`.
2. Regenerate 45 fresh sandboxes with `--guide-mode compact`:
   ```bash
   python3 benchmarks/setup_lambda_llm_sandboxes.py \
     --repeats 3 \
     --guide-mode compact \
     --root /tmp/binaric-lambda-llm-bench-v020
   ```
3. Run the identical 3-round interleaved workflow (`fast_tier` = `flash`, `lite_tier` = `flash_lite`; `rep1`: `p,n,b`; `rep2`: `n,b,p`; `rep3`: `b,p,n`).
4. Score with:
   ```bash
   python3 benchmarks/eval_lambda_llm_trials.py \
     --root /tmp/binaric-lambda-llm-bench-v020 \
     --out benchmarks/results/lambda_llm_trials_v020.json
   ```
5. Compare `v0.20` directly against `benchmarks/results/lambda_llm_trials_v019.json` in `BENCHMARKS.md` §5.7 (do not overwrite `v0.19` JSON).
