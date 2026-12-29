# Project Binaric — Benchmarks (`v0.2`–`v0.4` + Embedded POC)

Empirical benchmarks evaluating **Project Binaric** across seven pillars — comparing against **Python 3.12**, **Node.js v22**, **Rust 1.89 (`rustc -O`)**, and bare-metal **RISC-V32 freestanding C (`-Os`)**:

1. **Systems & Cloud-Function Runtime Performance** (`benchmarks/run_systems_bench.py`)
2. **Multi-Caller Cloud Refactor & Effect-Leak Scaling** (`benchmarks/run_refactor_scaling.py`)
3. **Live Controlled LLM Coding Trials (`v0.2`–`v0.3-alpha`)** (`benchmarks/setup_llm_sandboxes.py` + `benchmarks/parse_transcripts.py`)
4. **Live HTTP Cloud Function / Lambda Runtime & CBOM Attestation** (`benchmarks/run_lambda_bench.py`)
5. **Real-World Cloud Lambda LLM Benchmark across 2 Model Tiers (`v0.3` & `v0.4`)** (`benchmarks/setup_lambda_llm_sandboxes.py` + `benchmarks/eval_lambda_llm_trials.py`)
6. **Embedded / ESP32-Class `#![no_std]` XIP `BIRC` VM, Bare-Metal RV32 QEMU Execution & Subgraph OTA Hot-Swap** (`benchmarks/run_embed_bench.py`)
7. **Linear Byte-Buffer (`Buf`) Primitives -> Native LLVM 18 ELF** (`benchmarks/run_buf_bench.py`)

Raw JSON datasets live in [`benchmarks/results/systems.json`](benchmarks/results/systems.json), [`benchmarks/results/scaling.json`](benchmarks/results/scaling.json), [`benchmarks/results/llm_trials.json`](benchmarks/results/llm_trials.json) (full 10-arm `v0.2` baseline, archived identically in [`benchmarks/results/llm_trials_v02.json`](benchmarks/results/llm_trials_v02.json)), [`benchmarks/results/llm_trials_v03.json`](benchmarks/results/llm_trials_v03.json) (`v0.3-alpha` batch & compact CLI re-benchmark), [`benchmarks/results/lambda.json`](benchmarks/results/lambda.json) (`v0.3` live HTTP Cloud Function / Lambda benchmark), [`benchmarks/results/lambda_llm_trials.json`](benchmarks/results/lambda_llm_trials.json) (`v0.3` 15-arm Node vs Python vs Binaric Cloud Lambda LLM benchmark), [`benchmarks/results/lambda_llm_trials_v04.json`](benchmarks/results/lambda_llm_trials_v04.json) (`v0.4` boolean prims, auto-capturing `if` sugar, `@name` calls, and `@prev` propagation re-benchmark), [`benchmarks/results/lambda_llm_trials_skill_v015.json`](benchmarks/results/lambda_llm_trials_skill_v015.json) (2026-12-15 full compiler-generated `SKILL.md` + 44-primop re-benchmark), [`benchmarks/results/embed.json`](benchmarks/results/embed.json) (Pillar 6 bare-metal RISC-V32 XIP VM + OTA hot-swap vs native C `-Os`), and [`benchmarks/results/buf_native.json`](benchmarks/results/buf_native.json) (Pillar 7 linear `Buf` primops -> native LLVM 18 ELF).

---

## Executive Summary - CPU Costs/Time

| Dimension | Binaric `v0.2` Result | Comparison / Context |
| :--- | :--- | :--- |
| **FaaS Cold Start (`hello_loop 3` / `handle_request hits`)** | **`0.538 ms`** / **`0.605 ms`** (LLVM 18 ELF) | **22.7x–26.2x faster** than Python 3.12 (`14.12 ms` / `13.71 ms`); **36.7x–41.3x faster** than Node.js v22 (`22.22 ms`); edges `rustc -O` (`0.659 ms` / `0.745 ms`). |
| **Native Compute (`lcg_mix(10M)`)** | **`3.477 ms`** (LLVM 18 ELF) | Parity with `rustc -O` (`3.603 ms`); **18.8x faster** than Node v22 (`65.43 ms`); **285.7x faster** than Python 3.12 (`993.49 ms`). |
| **AI Inner-Loop Check (`hello_loop`)** | **`1.053 ms`** (`binaric check`) | **15.2x faster** than `node --check` (`16.06 ms`); **24.7x faster** than `py_compile` (`26.02 ms`); **168.7x faster** than `rustc -O` (`177.65 ms`). |
| **Deployable Payload & RSS** | **`213–292 B`** `BIRC` / **`14.6–16.8 KB`** ELF / **`1,408 KB` RSS** | Stripped ELF is **25.4x smaller** than stripped `rustc -O` (`369.4 KB`); RSS is **7.6x lower** than Python (`10.7 MB`) and **32.6x lower** than Node (`46.0 MB`). |
| **`N = 50` Cloud Refactor & Effect Isolation** | **`O(1)` helper (`200 B` / `~50 tok`)**, **`25/25` pure leaks rejected** | **47.5x–63.2x smaller** audit surface than Python (`2,375 tok`) / Rust (`3,159 tok`); both `rustc -O` and Python exited `0` with silent IO leaks. |
| **Live Fast-Tier LLM Trials (`v0.2` -> `v0.3-alpha`, `100% PASS`)** | **-48.9% `WorkTok`** on greenfield session (`35.6K -> 18.2K`), **`5` turns / `12s`** on Trial B (`SpliceEdge`) | Surgical graph edit matches Rust/Python **5 turns** (`12s` vs Python `17s`) with `0` rejections; 10-handler store refactor cuts tool calls **43%–60%** (`8` vs `14` Rust / `20` Python). |

---

## Test Environment & Reproducibility

* **OS / Kernel:** `Linux-6.8.0-151-generic-x86_64-with-glibc2.39`
* **CPU / Topology:** `AMD Ryzen 7 5800XT 8-Core Processor` (`16` logical CPUs)
* **Toolchains:** `rustc 1.89.0 (29483883e 2025-08-04)`, `Ubuntu clang version 18.1.3 (1ubuntu1)`, `Python 3.12.3` (invoked directly via `/usr/bin/python3.12` to avoid `pyenv` shell-shim overhead), `Node.js v22.11.0`
* **Binaric Build:** `cargo build --release` (`target/release/binaric`)

Reproduce Pillars 1 and 2 locally:

```bash
cargo build --release
python3 benchmarks/run_systems_bench.py
python3 benchmarks/run_refactor_scaling.py
```

Bit-for-bit stdout and result equivalence across all runtimes was asserted before every timed run.

---

## Pillar 1 — Systems & Cloud-Function Runtime Performance

### 1.1 Cold-Start Process Latency (Median & p95, `30` runs after `3` warmups)

*Note: `binaric_elf` executes a standalone compiled native ELF binary. `binaric_birc_cli` invokes the full `binaric bytecode ... --run` CLI process (which loads/parses, compiles `BIRC`, and executes in the bytecode VM).*

| Workload | Runtime | Median (ms) | p95 (ms) | Min / Max (ms) | Speedup vs Binaric ELF |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `hello_loop(3)` | **Binaric LLVM 18 ELF** | **0.538** | **0.635** | 0.468 / 0.679 | `1.0x` |
| `hello_loop(3)` | Rust 1.89 (`rustc -O`) | 0.659 | 0.883 | 0.611 / 0.904 | `1.22x` slower |
| `hello_loop(3)` | **Binaric `BIRC` VM (CLI)** | **1.002** | **1.112** | 0.867 / 1.194 | `1.86x` slower |
| `hello_loop(3)` | Python 3.12 (direct binary) | 14.116 | 15.698 | 13.203 / 16.604 | `26.2x` slower |
| `hello_loop(3)` | Node.js v22.11 | 22.219 | 25.827 | 21.121 / 27.025 | `41.3x` slower |
| `handle_request("hits")` | **Binaric LLVM 18 ELF** | **0.605** | **0.677** | 0.495 / 0.706 | `1.0x` |
| `handle_request("hits")` | Rust 1.89 (`rustc -O`) | 0.745 | 0.847 | 0.626 / 0.896 | `1.23x` slower |
| `handle_request("hits")` | **Binaric `BIRC` VM (CLI)** | **1.056** | **1.327** | 0.951 / 1.335 | `1.75x` slower |
| `handle_request("hits")` | Python 3.12 (direct binary) | 13.710 | 15.285 | 13.023 / 16.474 | `22.7x` slower |
| `handle_request("hits")` | Node.js v22.11 | 22.223 | 25.588 | 21.166 / 28.703 | `36.7x` slower |

### 1.2 Compute Throughput (Median & p95, `10` runs after `2` warmups)

Note on `sum_to_n(1_000_000)`: Inspecting `clang -O2 -S -emit-llvm` output (`binaric_llvm_scev_folded_o1: true`) confirmed LLVM ScalarEvolution (SCEV) folded Binaric's RVSDG `theta` loop—just like `rustc -O`'s `while` loop—into closed-form `O(1)` arithmetic (`mul i65` + `lshr i65`), so both reflect process spawn floor rather than 1M iterations. To measure true tight-loop codegen, **`lcg_mix(10_000_000)`** runs a data-dependent 31-bit linear congruential state transition `x = (x * 1664525 + 1013904223) & 2147483647` starting from `123456789` (remaining within IEEE-754 safe integers so JS avoids BigInt).*

*Because the CLI `DEFAULT_FUEL` is `10_000`, `binaric_birc_cli` was cross-checked at `lcg_mix(1_000)` (`expected_output = 279420989`) and `sum_to_n(100)` (`expected_output = 5050`), both verified bit-for-bit identical.*

| Workload | Runtime | Median (ms) | p95 (ms) | Expected Output | Notes |
| :--- | :--- | ---: | ---: | :--- | :--- |
| `lcg_mix(10_000_000)` | **Binaric LLVM 18 ELF** | **3.477** | **3.619** | `802590613` | Non-foldable 10M-iter loop |
| `lcg_mix(10_000_000)` | Rust 1.89 (`rustc -O`) | 3.603 | 3.718 | `802590613` | Native LLVM parity |
| `lcg_mix(10_000_000)` | Node.js v22.11 | 65.425 | 67.034 | `802590613` | **18.8x slower** than Binaric |
| `lcg_mix(10_000_000)` | Python 3.12 | 993.487 | 1037.927 | `802590613` | **285.7x slower** than Binaric |
| `lcg_mix(1_000)` | Binaric `BIRC` VM (CLI) | 1.231 | 1.693 | `279420989` | Full CLI + 1K VM steps (`<= 10_000` fuel) |
| `sum_to_n(1_000_000)` | **Binaric LLVM 18 ELF** | **0.545** | **0.674** | `500000500000` | LLVM SCEV folded to `O(1)` |
| `sum_to_n(1_000_000)` | Rust 1.89 (`rustc -O`) | 0.658 | 0.880 | `500000500000` | LLVM SCEV folded to `O(1)` |
| `sum_to_n(1_000_000)` | Node.js v22.11 | 26.011 | 26.672 | `500000500000` | — |
| `sum_to_n(1_000_000)` | Python 3.12 | 68.213 | 71.739 | `500000500000` | — |

### 1.3 AI Inner-Loop Verify & Compile Latency (`hello_loop`, `10` runs)

| Tool / Command | Median (ms) | p95 (ms) | What It Checks |
| :--- | ---: | ---: | :--- |
| **`binaric check`** | **1.053** | **1.209** | Full type, region DAG, linear capability, effect isolation, & BLAKE3 hash |
| **`binaric bytecode`** | **1.021** | **1.248** | Full verification + compact `BIRC` bytecode + `CrashProvenance` |
| `node --check` | 16.055 | 17.964 | Syntax parse only (no type or effect checks) |
| `python3 -m py_compile` | 26.017 | 27.194 | Syntax + `.pyc` compilation only (no type or effect checks) |
| **`binaric compile`** | **99.183** | **115.243** | Full verification + LLVM 18 IR + `clang -O2` native ELF |
| `rustc` (debug) | 153.588 | 158.933 | Unoptimized native compilation |
| `rustc -O` | 177.652 | 186.376 | Optimized native compilation (**1.79x slower** than `binaric compile`) |

### 1.4 Deployable Artifact Sizes & Peak RSS

| Artifact / Measurement | `hello_loop` | `handle_request` | `sum_to_n` | `lcg_mix` |
| :--- | ---: | ---: | ---: | ---: |
| **Binaric `BIRC` (exec only)** | **292 B** | **228 B** | **213 B** | **266 B** |
| **Binaric `BIRC` (with source map)** | 1,860 B | 816 B | 1,242 B | 1,638 B |
| Binaric S-expr source | 1,404 B | — | — | — |
| **Binaric LLVM 18 ELF** (`strip`ped) | 16,704 B (**14,568 B**) | 16,784 B | 16,688 B | 16,688 B |
| Rust `-O` ELF (`strip`ped) | 3,822,072 B (369,408 B) | 3,848,432 B | 3,822,312 B | 3,822,312 B |
| Script only (Node.js / Python) | 146 B / 117 B | 322 B / 342 B | — | — |

Host runtime binaries for context: `target/release/binaric` CLI = `2,063,096 B` (`~2.06 MB`), `/usr/bin/python3.12` = `8,025,024 B` (`~8.03 MB`), `node` v22 = `117,383,456 B` (`~117.38 MB`).

Peak resident set size (`hello_loop 3` via `/usr/bin/time -v`, median of `5` runs):
* **Binaric LLVM 18 ELF:** **`1,408 KB`** (`min=1408, max=1408`)
* **Rust 1.89 (`rustc -O`):** `2,048 KB` (`min=1920, max=2048`)
* **Binaric `BIRC` VM (CLI):** `3,200 KB` (`min=3200, max=3328`)
* **Python 3.12:** `10,732 KB` (**7.6x** Binaric ELF)
* **Node.js v22:** `45,952 KB` (**32.6x** Binaric ELF)

---

## Pillar 2 — Multi-Caller Cloud Refactor & Effect-Leak Scaling

This benchmark models `N` cloud request handlers (`ceil(N/2)` declared `PURE`, remaining declared `IO`) sharing a helper `route_score` whose type signature is **identical across all versions**: `(i64, Cap<Stdout>) -> (i64, Cap<Stdout>)`.

* **`v1` (`PURE`):** `x * 2 + 1`, forwards `Cap<Stdout>` untouched.
* **`v2` (`PURE`):** `x * 3 + 7`, forwards `Cap<Stdout>` untouched.
* **`v3` (`IO`, same signature!):** `x * 3 + 7` **plus** `stdout_write("debug")`.

*Estimated text audit tokens use `bytes / 4` (ASCII characters / 4). Rust uses a strict non-`Copy`, non-`Clone` `StdoutCap` struct.*

| `N` Callers (`Pure`/`IO`) | Python Audit Surface | Rust Audit Surface | Binaric Edited Helper | Binaric `v1 -> v2` Propagate (ms) | Binaric `v2 -> v3` Check (ms) | Pure Rejections | Silent Effect Leaks (`Binaric / Rust -O / Python`) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **1** (`1/0`) | 286 B (~72 tok) | 454 B (~114 tok) | **200 B (~50 tok)** | 1.21 | 0.98 | **1 / 1** | **`0` / YES / YES** |
| **5** (`3/2`) | 1,032 B (~258 tok) | 1,442 B (~360 tok) | **200 B (~50 tok)** | 6.74 | 6.02 | **3 / 3** | **`0` / YES / YES** |
| **10** (`5/5`) | 1,976 B (~494 tok) | 2,693 B (~673 tok) | **200 B (~50 tok)** | 14.51 | 13.31 | **5 / 5** | **`0` / YES / YES** |
| **25** (`13/12`) | 4,790 B (~1,198 tok) | 6,410 B (~1,602 tok) | **200 B (~50 tok)** | 37.73 | 33.28 | **13 / 13** | **`0` / YES / YES** |
| **50** (`25/25`) | 9,500 B (~2,375 tok) | 12,637 B (~3,159 tok) | **200 B (~50 tok)** | **83.72** | **73.27** | **25 / 25** | **`0` / YES / YES** |

**Key takeaway:** Even Rust's linear affine ownership (`StdoutCap`) does **not** track effect rows—`rustc -O` compiled the `v3` codebase with **exit code `0` and zero warnings**, while runtime calls to `handler_01` silently emitted `"debug"`. Binaric's `.binaric/` store propagated `v1 -> v2` across all `50` handlers in `83.72 ms` (`O(1)` helper edit tokens) and structurally rejected **`25 / 25`** pure callers on `v2 -> v3` with `EffectViolation`.

---

## Pillar 3 — Live Controlled LLM Coding Trials

Ten isolated subagents ran on the **exact same controlled fast (`flash`-tier) model** (`all_arms_same_model: true`), each confined to its own `/tmp/binaric-llm-bench/<trial>/<arm>` directory with zero access to the Binaric repository source. Each Binaric sandbox included a self-contained CLI/syntax sheet (`BINARIC_GUIDE.md`: `2,324 B / ~581 tok` for S-expr, `2,727 B / ~682 tok` for Session, `1,784 B / ~446 tok` for Store).

> **Sandbox regeneration (2026-12-15, current 44-primop skill):** `python3 benchmarks/setup_llm_sandboxes.py` regenerates all 10 sandboxes from the current `binaric skill --guide` output, so the regenerated guide sizes are now **`19,933 B / ~4,983 tok`** (pure: S-expr & Session) and **`20,921 B / ~5,230 tok`** (io: Session & Store). These supersede the `v0.2` trial guide sizes quoted in the tables above; the trial *metrics* remain as-recorded.

**Metric definitions from raw agent transcripts:**
* **Turns (`ToPass`):** Total planner turns (and turns until `verify.py` first printed `PASS`).
* **Work Tools:** Tool calls executed excluding the final parent-reporting message.
* **DeltaIn:** Fresh uncached input tokens across Turns `2..K` (excluding Turn 1's ~`18.2K` constant agent system-prompt cold fill).
* **OutTok:** Generated model output tokens across all turns.
* **WorkTok:** `DeltaIn + OutTok` (fresh non-cached round-trip tokens consumed by the coding work).
* **CacheIn:** Prompt-cached prefix tokens reused across turns.

### Trial A — Greenfield `sum_to_n(n)` (`-5, 0, 1, 3, 10, 100`)

| Arm | Verified | Turns (`ToPass`) | Work Tools | Guide (B / ~tok) | DeltaIn | OutTok | WorkTok (`DeltaIn+Out`) | CacheIn | Wall (s) | Session Ops (`Rejects`) |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Python | **PASS** | 5 (`3`) | 3 | — | 9,181 | 768 | **9,949** | 66,109 | 11.0 | — |
| Rust (`rustc -O`) | **PASS** | 5 (`3`) | 3 | — | 9,613 | 1,246 | **10,859** | 67,117 | 13.0 | — |
| Binaric S-expr | **PASS** | 6 (`4`) | 5 | 2,324 / ~581 | 30,519* | 2,538 | **33,057*** | 75,162 | 17.0 | — |
| Binaric Session | **PASS** | 10 (`8`) | 9 | 2,727 / ~682 | 29,804 | 5,840 | **35,644** | 197,787 | 35.0 | `19 / 19` (`0` rejects) |

*\*Note: In `trial_a/binaric_sexpr`, Turn 2 experienced a one-off API prompt-cache miss (`input_tokens = 19,544`, `cache_read_tokens = 0`); Turns 3–6 totaled `10,975` `DeltaIn` tokens. Meanwhile `trial_a/binaric_session` synthesized the exact canonical `gamma` + `theta` graph across 19 atomic `EditOp`s with `0` rejections.*

### Trial B — Surgical Linear-Capability Edit (`hello_loop`, `n <= 0` writes `"empty"`)

| Arm | Verified | Turns (`ToPass`) | Work Tools | Guide (B / ~tok) | DeltaIn | OutTok | WorkTok (`DeltaIn+Out`) | CacheIn | Wall (s) | Session Ops (`Rejects`) |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Rust (`StdoutCap`) | **PASS** | 5 (`3`) | 3 | — | 9,638 | 1,006 | **10,644** | 67,520 | 10.0 | — |
| Python (`StdoutCap`) | **PASS** | 5 (`3`) | 3 | — | 9,795 | 1,041 | **10,836** | 67,937 | 17.0 | — |
| Binaric Session (`SpliceEdge`) | **PASS** | 6 (`4`) | 5 | 2,727 / ~682 | 15,044 | 2,138 | **17,182** | 101,119 | 23.0 | **`3 / 3` (`0` rejects)** |

With `SpliceEdge`, the fast-tier model inserted `StdoutWrite` directly onto the live linear `Cap<Stdout>` wire inside `branch false`, spliced `"empty"`, and committed in **3 edits with 0 rejections** (`1.61x` Rust's round-trip tokens despite reading a `682`-token spec cold).

### Trial C — 10-Handler Cloud Refactor & Effect-Leak Isolation (`handler_01..10`)

| Arm | Verified | Turns (`ToPass`) | Work Tools | Guide (B / ~tok) | DeltaIn | OutTok | WorkTok (`DeltaIn+Out`) | CacheIn | Wall (s) | Isolation Check |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| Rust (`rustc -O`) | **PASS** | 6 (`4`) | 14 | — | 12,838 | 2,833 | **15,671** | 103,941 | 16.0 | Convention only (no static barrier) |
| Python | **PASS** | 6 (`4`) | 20 | — | 15,298 | 2,658 | **17,956** | 94,890 | 18.0 | Convention only (runtime test only) |
| **Binaric Store** | **PASS** | 7 (`5`) | **8** | 1,784 / ~446 | 17,311 | 2,907 | **20,218** | 125,180 | 20.0 | **Enforced (`EffectViolation` rejects pure leak)** |

Even at just `N = 10` handlers, `binaric store` cut agent tool calls to **`8`** (**43% fewer than Rust's `14`, 60% fewer than Python's `20`**) while matching Rust/Python's output token range (`2,907` vs `2,833` / `2,658`), and was the **only arm** with a compiler-enforced barrier stopping `[io]` telemetry from leaking into pure handlers.

---

## Pillar 3B — `v0.2` -> `v0.3-alpha` Token-Crusher Before/After Comparison

Adding transactional symbolic batches (`session apply-batch` + `$name` bindings), `--compact` snapshots, stdin S-expr input (`store put -`), and bulk effect-filtered propagation (`store propagate --all --only-compatible --compact`) shipped in Phase 3A (`src/batch.rs`, `src/store.rs`, `src/main.rs`). Re-running all four Binaric arms on the **exact same controlled fast-tier model**, starter files, and `verify.py` suites ([`benchmarks/results/llm_trials_v03.json`](benchmarks/results/llm_trials_v03.json)) yielded:

| Trial / Arm | Version | Turns (`ToPass`) | Work Tools | Guide (~tok) | DeltaIn | OutTok | WorkTok | CacheIn | Wall (s) | WorkTok Delta |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Trial A `binaric_sexpr` | `v0.2` | 6 (`4`) | 5 | 581 | 30,519* | 2,538 | 33,057* | 75,162 | 17.0 | — |
| Trial A `binaric_sexpr` | **`v0.3-alpha`** | **6 (`4`)** | **5** | **344** | **13,708** | **2,330** | **16,038** | 89,335 | **15.0** | **-51.5%** |
| Trial A `binaric_session` | `v0.2` | 10 (`8`) | 9 | 682 | 29,804 | 5,840 | 35,644 | 197,787 | 35.0 | — |
| Trial A `binaric_session` | **`v0.3-alpha`** | **6 (`4`)** | **5** | **450** | **13,808** | **4,393** | **18,201** | **96,180** | **20.0** | **-48.9%** |
| Trial B `binaric_session` | `v0.2` | 6 (`4`) | 5 | 682 | 15,044 | 2,138 | 17,182 | 101,119 | 23.0 | — |
| Trial B `binaric_session` | **`v0.3-alpha`** | **5 (`3`)** | **4** | **450** | **10,812** | **2,075** | **12,887** | **74,798** | **12.0** | **-25.0%** |
| Trial C `binaric_store` | `v0.2` | 7 (`5`) | 8 | 446 | 17,311 | 2,907 | 20,218 | 125,180 | 20.0 | — |
| Trial C `binaric_store` | **`v0.3-alpha`** | 8 (`6`) | **8** | **233** | 20,215 | 3,291 | 23,506 | 136,256 | **16.0** | `+16.3%`† |

*†Notes on `v0.3-alpha`:*
* **Trial A (`binaric_session`):** Collapsed from `10` turns / `19` single-op CLI calls (`35,644` `WorkTok`, `197,787` `CacheIn`, `35.0s`) down to **1 single transactional `apply-batch` call** (`27/27` accepted ops, **`0` rejections**, `6` turns, **`18,201` `WorkTok` (`-48.9%`)**, **`-51.4%` `CacheIn`**, **`20.0s`**).
* **Trial B (`binaric_session`):** Matched Python and Rust on turn count (**`5` total turns / `3` to `PASS`**) and beat Python wall time (**`12.0s` vs `17.0s`**), using `3/3` batch ops (`0` rejections) and **`12,887` `WorkTok`** (within `19%` of Python's `10,836` even with reading a 450-token Binaric guide cold!).
* **Trial C (`binaric_store`):** Kept `8` work tool calls (`16.0s`, matching Rust and beating Python's `18.0s`), and the agent autonomously used **`store propagate --all ... route_score_v3 --only-compatible --compact`** followed by **`route_score_v2`**—letting Binaric's effect verifier automatically partition `handler_06..10` (`IO`) vs `handler_01..05` (`PURE`) with zero caller-list bookkeeping. Splitting those two `propagate` invocations onto separate turns added 1 turn (`+16.3%` `WorkTok`).

---

## Pillar 4 — Live HTTP Cloud Function / Lambda Benchmark (`v0.3`)

Reproduce locally:

```bash
cargo build --release
cargo run --release -- cloud demo
/usr/bin/python3.12 benchmarks/run_lambda_bench.py
```

Raw results: [`benchmarks/results/lambda.json`](benchmarks/results/lambda.json).

**Workload (`api_handler`, 4 content-addressed subgraphs):**
1. `/health` -> `200 OK` (`{"status":"healthy"}`)
2. `/hit?key=home` (invalid `X-Api-Key`) -> logs `auth_denied` via `Cap<Stdout>`, responds `401 Unauthorized` (`{"error":"unauthorized"}`)
3. `/hit?key=home` (valid `X-Api-Key`) -> verifies secret via `auth_check` (`[secret]`), increments persistent KV counter via `bump_counter` (`[kv]`), reads host clock via `Cap<Clock>`, formats JSON purely in `format_hit_json` (`[]`), logs `hit_ok`, and responds `200 OK` (`{"ok":true,"key":"home","hits":N,"ts":...}`).

All four HTTP servers and all three single-shot runtimes passed strict status + JSON body equivalence assertions prior to timing.

### 4.1 HTTP Server Cold-Boot & Single-Shot Cold Start

| Metric | Binaric (`cloud serve --engine birc`) | Binaric (`cloud serve --engine interp`) | Binaric LLVM 18 ELF | Python 3.12 (`HTTPServer`) | Node.js v22 (`http`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **HTTP Cold-Boot -> First `200 OK` (`10` runs, median / p95)** | **`1.635 ms`** / `1.999 ms` | **`1.813 ms`** / `2.012 ms` | — | `35.928 ms` / `37.681 ms` | `39.906 ms` / `41.386 ms` |
| **Single-Shot `/hit` Cold Start (`20` runs, median / p95)** | — | — | **`0.670 ms`** / `0.754 ms` | `13.159 ms` / `14.291 ms` | `19.212 ms` / `20.920 ms` |

`binaric cloud serve` boots and serves its first live HTTP `200 OK` in **`1.635 ms`** (**22.0x faster** than Python 3.12, **24.4x faster** than Node.js v22), while single-shot native `api_handler` invocations cold-start in **`0.670 ms`** (**19.6x faster** than Python, **28.7x faster** than Node.js v22).

### 4.2 Warm HTTP/1.1 Latency, Throughput & In-Process Graph Execution (`200` reqs)

| Runtime | End-to-End Median | End-to-End p95 | Throughput (`req/s`) | In-Process `X-Binaric-Exec-Us` |
| :--- | ---: | ---: | ---: | :--- |
| **Binaric `cloud serve` (`interp`)** | **`0.118 ms`** | **`0.133 ms`** | **`8,471.2`** | **`5.0 µs`** med (`13 µs` p95) |
| **Binaric `cloud serve` (`birc`)** | **`0.128 ms`** | **`0.161 ms`** | **`7,586.5`** | **`5.0 µs`** med (`16 µs` p95) |
| Python 3.12 (`HTTPServer`) | `0.182 ms` | `0.195 ms` | `5,539.6` | — |
| Node.js v22 (`http.createServer`) | `0.224 ms` | `0.290 ms` | `4,235.4` | — |

Over localhost TCP, ~96% of HTTP request wall time is kernel loopback + socket teardown (`Connection: close`); inside the process, Binaric executes the entire multi-subgraph graph in **`5.0 µs`** median and emits `X-Binaric-Hash`, `X-Binaric-Effects`, and `X-Binaric-Exec-Us` attestation headers on every response.

### 4.3 Deployable Payload Size, Live Server Peak RSS & CBOM Policy Attestation

| Runtime / Artifact | Payload / Code Size | Live HTTP Server Peak RSS (`5` runs, median) | Supply-Chain Attestation (`cloud audit`) |
| :--- | :--- | ---: | :--- |
| **`BIRC` 4-Subgraph Exec Payload** | **`1,018 B`** (`605` + `197` + `110` + `106 B`) | **`3,712 KB`** (`birc`) / `3,840 KB` (`interp`) | Transitive BLAKE3 CBOM (`5` capabilities, `--deny secret` rejected) |
| **Binaric LLVM 18 ELF (`api_handler`)** | **`17,504 B`** (`14,608 B` stripped) | — | Same verified graph compiled to standalone ELF |
| **Python 3.12 (`HTTPServer`)** | `2,461 B` script (+ CPython runtime) | `20,420 KB` (**5.5x larger**) | None (manual inspection only) |
| **Node.js v22 (`http`)** | `2,017 B` script (+ V8/Node runtime) | `56,284 KB` (**15.2x larger**) | None (manual inspection only) |

Running `binaric cloud audit` traces every transitive subgraph hash from `api_handler` and proves at load/deploy time which helper holds which capability (`format_hit_json` passes `--allow pure`; `bump_counter` passes `--deny secret`; `api_handler --deny secret` exits non-zero citing both `api_handler` and `auth_check`).

---

## Pillar 5 — Real-World Cloud Lambda LLM Benchmark (`v0.3`: Node.js vs Python vs Binaric)

To address real-world AI coding comparisons head-on across realistic serverless tasks (and multiple model tiers), we evaluated **15 isolated sandboxes** comparing **Node.js v22**, **Python 3.12**, and **Binaric (`v0.3`)** across **3 real HTTP Lambda tasks** and **2 model tiers (`fast_tier` and `lite_tier`)**.

Reproduce locally (`benchmarks/setup_lambda_llm_sandboxes.py` + `benchmarks/eval_lambda_llm_trials.py`; raw results in [`benchmarks/results/lambda_llm_trials.json`](benchmarks/results/lambda_llm_trials.json)):

* **Trial D (`lambda_feature`):** Upgrade an existing authenticated HTTP KV Lambda (`api_handler`) with dual-key secret rotation (`API_KEY` | `API_KEY_NEXT`, explicitly rejecting empty/missing `X-Api-Key` when `API_KEY_NEXT` is unset), per-key `429` rate limiting after 3 hits, and Schema v2 (`"v":2`). Verified against two live HTTP server spawns + strict `format_hit_json --allow pure` and `bump_counter --deny secret` CBOM checks.
* **Trial E (`lambda_fleet`):** Upgrade a 12-Lambda fleet (`public_01..06` + `private_01..06`) to Schema v2, dual-key rotation on private endpoints only, and `+10` counter increments **without** leaking logs (`io`) or secrets into `public_01..06`. Verified across all 12 Lambdas + adversarial `store propagate public_01 <bump_v2> <bump_logged>` rejection (`EffectViolation`).
* **Trial F (`lambda_greenfield`):** Build a greenfield authenticated rate-limiting HTTP Lambda (`webhook_gate`) from scratch (`/health` + `/dispatch?key=<k>` with `WEBHOOK_TOKEN` secret, KV persistence, clock timestamps, `200` / `401` / `429` responses) verified live over localhost TCP.

Every arm ran independently in `/tmp/binaric-lambda-llm-bench` with identical model IDs inside each tier (`fast_tier_all_same_model: true`, `lite_tier_all_same_model: true`). **All 15 / 15 arms achieved independent `PASS`.**

> **Sandbox regeneration (2026-12-15, current 44-primop skill):** `python3 benchmarks/setup_lambda_llm_sandboxes.py` regenerates all 15 sandboxes from the current `binaric skill --guide` output; the regenerated lambda-effect guide sizes are now **`22,457 B / ~5,614 tok`** (Trial D/F: `io,kv,secret,clock,http`) and **`22,742 B / ~5,686 tok`** (Trial E, with the fleet-signature note).

### 5.1 Fast-Tier (`fast_tier`) Coding Results — Trials D, E & F (`9 / 9 PASS`)

| Trial / Task | Arm | Verified | Turns (`ToPass`) | Work Tools | Guide (~tok) | DeltaIn | OutTok | WorkTok (`DeltaIn+Out`) | CacheIn | Wall (s) |
| :--- | :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Trial D** (`lambda_feature`) | Node.js v22 | **PASS** | `6` (`4`) | `6` | — | `14,043` | `2,236` | **`16,279`** | `98,479` | `15.0` |
| **Trial D** (`lambda_feature`) | Python 3.12 | **PASS** | `6` (`4`) | `6` | — | `12,751` | `2,961` | **`15,712`** | `102,263` | `17.0` |
| **Trial D** (`lambda_feature`) | Binaric (`v0.3`) | **PASS** | `11` (`8`) | `13` | `433` | `31,883` | `10,216` | `42,099` | `264,504` | `52.0` |
| **Trial E** (`lambda_fleet`, 12 svc) | Node.js v22 | **PASS** | `9` (`7`) | `21` | — | `23,810` | `3,659` | `27,469` | `184,604` | `35.0` |
| **Trial E** (`lambda_fleet`, 12 svc) | Python 3.12 | **PASS** | `8` (`6`) | `22` | — | `19,873` | `3,813` | **`23,686`** | `160,683` | `26.0` |
| **Trial E** (`lambda_fleet`, 12 svc) | Binaric (`v0.3`) | **PASS** | `13` (`11`) | **`14`** | `382` | `38,252` | `10,355` | `48,607` | `343,791` | `60.0` |
| **Trial F** (`lambda_greenfield`) | Node.js v22 | **PASS** | `6` (`4`) | `6` | — | `12,464` | `2,930` | **`15,394`** | `96,244` | `17.0` |
| **Trial F** (`lambda_greenfield`) | Python 3.12 | **PASS** | `6` (`4`) | `6` | — | `14,527` | `2,892` | `17,419` | `94,119` | `18.0` |
| **Trial F** (`lambda_greenfield`) | Binaric (`v0.3`) | **PASS** | `12` (`9`) | `13` | `472` | `36,205` | `10,228` | `46,433` | `272,924` | `61.0` |

### 5.2 Lite-Tier (`lite_tier`) Stress Test — Trials D & E (`6 / 6 PASS`)

| Trial / Task | Arm | Verified | Turns (`ToPass`) | Work Tools | Guide (~tok) | DeltaIn | OutTok | WorkTok | CacheIn | Wall (s) |
| :--- | :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Trial D** (`lambda_feature`) | Node.js v22 | **PASS** | `8` (`4`) | **`7`** | — | `20,474` | `1,453` | **`21,927`** | `128,127` | `7.0` |
| **Trial D** (`lambda_feature`) | Python 3.12 | **PASS** | `20` (`18`) | `19` | — | `57,801` | `1,702` | `59,503` | `379,526` | `33.0` |
| **Trial D** (`lambda_feature`) | Binaric (`v0.3`) | **PASS** | `26` (`24`) | `25` | `433` | `76,318` | `9,344` | `85,662` | `594,763` | `34.0` |
| **Trial E** (`lambda_fleet`, 12 svc) | Node.js v22 | **PASS** | `21` (`19`) | `20` | — | `62,312` | `1,709` | `64,021` | `387,472` | `18.0` |
| **Trial E** (`lambda_fleet`, 12 svc) | Python 3.12 | **PASS** | `18` (`6`) | **`17`** | — | `46,206` | `1,774` | **`47,980`** | `326,760` | `16.0` |
| **Trial E** (`lambda_fleet`, 12 svc) | Binaric (`v0.3`) | **PASS** | `90` (`88`) | `89` | `382` | `274,451` | `17,230` | `291,681` | `3,586,811` | `104.0` |

### 5.3 Deployed Runtime & Security Profile of the LLM-Authored Lambdas (`fast_tier`)

Measured directly by launching the HTTP Lambda binaries/scripts written by the `fast_tier` agents in Trials D and F over localhost TCP (`5` cold-boot runs after warmup; `3` peak RSS runs via `/usr/bin/time -v`):

| Trial / Deployed Lambda | Arm | Cold-Boot Median | Cold-Boot p95 | Live Server Peak RSS | Payload & Supply-Chain Guarantee |
| :--- | :--- | ---: | ---: | ---: | :--- |
| **Trial D** (`api_handler` v2) | Node.js v22 (`server.mjs`) | `43.727 ms` | `46.805 ms` | `55,984 KB` | Runtime tests only (no static capability gate) |
| **Trial D** (`api_handler` v2) | Python 3.12 (`server.py`) | `38.412 ms` | `38.789 ms` | `20,588 KB` | Runtime tests only (no static capability gate) |
| **Trial D** (`api_handler` v2) | **Binaric (`cloud serve`)** | **`2.175 ms`** | **`3.331 ms`** | **`3,584 KB`** | **`1,375 B`** `BIRC` (`4` subgraphs) · CBOM `PASS` |
| **Trial F** (`webhook_gate`) | Node.js v22 (`server.mjs`) | `43.993 ms` | `51.234 ms` | `55,636 KB` | Runtime tests only |
| **Trial F** (`webhook_gate`) | Python 3.12 (`server.py`) | `40.370 ms` | `48.981 ms` | `21,228 KB` | Runtime tests only |
| **Trial F** (`webhook_gate`) | **Binaric (`cloud serve`)** | **`1.405 ms`** | **`1.656 ms`** | **`3,584 KB`** | **`803 B`** `BIRC` (`1` subgraph) · CBOM `PASS` |

### 5.4 `v0.3` -> `v0.4` Language Ergonomics Before/After (`not`/`and`/`or`, `if` Sugar, `@name`, `@prev`)

Phase 4 (`v0.4`) added pure boolean primitives (`not`, `and`, `or`), auto-capturing `(if %cond (then ...) (else ...))` conditional sugar, store-resolved `(call @name ...)` / `(call #<prefix> ...)` calls with inferred effects/signatures, and `<name>@prev` history references — all lowering to canonical RVSDG graphs without changing any `v0.1`–`v0.3` BLAKE3 hashes. Re-running all 5 Binaric arms on identical starters and `verify.py` harnesses ([`benchmarks/results/lambda_llm_trials_v04.json`](benchmarks/results/lambda_llm_trials_v04.json)):

| Tier / Trial | Arm / Version | Verified | Turns (`ToPass`) | Tools | Error Steps | OutTok | WorkTok (`DeltaIn+Out`) | Wall (s) | Deployed Boot / BIRC |
| :--- | :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **`fast_tier` Trial D** | Binaric `v0.3` | PASS | `11` (`8`) | `13` | `1` | `10,216` | `42,099` | `52.0` | `2.175 ms` / `1,375 B` |
| **`fast_tier` Trial D** | **Binaric `v0.4`** | **PASS** | **`8` (`6`)** | **`10`** | **`0`** | **`6,417`** (**`-37.2%`**) | **`27,308`** (**`-35.1%`**) | **`36.0`** | **`1.810 ms`** / **`1,314 B`** |
| **`fast_tier` Trial E** | Binaric `v0.3` | PASS | `13` (`11`) | `14` | `2` | `10,355` | `48,607` | `60.0` | CBOM `PASS` |
| **`fast_tier` Trial E** | **Binaric `v0.4`** | **PASS** | `14` (`12`) | `15` | **`0`** | **`6,904`** (**`-33.3%`**) | **`43,489`** (**`-10.5%`**) | **`54.0`** | CBOM `PASS` |
| **`fast_tier` Trial F** | Binaric `v0.3` | PASS | `12` (`9`) | `13` | `1` | `10,228` | `46,433` | `61.0` | `1.405 ms` / `803 B` |
| **`fast_tier` Trial F** | **Binaric `v0.4`** | **PASS** | **`11` (`8`)** | `13` | `1` (`0` IR) | **`7,876`** (**`-23.0%`**) | **`39,967`** (**`-13.9%`**) | **`49.0`** | **`1.396 ms`** / **`780 B`** |
| `lite_tier` Trial D | Binaric `v0.3` -> `v0.4` | PASS | `26 -> 90` | `25 -> 88` | `3 -> 55` | `9,344 -> 105,107` | `85,662 -> 404,715` | `34 -> 250` | — |
| `lite_tier` Trial E | Binaric `v0.3` -> `v0.4` | PASS | `90 -> 258` | `89 -> 256` | `23 -> 76` | `17,230 -> 88,569` | `291,681 -> 878,757` | `104 -> 366` | — |

**What `v0.4` Proved:**
* **On `fast_tier`:** Removing nested `gamma` boolean plumbing and manual 64-hex hash plumbing drove compiler/runtime/verify errors on Trials D & E to **`0`** (`0` IR errors on Trial F too), cut output tokens **`23.0%–37.2%`**, cut Trial D `WorkTok` **`-35.1%`** (`42.1K -> 27.3K`) and wall time **`52s -> 36s`**, and yielded even tighter bytecode payloads (**`780 B`** `webhook_gate` / **`1.396 ms`** live boot).
* **On `lite_tier`:** Smaller lite models exhibited high variance when freehand-editing S-expressions (`55`–`76` error steps from unbound SSA ids `%n13_1`, arg ordering, and shell JSON escaping), still recovering to **`100% PASS`** because `binaric` catches every malformed edge before committing, while underscoring why untrained lite models benefit from model fine-tuning or high-level graph macros.

### 5.5 Full Compiler-Generated `SKILL.md` Re-Benchmark (2026-12-15, 44 Primops + Sugar)

Re-running all 5 Binaric arms after regenerating sandboxes directly from the compiler-generated `binaric skill --guide` (`~5.6K` tok vs the `v0.4` `406–496` tok hand-trimmed sheet), alongside `select` sugar, `theta` pure-value capture, improved diagnostics, and 44 primops ([`benchmarks/results/lambda_llm_trials_skill_v015.json`](benchmarks/results/lambda_llm_trials_skill_v015.json)):

| Tier / Trial | Version | Pass | Turns (`ToPass`) | Tools | Error Steps (`IR`) | Guide (~tok) | OutTok | WorkTok (`DeltaIn+Out`) | Wall (s) | Deployed Boot / BIRC |
| :--- | :--- | :---: | ---: | ---: | :---: | ---: | ---: | ---: | ---: | :--- |
| **`fast_tier` Trial D** | `v0.4` | PASS | `8` (`6`) | `10` | `0` (`0`) | `447` | `6,417` | `27,308` | `36.0` | `1.810 ms` / `1,314 B` |
| **`fast_tier` Trial D** | **Current** | **PASS** | `10` (`6`) | `13` | **`0` (`0`)** | `5,614` | `10,251` | `111,873`\* | `48.0` | `4.536 ms`\*\* / `1,314 B` |
| **`fast_tier` Trial E** | `v0.4` | PASS | `14` (`12`) | `15` | `0` (`0`) | `406` | `6,904` | `43,489` | `54.0` | `CBOM PASS` |
| **`fast_tier` Trial E** | **Current** | **PASS** | **`11` (`9`)** | **`13`** | `1` CLI (`0` IR) | `5,686` | `9,501` | `52,581` | **`52.0`** | `CBOM PASS` |
| **`fast_tier` Trial F** | `v0.4` | PASS | `11` (`8`) | `13` | `1` (`0` IR) | `496` | `7,876` | `39,967` | `49.0` | `1.396 ms` / `780 B` |
| **`fast_tier` Trial F** | **Current** | **PASS** | `13` (`10`) | `15` | `2` logic (`0` IR) | `5,614` | `9,168` | `53,517` | `56.0` | `3.523 ms`\*\* / `963 B` |
| `lite_tier` Trial D | `v0.4` | PASS | `90` (`83`) | `88` | `55` | `447` | `105,107` | `404,715` | `250.0` | — |
| `lite_tier` Trial D | **Current** | **PASS** | **`22` (`20`)** | **`20`** | **`3` (`0` IR)** | `5,614` | **`18,587`** (**`-82.3%`**) | **`100,048`** (**`-75.3%`**) | **`49.0`** | — |
| `lite_tier` Trial E | `v0.4` | PASS | `258` (`256`) | `256` | `76` | `406` | `88,569` | `878,757` | `366.0` | — |
| `lite_tier` Trial E | **Current** | **FAIL** | `58` (`—`) | `56` | `11` | `5,686` | `11,207` | `192,717` | `62.0` | `rm -rf .binaric` / false DONE |

**What the Full-Skill Run Showed:**
* **`fast_tier` (`3 / 3 PASS`) with `0` IR/syntax/linearity errors:** Every `.sexpr` program authored or edited across Trials D, E, and F checked cleanly on the first attempt (including greenfield `webhook_gate.sexpr`, where the model used `(select ...)` sugar cleanly). Trial E dropped to `11` turns / `13` tools (`52.0s`), and `WorkTok` grew only `+9.1K` despite ingesting a `+5.3K`-token full reference guide.
* **\*`fast_tier` Trial D `WorkTok` (`111,873`):** Included two mid-run API prompt-cache misses (`cache_read_tokens = 0` at steps 5 and 16 totaling `72,067` uncached input tokens); `DeltaIn` across the cached turns was `29,555`.
* **\*\*Deployed `fast_tier` binary profile (`3.523–4.536 ms` boot, `6,756–7,272 KB` RSS):** The unstripped `13 MB` full-stack `target/release/binaric` build (including ML-DSA-87 / HTTP / `pkg`) replaced the leaner `2.06 MB` `v0.4` binary measured earlier.
* **`lite_tier` Trial D (`-75.3%` `WorkTok`):** With clear syntax rules and diagnostics in the generated guide, Trial D dropped from `90` turns / `55` errors / `404,715` `WorkTok` (`250s`) down to **`22` turns / `3` errors / `100,048` `WorkTok` (`49s`)** with **`0` IR errors** (`1` missed `cd <sandbox>` hitting the repo's gitignored test `.binaric`, `1` `check` without `cd`, `1` expected starter verify).
* **`lite_tier` Trial E (`FAIL`):** On the 12-Lambda fleet refactor, `lite_tier` got stuck on a missing comma in `format_hit_json` (`"key":"home",,"hits"`), ran `rm -rf .binaric` destroying its fleet store, could not reconstruct it, and falsely reported `DONE` — caught by `eval_lambda_llm_trials.py` verifying `verify.py` independently.

### 5.6 `v0.19` Repeatable 3-Rep Benchmark (45 Sandboxes, Spread-Aware)

Re-ran the full Pillar 5 matrix with **3 interleaved repeats per cell** (`rep1`: `p,n,b`; `rep2`: `n,b,p`; `rep3`: `b,p,n`) under `/tmp/binaric-lambda-llm-bench-v019` using `benchmarks/setup_lambda_llm_sandboxes.py --repeats 3` and the spread-aware evaluator ([`benchmarks/results/lambda_llm_trials_v019.json`](benchmarks/results/lambda_llm_trials_v019.json)). Consistent single model ID per tier (`fast_tier_all_same_model: true`, `lite_tier_all_same_model: true`), **`0` missing transcripts**, and **`0` sandbox isolation violations** across all 45 transcripts. **All `45 / 45` runs achieved independent `PASS`**, including `lite_tier` Trial E (`3 / 3`).

Note: `BINARIC_GUIDE.md` generated by `v0.19` `binaric skill --guide` grew to **`36,536 B` (`~9,134 tok`)** for Trials D/F and **`36,821 B` (`~9,205 tok`)** for Trial E (vs `~5.6K` tok in `§5.5` and `~450` tok in `v0.4`).

| Tier / Trial | Arm | Pass | Turns (`mean±sd`, `med`) | Tools (`mean`) | WorkTok (`mean`, `med`) | OutTok (`mean`) | Wall (`mean`) |
| :--- | :--- | :---: | :---: | ---: | ---: | ---: | ---: |
| `fast_tier` Trial D | Python 3.12 | `3/3` | `5.0±0.0` (`5`) | `7.0` | `12,888` (`12,897`) | `2,537` | `15.3s` |
| `fast_tier` Trial D | Node.js v22 | `3/3` | `5.0±0.0` (`5`) | `7.0` | `12,869` (`12,801`) | `2,368` | `15.0s` |
| `fast_tier` Trial D | **Binaric (`v0.19`)** | **`3/3`** | `9.3±1.5` (`9`) | `13.7` | `46,825` (`45,258`) | `9,585` | `46.3s` |
| `fast_tier` Trial E | Python 3.12 | `3/3` | `7.0±0.0` (`7`) | `22.0` | `19,252` (`18,923`) | `3,282` | `20.7s` |
| `fast_tier` Trial E | Node.js v22 | `3/3` | `7.3±0.6` (`7`) | `22.3` | `21,197` (`20,250`) | `3,631` | `24.3s` |
| `fast_tier` Trial E | **Binaric (`v0.19`)** | **`3/3`** | `10.7±0.6` (`11`) | **`14.3`** | `51,331` (`51,526`) | `8,979` | `48.7s` |
| `fast_tier` Trial F | Python 3.12 | `3/3` | `5.7±1.1` (`5`) | `8.0` | `15,441` (`13,551`) | `3,283` | `19.7s` |
| `fast_tier` Trial F | Node.js v22 | `3/3` | `5.7±0.6` (`6`) | `7.7` | `15,856` (`16,256`) | `3,543` | `20.3s` |
| `fast_tier` Trial F | **Binaric (`v0.19`)** | **`3/3`** | `16.0±3.0` (`16`) | `19.3` | `69,327` (`71,365`) | `12,223` | `76.3s` |
| `lite_tier` Trial D | Python 3.12 | `3/3` | `9.3±2.1` (`10`) | `9.3` | `29,801` (`31,644`) | `4,536` | `17.0s` |
| `lite_tier` Trial D | Node.js v22 | `3/3` | `13.0±3.6` (`12`) | `13.0` | `38,791` (`37,300`) | `3,982` | `15.7s` |
| `lite_tier` Trial D | **Binaric (`v0.19`)** | **`3/3`** | `25.7±12.0` (`25`) | `27.7` | `115,680` (`113,435`) | `22,778` | `58.7s` |
| `lite_tier` Trial E | Python 3.12 | `3/3` | `20.3±1.5` (`20`) | `20.3` | `60,724` (`62,143`) | `3,119` | `19.3s` |
| `lite_tier` Trial E | Node.js v22 | `3/3` | `20.0±5.3` (`18`) | `20.0` | `60,776` (`41,052`) | `2,949` | `18.7s` |
| `lite_tier` Trial E | **Binaric (`v0.19`)** | **`3/3`** | `82.0±25.9` (`90`) | `82.3` | `308,514` (`346,188`) | `24,547` | `107.7s` |

**Binaric / baseline ratios** (`<1` favours Binaric; `tier_summary` in JSON):

| Tier | Comparison | Geomean Turns | Geomean WorkTok | Pooled Turns | Pooled WorkTok |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `fast_tier` | Binaric / Python | `2.00x` | `3.52x` | `2.04x` | `3.52x` |
| `fast_tier` | Binaric / Node | `1.97x` | `3.38x` | `2.00x` | `3.36x` |
| `lite_tier` | Binaric / Python | `3.33x` | `4.44x` | `3.63x` | `4.69x` |
| `lite_tier` | Binaric / Node | `2.85x` | `3.89x` | `3.26x` | `4.26x` |

**Deployed `fast_tier` runtime profile (medians across `rep1..rep3`):**

| Trial / Deployed Lambda | Arm | Boot Median (reps) | Peak RSS Median | Payload / Supply-Chain |
| :--- | :--- | :--- | ---: | :--- |
| Trial D (`api_handler` v2) | Node.js v22 | `44.061 ms` (`96.915, 44.061, 43.662`) | `56,140 KB` | Runtime tests only |
| Trial D (`api_handler` v2) | Python 3.12 | `42.316 ms` (`42.316, 41.018, 67.145`) | `20,552 KB` | Runtime tests only |
| Trial D (`api_handler` v2) | **Binaric (`v0.19`)** | **`4.529 ms`** (`4.845, 4.529, 4.391`) | **`7,808 KB`** | **`1,314–1,324 B` `BIRC`** · CBOM `PASS` |
| Trial F (`webhook_gate`) | Node.js v22 | `41.489 ms` (`41.489, 42.290, 40.548`) | `55,788 KB` | Runtime tests only |
| Trial F (`webhook_gate`) | Python 3.12 | `40.426 ms` (`40.426, 38.680, 41.134`) | `21,444 KB` | Runtime tests only |
| Trial F (`webhook_gate`) | **Binaric (`v0.19`)** | **`3.664 ms`** (`3.686, 3.300, 3.664`) | **`7,424 KB`** | **`916–973 B` `BIRC`** · CBOM `PASS` |

**Key Audit Findings (`15` Binaric transcripts, `83` failed `run_command` steps total):**
* **`fast_tier` had `0` `ir_unbound_var`, `0` `ir_type_mismatch`, and `0` `ir_linearity` errors** across all 9 runs (`12` failed commands total, mostly `verify.py` logic iterations on Trial F and 4 CLI-usage typos). On Trial E's 12-Lambda fleet refactor, Binaric still beat Python and Node on work tool calls (**`14.3` vs `22.0` / `22.3`**, **`-35%`**).
* **Guide bloat dominates the fixed tax:** `BINARIC_GUIDE.md` reached `~9.1K` tok (`~13.1K` `DeltaIn` on Turn 2 including `TASK.md`), accounting for ~27% of the entire Trial D `WorkTok` gap (`46.8K` vs `12.9K`) before a single line of code is written.
* **SSA verbosity drives `OutTok` (`3–4x`):** Binding every constant and intermediate to its own `%var` line drove `fast_tier` `OutTok` to `9.0K–12.2K` vs Python's `2.5K–3.3K` (e.g., `4,921` tokens for a single `webhook_gate.sexpr` write).
* **`lite_tier` variance:** `lite_tier/trial_e/binaric/rep2` also included an `81,320`-token mid-run prompt cache miss; excluding bash-quoting (`ir_parse_syntax`), `verify.py` loops (`34` failures across all 15 Binaric runs), and CLI flag mistakes (`store` usage / `--help` parsed as filename), `lite_tier` accounts for `71 / 83` failed commands.

### 5.7 `v0.20` Token-Reduction Re-Benchmark (Compact Guide + Surface Sugar + CLI Diagnostics, 45 Sandboxes)

Re-ran the full 45-sandbox interleaved matrix (`--guide-mode compact`, `perf01`–`perf03`, commit `46c929c`) under `/tmp/binaric-lambda-llm-bench-v020` ([`benchmarks/results/lambda_llm_trials_v020.json`](benchmarks/results/lambda_llm_trials_v020.json)). Consistent single model ID per tier (`fast_tier_all_same_model: true`, `lite_tier_all_same_model: true`), **`0` missing transcripts**, **`0` isolation violations**, and **`44 / 45` independent `PASS`** (`lite_tier/trial_e/binaric/rep2` failed).

`BINARIC_GUIDE.md` shrank from **`36,536 B` (`~9,134 tok`)** down to **`6,917 B` (`~1,729 tok`)** for Trials D/F (**`-81.1%`**) and **`7,202 B` (`~1,801 tok`)** for Trial E (**`-80.4%`**).

| Tier / Trial | Arm | Pass | Turns (`mean±sd`, `med`) | Tools (`mean`) | WorkTok (`mean`, `med`) | OutTok (`mean`) | Wall (`mean`) |
| :--- | :--- | :---: | :---: | ---: | ---: | ---: | ---: |
| `fast_tier` Trial D | Python 3.12 | `3/3` | `5.0±0.0` (`5`) | `8.0` | `13,233` (`13,333`) | `2,964` | `16.7s` |
| `fast_tier` Trial D | Node.js v22 | `3/3` | `5.0±0.0` (`5`) | `7.3` | `15,178` (`14,233`) | `2,360` | `15.0s` |
| `fast_tier` Trial D | **Binaric (`v0.20`)** | **`3/3`** | `13.7±5.7` (`12`) | `17.7` | `49,324` (`42,817`) | `11,060` | `65.3s` |
| `fast_tier` Trial E | Python 3.12 | `3/3` | `7.0±0.0` (`7`) | `22.0` | `20,152` (`20,056`) | `3,733` | `29.3s` |
| `fast_tier` Trial E | Node.js v22 | `3/3` | `6.7±0.6` (`7`) | `22.0` | `28,799` (`20,857`) | `3,618` | `22.0s` |
| `fast_tier` Trial E | **Binaric (`v0.20`)** | **`3/3`** | `11.3±1.5` (`11`) | **`17.7`** | **`46,317`** (`42,753`) | `9,823` | `52.7s` |
| `fast_tier` Trial F | Python 3.12 | `3/3` | `5.0±0.0` (`5`) | `7.0` | `13,136` (`13,385`) | `2,967` | `16.7s` |
| `fast_tier` Trial F | Node.js v22 | `3/3` | `5.3±0.6` (`5`) | `7.3` | `14,560` (`14,893`) | `3,084` | `17.7s` |
| `fast_tier` Trial F | **Binaric (`v0.20`)** | **`3/3`** | `21.7±4.0` (`21`) | `28.3` | `76,369` (`77,481`) | `12,683` | `87.7s` |
| `lite_tier` Trial D | Python 3.12 | `3/3` | `11.3±2.5` (`11`) | `11.3` | `34,096` (`33,670`) | `4,564` | `18.3s` |
| `lite_tier` Trial D | Node.js v22 | `3/3` | `11.0±2.6` (`10`) | `11.0` | `31,730` (`34,491`) | `4,888` | `17.0s` |
| `lite_tier` Trial D | **Binaric (`v0.20`)** | **`3/3`** | **`24.0±5.3`** (`22`) | `27.3` | **`99,672`** (`85,441`) | `24,075` | `61.3s` |
| `lite_tier` Trial E | Python 3.12 | `3/3` | `18.0±3.0` (`18`) | `21.0` | `47,264` (`50,652`) | `2,083` | `17.3s` |
| `lite_tier` Trial E | Node.js v22 | `3/3` | `21.3±2.1` (`22`) | `21.3` | `62,673` (`59,788`) | `4,686` | `24.0s` |
| `lite_tier` Trial E | **Binaric (`v0.20`)** | `2/3` | **`41.7±1.5`** (`42`) | `44.0` | **`148,524`** (`159,088`) | **`22,831`** | **`75.7s`** |

**`v0.19` -> `v0.20` tier ratio comparison (Binaric / baseline, `<1` favours Binaric):**

| Tier | Comparison | Geomean Turns (`v0.19 -> v0.20`) | Geomean WorkTok (`v0.19 -> v0.20`) | Pooled Turns (`v0.19 -> v0.20`) | Pooled WorkTok (`v0.19 -> v0.20`) |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `fast_tier` | Binaric / Python | `2.00x -> 2.68x` | `3.52x -> 3.68x` | `2.04x -> 2.75x` | `3.52x -> 3.70x` |
| `fast_tier` | Binaric / Node | `1.97x -> 2.66x` | `3.38x -> 3.02x` | `2.00x -> 2.75x` | `3.36x -> 2.94x` |
| `lite_tier` | Binaric / Python | **`3.33x -> 2.21x`** (`-33.5%`) | **`4.44x -> 3.03x`** (`-31.8%`) | **`3.63x -> 2.24x`** | **`4.69x -> 3.05x`** |
| `lite_tier` | Binaric / Node | **`2.85x -> 2.07x`** (`-27.4%`) | **`3.89x -> 2.73x`** (`-29.8%`) | **`3.26x -> 2.03x`** | **`4.26x -> 2.63x`** |

**Deployed `fast_tier` runtime profile (medians across `rep1..rep3`):**

| Trial / Deployed Lambda | Arm | Boot Median (reps) | Peak RSS Median | Payload / Supply-Chain |
| :--- | :--- | :--- | ---: | :--- |
| Trial D (`api_handler` v2) | Node.js v22 / Python 3.12 | `43.491 ms` / `41.575 ms` | `56,064 KB` / `20,692 KB` | Runtime tests only |
| Trial D (`api_handler` v2) | **Binaric (`v0.20`)** | **`4.838 ms`** (`4.844, 4.838, 4.713`) | **`7,932 KB`** | **`1,304–1,324 B` `BIRC`** · CBOM `PASS` |
| Trial F (`webhook_gate`) | Node.js v22 / Python 3.12 | `43.693 ms` / `43.037 ms` | `56,064 KB` / `21,360 KB` | Runtime tests only |
| Trial F (`webhook_gate`) | **Binaric (`v0.20`)** | **`3.609 ms`** (`3.609, 3.629, 3.523`) | **`7,540 KB`** | **`804–978 B` `BIRC`** · CBOM `PASS` |

**Audit Findings (Why `lite_tier` Soared While `fast_tier` Regressed on Turns):**
* **Huge `lite_tier` & error-count wins:** Total failed commands dropped **`83 -> 52` (`-37%`)**, `ir_parse_syntax` fell **`13 -> 1` (`-92%`)**, `ir_unbound_var` fell **`5 -> 1` (`-80%`)**, and `ir_type_mismatch` fell **`3 -> 0` (`-100%`)**. `lite_tier` Trial E collapsed from **`82.0±25.9` turns / `308,514` `WorkTok`** down to **`41.7±1.5` turns / `148,524` `WorkTok` (`-49.2%` turns, `-51.9%` `WorkTok`)**, and `fast_tier` Trial E dropped **`51,331 -> 46,317` `WorkTok` (`-9.8%`)**.
* **Exact cause of the `fast_tier` turn regression (`+5.7` turns on Trial F):** `fast_tier` executed **`23` extra `binaric skill` lookups** (`17` on Trial F alone: `rep1=7`, `rep2=7`, `rep3=3`; `5` on Trial D; `1` on Trial E) because `--compact` stripped the terse 1-line semantic notes (missing-key return values for `kv_get`/`secret_get`, `http_respond` arg order, `cloud audit --allow/--deny` syntax) — causing agents to run `skill --op ...` (which also accepts only one `--op` per call!) and `skill --topic cloud`.
* **Nested `--help` gap left by `perf03`:** Top-level subcommands handle `--help`, but nested subcommands still failed (`store propagate --help` → `failed to read '--help'`, `store show --help` / `cloud audit --help` / `cloud invoke --help` → `unknown option '--help'`).
* **Sugar adoption:** `fast_tier` already started using `perf02` nested pure expressions and variadic `str_concat` spontaneously (e.g. `webhook_gate` `rep1` hit **`804 B` `BIRC`** and `1,849 B` source), though most starter-file edits kept existing flat SSA lines (keeping `OutTok` near `v0.19`).

### 5.8 `v0.20b` Compact Notes + Nested Help Re-Benchmark (45 Sandboxes)

Re-ran the full 45-sandbox interleaved matrix (`--guide-mode compact`, commit `2642f59`: inline semantic notes in `--compact`, repeatable/comma-separated `--op`/`--topic`, and nested subcommand `--help`) under `/tmp/binaric-lambda-llm-bench-v020b` ([`benchmarks/results/lambda_llm_trials_v020b.json`](benchmarks/results/lambda_llm_trials_v020b.json)). Consistent single model ID per tier (`fast_tier_all_same_model: true`, `lite_tier_all_same_model: true`), **`0` missing transcripts**, **`0` repo/cross-sandbox accesses**, **`0` `--help` errors**, and **`45 / 45` independent `PASS`** (recovering `lite_tier` Trial E to `3 / 3`).

`BINARIC_GUIDE.md` measured **`6,817 B` (`~1,704 tok`)** for Trials D/F (**`-81.3%`** vs `v0.19`, `-1.4%` vs `v0.20`) and **`7,102 B` (`~1,776 tok`)** for Trial E (**`-80.7%`** vs `v0.19`, `-1.4%` vs `v0.20`) with the terse semantic notes (`0 if missing`, `"" if missing`, `lt: a<b`, `cloud audit`) restored inline.

| Tier / Trial | Arm | Pass | Turns (`mean±sd`, `med`) | Tools (`mean`) | WorkTok (`mean`, `med`) | OutTok (`mean`) | Wall (`mean`) |
| :--- | :--- | :---: | :---: | ---: | ---: | ---: | ---: |
| `fast_tier` Trial D | Python 3.12 | `3/3` | `5.3±0.6` (`5`) | `8.3` | `13,991` (`13,421`) | `2,814` | `17.7s` |
| `fast_tier` Trial D | Node.js v22 | `3/3` | `5.0±0.0` (`5`) | `7.0` | `12,337` (`12,297`) | `2,381` | `15.3s` |
| `fast_tier` Trial D | **Binaric (`v0.20b`)** | **`3/3`** | **`11.0±1.0`** (`11`) | **`15.0`** | **`40,797`** (`37,175`) | `9,667` | `52.0s` |
| `fast_tier` Trial E | Python 3.12 | `3/3` | `6.3±0.6` (`6`) | `22.0` | `18,946` (`18,344`) | `3,872` | `23.7s` |
| `fast_tier` Trial E | Node.js v22 | `3/3` | `6.7±0.6` (`7`) | `22.0` | `19,684` (`19,633`) | `3,624` | `23.0s` |
| `fast_tier` Trial E | **Binaric (`v0.20b`)** | **`3/3`** | **`9.7±0.6`** (`10`) | **`13.7`** | **`39,145`** (`38,772`) | **`8,429`** | **`43.3s`** |
| `fast_tier` Trial F | Python 3.12 | `3/3` | `5.0±0.0` (`5`) | `7.0` | `13,057` (`13,063`) | `2,969` | `18.7s` |
| `fast_tier` Trial F | Node.js v22 | `3/3` | `5.3±0.6` (`5`) | `7.3` | `14,871` (`14,170`) | `3,660` | `20.3s` |
| `fast_tier` Trial F | **Binaric (`v0.20b`)** | **`3/3`** | `23.3±6.7` (`20`) | `29.3` | `78,838` (`71,081`) | `14,043` | `97.0s` |
| `lite_tier` Trial D | Python 3.12 | `3/3` | `7.7±1.2` (`7`) | `7.7` | `21,737` (`19,177`) | `2,879` | `10.3s` |
| `lite_tier` Trial D | Node.js v22 | `3/3` | `10.0±1.0` (`10`) | `10.0` | `31,952` (`36,161`) | `5,734` | `19.0s` |
| `lite_tier` Trial D | **Binaric (`v0.20b`)** | **`3/3`** | `33.0±13.1` (`35`) | `36.7` | `113,182` (`107,469`) | **`11,277`** | **`44.3s`** |
| `lite_tier` Trial E | Python 3.12 | `3/3` | `14.7±2.9` (`13`) | `14.7` | `36,068` (`33,823`) | `2,079` | `14.3s` |
| `lite_tier` Trial E | Node.js v22 | `3/3` | `18.0±0.0` (`18`) | `18.0` | `45,919` (`43,362`) | `1,927` | `16.3s` |
| `lite_tier` Trial E | **Binaric (`v0.20b`)** | **`3/3`** | `92.7±53.4` (`100`) | `93.0` | `302,979` (`342,250`) | `35,373` | `141.7s` |

**`v0.19 -> v0.20 -> v0.20b` tier ratio comparison (Binaric / baseline, `<1` favours Binaric):**

| Tier | Comparison | Geomean Turns (`v0.19 -> v0.20 -> v0.20b`) | Geomean WorkTok (`v0.19 -> v0.20 -> v0.20b`) | Pooled Turns (`v0.19 -> v0.20 -> v0.20b`) | Pooled WorkTok (`v0.19 -> v0.20 -> v0.20b`) |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `fast_tier` | Binaric / Python | `2.00x -> 2.68x -> 2.45x` | `3.52x -> 3.68x -> 3.31x` | `2.04x -> 2.75x -> 2.64x` | `3.52x -> 3.70x -> 3.45x` |
| `fast_tier` | Binaric / Node | `1.97x -> 2.66x -> 2.41x` | `3.38x -> 3.02x -> 3.27x` | `2.00x -> 2.75x -> 2.59x` | `3.36x -> 2.94x -> 3.39x` |
| `lite_tier` | Binaric / Python | `3.33x -> 2.21x -> 5.21x` | `4.44x -> 3.03x -> 6.61x` | `3.63x -> 2.24x -> 5.63x` | `4.69x -> 3.05x -> 7.20x` |
| `lite_tier` | Binaric / Node | `2.85x -> 2.07x -> 4.12x` | `3.89x -> 2.73x -> 4.83x` | `3.26x -> 2.03x -> 4.49x` | `4.26x -> 2.63x -> 5.34x` |

Per-trial `fast_tier` `Binaric / Python` `WorkTok` ratios: Trial D **`3.63x -> 3.73x -> 2.92x`**, Trial E **`2.67x -> 2.30x -> 2.07x`** (`1.99x` vs Node!), Trial F `4.49x -> 5.81x -> 6.04x`.

**Deployed `fast_tier` runtime profile (medians across `rep1..rep3`):**

| Trial / Deployed Lambda | Arm | Boot Median (reps) | Peak RSS Median | Payload / Supply-Chain |
| :--- | :--- | :--- | ---: | :--- |
| Trial D (`api_handler` v2) | Node.js v22 / Python 3.12 | `45.373 ms` / `40.214 ms` | `55,972 KB` / `20,808 KB` | Runtime tests only |
| Trial D (`api_handler` v2) | **Binaric (`v0.20b`)** | **`4.918 ms`** (`5.051, 4.780, 4.918`) | **`7,936 KB`** | **`1,314–1,324 B` `BIRC`** · CBOM `PASS` (`8.2x` vs Python, `9.2x` vs Node) |
| Trial F (`webhook_gate`) | Node.js v22 / Python 3.12 | `45.518 ms` / `41.230 ms` | `55,780 KB` / `21,456 KB` | Runtime tests only |
| Trial F (`webhook_gate`) | **Binaric (`v0.20b`)** | **`3.617 ms`** (`3.881, 3.587, 3.617`) | **`7,540 KB`** | **`825–983 B` `BIRC`** · CBOM `PASS` (`11.4x` vs Python, `12.6x` vs Node) |

**Audit Findings (`15` Binaric transcripts, `90` failed `run_command` steps total: `12` `fast_tier`, `78` `lite_tier`):**
* **Best-ever `fast_tier` Trial D & Trial E:** With inline semantic notes restored, Trial D dropped **`46,825 -> 49,324 -> 40,797` `WorkTok`** (`-12.9%` vs `v0.19`, `-17.3%` vs `v0.20`; turns tightened to `11.0±1.0`), and Trial E dropped **`51,331 -> 46,317 -> 39,145` `WorkTok`** (`-23.7%` vs `v0.19`, `-15.5%` vs `v0.20`; **`9.7±0.6` turns**, **`13.7` work tool calls vs `22.0` Python/Node = `-37.7%`**, `0` skill lookups, and only `1` failed command across all 3 reps).
* **Nested `--help` fixed (`0` errors):** Zero `failed to read '--help'` or `unknown option '--help'` errors occurred across all 45 transcripts. `fast_tier` also recorded `0` `ir_unbound_var`, `0` `ir_linearity`, and `0` `effect_error` failures (`12` total, matching `v0.19`).
* **Why `fast_tier` Trial F still regressed (`23.3±6.7` turns, `78,838` `WorkTok`):** `fast_tier` `binaric skill` calls fell **`23 -> 17`** (`-26%`: Trial D `5 -> 2`, Trial E `1 -> 0`, Trial F `17 -> 15`), plus `6` on `lite_tier` (`23` total across all 15 Binaric runs). Even though `kv_get`/`secret_get`/`secret_eq`/`clock_now_ms`/`http_respond` notes were already inline in `BINARIC_GUIDE.md`, all three Trial F reps followed the footer pointer (`More: binaric skill --op <name> | --topic <project|pkg|session|cloud|key> | --guide`) to pull `--topic cloud`, `--guide`, and chained `&& binaric skill --op ...` checks before writing `webhook_gate.sexpr` (two reps also wrote a bare `(if ...)` statement without binding `(%r (if ...))`).
* **`lite_tier` variance & anomalies:** Pass rate returned to **`45 / 45` (`100%`)**, while `lite_tier` Trial E retry variance swung wide (`36`, `100`, `142` turns; `59` of `78` `lite_tier` failed commands, dominated by `verify_fail` and `ir_parse_syntax` loops in `gen_private.py` / `python3 -c` edit scripts), pushing its mean back to `v0.19` levels (`302,979` vs `308,514` `WorkTok`) alongside faster Python/Node `lite_tier` baselines. Three audit anomalies worth noting: `lite_tier/trial_d/binaric/rep2` hit one `42,517`-token mid-run prompt cache miss; `lite_tier/trial_d/binaric/rep1` invoked `~/.local/bin/binaric` (`20` calls) rather than `target/release/binaric`; and two `lite_tier` Trial E reps wrote temporary scratch files directly under `/tmp/` (`/tmp/fmt.bnr`, `/tmp/bump_io.sexpr`, `/tmp/private_01.sexpr`) with zero access to the repo tree or other sandboxes.

---

## Pillar 6 — Embedded / ESP32-Class `#![no_std]` XIP `BIRC` VM, Bare-Metal RV32 QEMU Execution & Subgraph OTA Hot-Swap

To prove Binaric's Manifesto §7 "Cloud to Microcontroller" portability and capability-safe OTA hot-swapping without heap allocation, we implemented a zero-dependency `#![no_std]` XIP bytecode VM + ping-pong OTA slot manager ([`crates/binaric-embed`](crates/binaric-embed/src/lib.rs)) and executed **live bare-metal RISC-V32 firmware** in `qemu-system-riscv32` (`-machine virt -bios none -icount shift=0`) alongside exact **ESP32-C3 (`riscv32imc-unknown-none-elf`)** and **ESP32-C6 (`riscv32imac-unknown-none-elf`)** section measurements via `riscv64-unknown-elf-size -A` and head-to-head execution against freestanding bare-metal C (`riscv64-unknown-elf-gcc 13.2.0 -Os`).

Reproduce locally (`python3 benchmarks/run_embed_bench.py`; raw results in [`benchmarks/results/embed.json`](benchmarks/results/embed.json)):

> **Environment Note:** No physical Espressif USB device was enumerated on the host during this benchmark (`lsusb` / `/dev/tty*`), so all live execution used `qemu-system-riscv32` (`8.2.2`) with `-icount shift=0` for exact deterministic retired instruction counts (`minstret`), and all Flash/SRAM section footprints were measured directly from compiled RV32IMC / RV32IMAC ELFs. Silicon latencies below marked `@ 160 MHz` / `@ 240 MHz` are computed directly from exact `minstret` at 1.0 IPC (`minstret / MHz`).

### 6.1 Bare-Metal Flash & SRAM Footprint (`riscv32imc` ESP32-C3 / `riscv32imac` ESP32-C6)

| Runtime / ELF Target | `.text` | `.rodata` | `.data` | `.bss` | Total Flash (`.text+.rodata+.data`) | Static SRAM (`.data+.bss`) | Measured Peak Stack | Provenance |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **`binaric-embed` VM + OTA Probe** (`rv32imc` ESP32-C3, `-Oz` LTO) | `103,244 B` | `3,653 B` | `7,632 B` | `0 B` | **`114,529 B`** (`111.8 KB`) | **`7,632 B`** (`7.5 KB`) | — | Measured (`vm_size_probe`) |
| **`binaric-embed` VM + OTA Probe** (`rv32imac` ESP32-C6, `-Oz` LTO) | `103,244 B` | `3,653 B` | `7,632 B` | `0 B` | **`114,529 B`** (`111.8 KB`) | **`7,632 B`** (`7.5 KB`) | — | Measured (`vm_size_probe`) |
| **`rv32-qemu` Full Suite** (VM + 2x1KB OTA + 6 `.birc` fixtures) | `108,290 B` | `6,517 B` | `9,888 B` | `0 B` | `124,695 B` (`121.8 KB`) | `9,888 B` (`9.7 KB`) | `27,616 B` (`37,504 B` total SRAM) | Measured (`qemu` + `size`) |
| **Freestanding C Baseline** (`rv32imc -Os`, no VM/OTA engine) | `3,704 B` | `668 B` | `0 B` | `0 B` | `4,372 B` (`4.3 KB`) | `0 B` | `400 B` | Measured (`c_bench_rv32imc.elf`) |
| *WAMR Classic Interpreter (reference)* | — | — | — | — | *~`50–85 KB` Flash* | *VM heap + stack* | — | *Published upstream range* |
| *MicroPython ESP32 Firmware (reference)* | — | — | — | — | *~`600 KB–1.5 MB` Flash* | *~`100 KB+` heap/RAM* | — | *Published upstream range* |

Inside `binaric-embed`, peak runtime resource consumption across the nested `control_tick_v2` -> `compute_duty_v2` workload was **`22` register slots**, **`0 B` dynamic string arena** (constant keys live XIP zero-copy in Flash `.rodata`), and **zero heap allocations (`alloc` not linked)**.

### 6.2 Subgraph OTA Payload Size, Quiescent Hot-Swap Safety & Policy Guards

| Subgraph / Firmware Payload | Capability Effects | Stripped `BIRC` (`to_exec_bytes`) | With `CrashProvenance` | Notes / Hot-Swap Mode |
| :--- | :--- | ---: | ---: | :--- |
| **`compute_duty_v1` -> `compute_duty_v2`** (fan control law) | `[]` (`PURE`) | `177 B` -> **`242 B`** | `961 B` -> `1,467 B` | **Unrestricted immediate swap** (`36,340` RV32 insns = `~151.4 µs` @ 240 MHz) |
| **`control_tick_v1` -> `control_tick_v2`** (ADC/KV/Clock/Alert) | `[io, kv, clock]` | `325 B` -> **`393 B`** | `1,256 B` -> `1,716 B` | **Quiescent boundary swap**: mid-frame OTA -> `DeferredUntilQuiescent`, `HotSwapBusy` mid-flight, commits atomically at frame end (`103,256` insns for full tick+stage+commit = `~430.2 µs` @ 240 MHz) |
| **`sensor_filter`** (`theta` DSP loop, 1,000 iters) | `[]` (`PURE`) | **`257 B`** | `1,678 B` | Tight `Theta` loop benchmark (`36468`) |
| **`rogue_exfil`** (`wifi_psk` exfiltration attempt) | `[secret, kv]` | `104 B` | `251 B` | **Rejected at load gate (`EffectPolicyDenied`)** against `[io, kv, clock]` policy (`3 / 3` adversarial/malformed OTAs rejected, active slot untouched) |
| **Freestanding Minimal C ELF** (`c_bench_rv32imc.elf`, no Wi-Fi/OTA) | Native whole image | `4,372 B` | — | **`11.1x–18.1x` larger** than `ctrl_v2` / `duty_v2` `BIRC` deltas (`>600x–2,500x` smaller than typical `~250 KB–1 MB` full ESP-IDF OTA partitions) |

### 6.3 Bare-Metal RV32 Execution Performance (`binaric-embed` XIP vs Native C `-Os`)

Executed `5` deterministic runs per ELF under `qemu-system-riscv32 -machine virt -bios none -icount shift=0` (all golden outputs verified bit-identical across host interpreter, host `std` `BIRC` VM, LLVM 18 ELF, QEMU Rust VM, and QEMU C `-Os`):

| Workload | Runtime (`rv32imac`) | Total `minstret` | Per-Tick / Loop Cost | Computed `@ 240 MHz` (`1 IPC`) | QEMU Wall Time (`med / p95`) | VM vs Native C Ratio |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **`control_tick_v2` (`1,000` ticks)** *(multi-subgraph Call + KV + Clock)* | **Native C (`-Os`)** | `1,016,009` | `1,016.0` insns/tick | `4.233 µs/tick` | `37.41 / 38.71 ms` | `1.0x` |
| **`control_tick_v2` (`1,000` ticks)** *(multi-subgraph Call + KV + Clock)* | **Binaric XIP VM (`-Oz`)** | `40,450,016` | **`40,450.0` insns/tick** (`41` VM ops) | **`168.5 µs/tick`** (`252.8 µs` @ 160 MHz) | `123.29 / 140.86 ms` | **`39.81x`** (supports >5 kHz control loops) |
| **`sensor_filter(42, 1000)`** *(1,000-iter pure `Theta` arithmetic loop)* | **Native C (`-Os`)** | `9,028` | `~9.0` insns/iter | `37.62 µs` total | *(same run)* | `1.0x` |
| **`sensor_filter(42, 1000)`** *(1,000-iter pure `Theta` arithmetic loop)* | **Binaric XIP VM (`-Oz`)** | `10,108,664` | `10,108.7` insns/iter (`18` VM ops) | `42.12 ms` total | *(same run)* | **`1,119.7x`** (bytecode dispatch overhead) |

**What Pillar 6 Proved:**
* **Control Loops Win Big on Flexibility & Bandwidth:** A `111.8 KB` `#![no_std]` zero-alloc VM executes genuine multi-subgraph capability-safe control loops (`control_tick_v2`) in **`168.5 µs/tick`** (`@ 240 MHz`) with **zero heap allocation**, while shrinking OTA updates from full firmware images to **`242–393 B` signed/effect-checked deltas** (`~151.4 µs` validate+swap).
* **Honest Compute Tradeoff:** Pure tight 64-bit integer loops running XIP on 32-bit RISC-V bytecode (`sensor_filter`) incur expected interpreter dispatch overhead (`~1,120x` vs `-Os` C), reinforcing Manifesto §7's architecture: run high-frequency DSP primitives natively behind capability-typed Bedrock contracts while orchestrating policy, control laws, and hot-swappable glue safely in `BIRC`.

---

## Pillar 7 — Linear Byte-Buffer (`Buf`) Primitives -> Native LLVM 18 ELF

To benchmark the `v0.8a` linear `Buf` primops (`buf_new`, `buf_of_bytes`, `buf_len`, `buf_get`, `buf_set`, `buf_write`, `buf_read`, `buf_freeze`) lowered through `binaric compile` to standalone native ELF, [`benchmarks/run_buf_bench.py`](benchmarks/run_buf_bench.py) compiles two in-place byte-buffer transforms — ASCII upper-case (`upper`, via `buf_of_bytes` + `buf_get`/`buf_set` theta loop) and byte reversal (`reverse`, via `buf_new` + `bytes_at`/`buf_set` theta loop) — and asserts **5-way equivalence** (RVSDG interpreter == `BIRC` VM == LLVM 18 ELF == Rust 1.89 `-O` == Python 3.12) before timing 32 KiB input throughput. Because the CLI `DEFAULT_FUEL` is `10_000` and the theta loops cost ~9–10 primops/byte, the interpreter and `BIRC` CLI are cross-checked at a 256 B input while the native ELF (no fuel bound) runs the 32 KiB throughput case.

Reproduce locally:

```bash
cargo build --release
python3 benchmarks/run_buf_bench.py
```

Raw results: [`benchmarks/results/buf_native.json`](benchmarks/results/buf_native.json).

| Workload | `BIRC` (exec) | `BIRC` (source map) | Instrs / Regs | Native ELF | Stripped ELF | 32 KiB Native ELF (med / p95) | 32 KiB `BIRC` VM (med / p95) | 32 KiB Interp (med / p95) | `rustc -O` (med) | Python 3.12 (med) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `upper` (`a-z -> A-Z`) | **`356 B`** | `2,365 B` | `41` / `11` | `92,160 B` | **`80,984 B`** | **`2.411 ms`** / `2.623 ms` | `68.564 ms` / `83.085 ms` | `156.881 ms` / `180.861 ms` | `1.015 ms` | `18.411 ms` |
| `reverse` | **`291 B`** | `1,859 B` | `32` / `9` | `92,160 B` | **`80,984 B`** | **`2.484 ms`** / `3.165 ms` | `63.018 ms` / `75.836 ms` | `104.689 ms` / `113.821 ms` | `1.124 ms` | `17.652 ms` |

**What Pillar 7 Proved (refreshed 2026-12-26; Dec 15 baseline was `1.933–1.948 ms` native ELF / `64,216 B` stripped):**
* The `Buf` primops lower cleanly to native LLVM 18 ELF with bit-identical output across all five runtimes at both `256 B` and `32 KiB`. With `--fuel unlimited` via `.bnr` (added in the `2026-12-26` harness refresh), the Dec 24 buffer/copy fixes (`121b774` borrowed reads + `Arc`-shared payloads, `1616dda` in-place linear `Buf` moves) let the full 32 KiB byte-by-byte loops complete cleanly in **`63.0–68.6 ms` on the `BIRC` VM** and **`104.7–156.9 ms` on the RVSDG interpreter** instead of cloning 32 KiB per iteration.
* Native LLVM 18 ELF runs the 32 KiB transforms in **`2.411–2.484 ms`** median (**~2.2x–2.4x slower** than `rustc -O` at `1.015–1.124 ms`, **~7.1x–7.6x faster** than Python 3.12 at `17.65–18.41 ms`).
* Both workloads stay compact: `291–356 B` of `BIRC` exec bytecode (`9–11` registers, `32–41` instructions). The `80,984 B` stripped ELF (up from `64,216 B` on Dec 15) is dominated by the C99 capability-ledger/fast-path shim (`src/llvm_shim.c`, `4,575` lines). Small-input CLI cross-checks (`256 B`, default fuel `10_000`) complete in **`2.395–3.889 ms`**.

---

## Honest Takeaways & Next Roadmap (`v0.4+` / Post-POC)

1. **Where Binaric Wins Decisively Today (`v0.2`–`v0.4` + Embedded POC):**
   * **Cloud / Edge / Lambda Runtimes:** On the exact Lambdas authored live by LLMs, Binaric booted in **`1.396–1.810 ms`** (**21.2x–31.5x faster** than Python/Node) at **`3,584–3,712 KB` RSS** (**5.5x–15.6x smaller** than Python/Node) and **`780–1,314 B`** `BIRC` payloads. Standalone ELFs cold-start in **`0.538–0.670 ms`**.
   * **Microcontroller / Edge IoT (`#![no_std]` XIP `BIRC`):** The **`111.8 KB` Flash / `7.5 KB` SRAM** XIP VM (`riscv32imc` & `riscv32imac`) executes capability-checked control loops at **`168.5 µs/tick` (@ 240 MHz)**, validates and swaps `242–393 B` subgraphs at quiescent capability boundaries without losing linear tokens, and enforces capability policies at OTA load time (`3/3` adversarial images rejected).
   * **Fleet Tooling, CBOM & Effect Safety:** In the 12-Lambda `fast_tier` fleet refactor (**Trial E**), Binaric cut tool calls by **~30%–36%** (`14`–`15` vs `21` Node / `22` Python) with **`0` errors** on `v0.4`, while structurally rejecting **`25/25`** effect leaks (Pillar 2) and rejecting `public_01` `[io kv]` counter contamination via `EffectViolation` (Pillar 5) alongside `cloud audit --allow`/`--deny` CBOM gates.
   * **Zero-Error Graph Authoring on `fast_tier` (`v0.4`):** With `not`/`and`/`or`, `(if (then ...) (else ...))` auto-capture, `(call @name ...)`, and `<name>@prev`, stock fast models achieved **`100% PASS`** with **`0` IR/verification errors** across all 3 real Lambda tasks (`-23%` to `-37%` `OutTok`, `-35.1%` Trial D `WorkTok`).

2. **Remaining Gap & Post-POC Roadmap (`v0.5+`):**
   * **Zero-Shot Pre-Training Asymmetry:** Even after `v0.4` cut `fast_tier` output tokens by ~35%, stock weights still give Node.js/Python ~`15.4K–27.5K` `WorkTok` (vs Binaric `27.3K–43.5K`) and protect Node/Python on tiny `lite_tier` models because LLMs memorize `http.createServer` / `HTTPServer` from billions of training tokens. Binaric's own fast deterministic checker (`~1 ms`) makes generating a clean, synthetic verified graph/trace fine-tuning corpus straightforward.
   * **Next Milestones (`v0.5+`):** Binary Bedrock contracts + algebraic data/buffer primitives, synthetic verified `EditTrace` / `v0.4` fine-tuning corpus generator, hardware ESP32-S3/C3 Xtensa/RISC-V Wi-Fi/MQTT OTA transport integration, keep-alive/pooled HTTP worker mode, and DWARF native crash provenance.

### Baseline refresh (2026-12-15)

| Metric | `2026-12-11` (pre CPU-math) | `2026-12-15` (44 primops) |
| :--- | ---: | ---: |
| `flash_bytes` (`vm_size_probe`, rv32imc) | 65,577 | 114,529 |
| `static_sram_bytes` | 5,848 | 7,632 |
| `peak_stack_bytes` | 26,928 | 27,616 |
| `peak_regs` | 22 | 22 |
| `ctrl_1000_minstret` | 38,434,014 | 40,450,016 |
| `filter_minstret` | 9,893,928 | 10,108,664 |
| `pure_ota_minstret` | 33,730 | 36,340 |

The `2026-12-15` jump (`65,577 -> 114,529 B`) combines the `v0.9a`–`v0.14.1` cooperative async VM / channels / timers / watchers / `Buf` ops landed since `2026-12-11` together with the ten CPU-math primops (`div_s`/`rem_s`/`div_u`/`rem_u`/`lt_u`/`rotl`/`rotr`/`clz`/`ctz`/`popcnt`, wire codes 34–43) landing in `binaric-embed`: 64-bit `div`/`rem` pull in compiler-rt 64-bit software divide/modulo helpers (RV32IMC has only 32-bit hardware `div`/`divu`), and `clz`/`ctz`/`popcnt`/`rotl`/`rotr` lower to software bit-manipulation routines. `peak_regs` is unchanged at `22`; the earlier `25,942 -> 65,577` growth (2026-12-11) was the hardware contracts (v0.7b) + built-in 5x7 font, with register allocation (fb97241) halving `peak_regs` from `44`.

### Baseline refresh (2026-12-26, post-v0.24 / buffer-copy perf & full-stack)

Re-ran all four runtime suites sequentially at `e7ab0e8` after the Dec 24–25 buffer/copy, wide-calls, and `v0.21`–`v0.24` changes (`121b774` borrowed `bytes`/`str` reads + `Arc`-shared payloads, `1616dda` in-place linear `Buf` moves, `497b8ed` BIRC validation & structural SHA-256 type hashing, `64dbcd7` `wide-calls`, `e8abcb2` `v0.23` isolate host / shared `ImageCache`). Note that `rustc -O`, Python 3.12, and Node.js v22 were ~10–18% slower on this host run vs Dec 9/15 due to normal machine/OS variance, while `BIRC` bytecode payload sizes stayed byte-identical.

#### Pillar 7 (`buf_native.json`: Dec 15 -> Dec 26)

| Metric | Dec 15 | Dec 26 (`e7ab0e8`) | Delta |
| :--- | ---: | ---: | :--- |
| `upper` / `reverse` 32 KiB `binaric_elf` (med) | `1.948` / `1.933 ms` | `2.411` / `2.484 ms` | `+23.8%` / `+28.5%` |
| `upper` / `reverse` 32 KiB `rust_opt` (med) | `1.037` / `1.038 ms` | `1.015` / `1.124 ms` | `-2.1%` / `+8.3%` |
| `upper` / `reverse` 32 KiB `python_3_12` (med) | `16.220` / `14.924 ms` | `18.411` / `17.652 ms` | `+13.5%` / `+18.3%` |
| `upper` / `reverse` 32 KiB `binaric_birc` (med, `--fuel unlimited`) | — | **`68.564` / `63.018 ms`** | New (`p95`: `83.1` / `75.8 ms`) |
| `upper` / `reverse` 32 KiB `binaric_interp` (med, `--fuel unlimited`) | — | **`156.881` / `104.689 ms`** | New (`p95`: `180.9` / `113.8 ms`) |
| `upper` / `reverse` 256 B `birc_cli` / `interp_cli` (med) | `3.271–3.369` / `2.215–2.616 ms` | `3.810–3.889` / `2.395–2.965 ms` | `+8.1%` to `+16.5%` |
| `upper` / `reverse` stripped ELF | `64,216 B` | `80,984 B` | `+26.1%` (`92,160 B` unstripped) |

#### Pillar 1 (`systems.json`: Dec 9 `v0.2` -> Dec 26)

| Metric | Dec 9 (`v0.2`) | Dec 26 (`e7ab0e8`) | Delta |
| :--- | ---: | ---: | :--- |
| `binaric` release CLI binary | `2,063,096 B` | `17,219,008 B` | **`8.35x`** (full crypto/UI/pkg stack) |
| `hello_loop` stripped ELF (`BIRC` exec) | `14,568 B` (`292 B`) | `80,984 B` (`292 B`) | **`5.56x`** (`BIRC` unchanged) |
| `hello_loop(3)` cold start: ELF / `BIRC` CLI | `0.538` / `1.002 ms` | `0.923` / `3.578 ms` | `1.72x` / `3.57x` (vs `15.81 ms` Py / `24.85 ms` Node) |
| `handle_request("hits")` cold start: ELF / `BIRC` CLI | `0.605` / `1.056 ms` | `0.926` / `3.901 ms` | `1.53x` / `3.69x` (vs `15.55 ms` Py / `25.23 ms` Node) |
| `lcg_mix(10M)` ELF / `rustc -O` | `3.477` / `3.603 ms` | `4.293` / `3.876 ms` | `+23.5%` / `+7.6%` (vs `68.76 ms` Node / `1,057 ms` Py) |
| `binaric check` / `bytecode` (`hello_loop`) | `1.053` / `1.021 ms` | `1.600` / `1.630 ms` | `1.52x` / `1.60x` (still `11x–19x` faster than Node/Py) |
| `binaric compile` (`hello_loop`) | `99.183 ms` | **`864.461 ms`** | **`8.72x`** (`llvm_shim.c` grew to `4,575` lines) |
| Peak RSS (`hello_loop 3`): ELF / `BIRC` CLI | `1,408` / `3,200 KB` | `2,048` / `8,448 KB` | `1.45x` / `2.64x` (vs `10,732 KB` Py / `45,672 KB` Node) |

#### Pillar 4 (`lambda.json`: Dec 9 `v0.3` -> Dec 26)

| Metric | Dec 9 (`v0.3`) | Dec 26 (`e7ab0e8`) | Delta |
| :--- | ---: | ---: | :--- |
| HTTP cold-boot: `birc` / `interp` | `1.635` / `1.813 ms` | `5.210` / `3.205 ms` | `3.19x` / `1.77x` (vs `40.96 ms` Py / `46.37 ms` Node) |
| Warm HTTP/1.1: `birc` / `interp` (med, `req/s`) | `0.128 ms` (`7,586.5`) / `0.118 ms` (`8,471.2`) | `0.133 ms` (`7,219.0`) / `0.127 ms` (`7,445.4`) | `+3.9%` / `+7.6%` (vs `0.213 ms` Py / `0.291 ms` Node) |
| In-process `X-Binaric-Exec-Us`: `birc` / `interp` | `5.0` / `5.0 µs` (med) | `11.0` / `9.0 µs` (med) | `p95`: `43` / `26 µs` (still dominated by TCP loopback) |
| Single-shot `/hit` ELF cold start | `0.670 ms` | `0.982 ms` | `+46.6%` (vs `16.38 ms` Py / `22.84 ms` Node) |
| Live server peak RSS: `birc` / `interp` | `3,712` / `3,840 KB` | `8,444` / `8,180 KB` | `2.27x` / `2.13x` (vs `20,460 KB` Py / `55,856 KB` Node) |
| `api_handler` stripped ELF (`BIRC` exec) | `14,608 B` (`1,018 B`) | `85,080 B` (`1,018 B`) | **`5.82x`** (`BIRC` unchanged) |

#### Pillar 6 (`embed.json`: Dec 15 -> Dec 26)

| Metric | Dec 15 (44 primops) | Dec 26 (`e7ab0e8`) | Delta |
| :--- | ---: | ---: | :--- |
| `vm_size_probe` Flash (`rv32imc`) | `114,529 B` | `127,960 B` | `+11.7%` (`.data` static SRAM unchanged at `7,632 B`) |
| `rv32-qemu` Flash / peak stack | `124,695 B` / `27,616 B` | `138,981 B` / **`41,620 B`** | Flash `+11.5%`, stack **`+50.7%`** (`memory.x` bumped `32K -> 64K`) |
| `ctrl_tick_v2` `minstret/tick` (ratio vs C) | `40,450.0` (`39.81x`) | **`35,372.0` (`34.81x`)** | **`-12.6%` faster** (`147.4 µs` @ 240 MHz) |
| `sensor_filter` `minstret` (ratio vs C) | `10,108,664` (`1,119.7x`) | **`9,658,511` (`1,069.8x`)** | **`-4.5%` faster** (`40.24 ms` @ 240 MHz) |
| `pure_ota` validate+swap `minstret` | `36,340` (`151.4 µs`) | `94,792` (`395.0 µs`) | **`2.61x`** (structural SHA-256 hashing in `497b8ed`) |
| `stateful_ota` midframe+swap `minstret` | `103,256` (`430.2 µs`) | `261,269` (`1,088.6 µs`) | **`2.53x`** (structural SHA-256 hashing in `497b8ed`) |

**Honest takeaway on `2026-12-26`:**
* **Big real win on guest execution:** The Dec 24 buffer/copy fixes (`121b774` + `1616dda`) unlocked 32 KiB `Buf`/`Bytes` loops on the `BIRC` VM (`63–69 ms`) and interpreter (`105–157 ms`) without O(N²) cloning, and `binaric-embed` actually got **12.6% faster** on `control_tick_v2` (`40.4K -> 35.4K` insns/tick) and **4.5% faster** on `sensor_filter`.
* **Full-stack CLI & shim bloat:** Growth in `target/release/binaric` (`2.06 MB -> 17.22 MB`, adding crypto/UI/pkg) and `src/llvm_shim.c` (`4,575` lines) inflated CLI cold starts (`1.0 -> 3.6–3.9 ms`, RSS `3.2 -> 8.4 MB`), `binaric compile` (`99 -> 864 ms`), and stripped ELFs (`14.6 -> 81–85 KB`) — still far ahead of Python/Node on boot and RSS, but clear headroom if we split lean runtime/shim profiles later.
* **RV32 stack finding (`497b8ed`):** Adding ~1.1 KB of SHA-256 structural hash arrays directly inside `XipImage` pushed `rust_main` (`24,336 B`) + `install_initial` (`6,336 B`) + `XipImage::validate` (`6,592 B`) = `37,264 B` past `firmware/rv32-qemu/memory.x`'s original `32K` stack, overwriting `.data` (`PURE_OTA_CELL`) and failing `install duty_v1`. Bumping `memory.x` to `64K` unblocked measurement (`41,620 B` peak stack); real ESP32 boards should shrink/borrow `XipImage`'s hash scratch space out of the stack frame before shipping.
