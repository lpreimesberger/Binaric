# Project Binaric — `v0.2` Baseline Benchmarks

Empirical baseline evaluating **Project Binaric (`v0.2`)** against **Python 3.12**, **Node.js v22**, and **Rust 1.89 (`rustc -O`)** across three pillars:

1. **Systems & Cloud-Function Runtime Performance** (`benchmarks/run_systems_bench.py`)
2. **Multi-Caller Cloud Refactor & Effect-Leak Scaling** (`benchmarks/run_refactor_scaling.py`)
3. **Live Controlled LLM Coding Trials** (`benchmarks/setup_llm_sandboxes.py` + `benchmarks/parse_transcripts.py`)

Raw JSON datasets live in [`benchmarks/results/systems.json`](benchmarks/results/systems.json), [`benchmarks/results/scaling.json`](benchmarks/results/scaling.json), and [`benchmarks/results/llm_trials.json`](benchmarks/results/llm_trials.json).

---

## Executive Summary (The Honest Bottom Line)

| Dimension | Binaric `v0.2` Result | Comparison / Context |
| :--- | :--- | :--- |
| **FaaS Cold Start (`hello_loop 3` / `handle_request hits`)** | **`0.538 ms`** / **`0.605 ms`** (LLVM 18 ELF) | **22.7x–26.2x faster** than Python 3.12 (`14.12 ms` / `13.71 ms`); **36.7x–41.3x faster** than Node.js v22 (`22.22 ms`); edges `rustc -O` (`0.659 ms` / `0.745 ms`). |
| **Native Compute (`lcg_mix(10M)`)** | **`3.477 ms`** (LLVM 18 ELF) | Parity with `rustc -O` (`3.603 ms`); **18.8x faster** than Node v22 (`65.43 ms`); **285.7x faster** than Python 3.12 (`993.49 ms`). |
| **AI Inner-Loop Check (`hello_loop`)** | **`1.053 ms`** (`binaric check`) | **15.2x faster** than `node --check` (`16.06 ms`); **24.7x faster** than `py_compile` (`26.02 ms`); **168.7x faster** than `rustc -O` (`177.65 ms`). |
| **Deployable Payload & RSS** | **`213–292 B`** `BIRC` / **`14.6–16.8 KB`** ELF / **`1,408 KB` RSS** | Stripped ELF is **25.4x smaller** than stripped `rustc -O` (`369.4 KB`); RSS is **7.6x lower** than Python (`10.7 MB`) and **32.6x lower** than Node (`46.0 MB`). |
| **`N = 50` Cloud Refactor & Effect Isolation** | **`O(1)` helper (`200 B` / `~50 tok`)**, **`25/25` pure leaks rejected** | **47.5x–63.2x smaller** audit surface than Python (`2,375 tok`) / Rust (`3,159 tok`); both `rustc -O` and Python exited `0` with silent IO leaks. |
| **Live Fast-Tier LLM Trials (`10 / 10 PASS`)** | **`0` rejections** in graph sessions; **`8` tool calls** in 10-handler store refactor | Already **43%–60% fewer tool calls** than Rust (`14`) and Python (`20`) in multi-handler refactoring, while greenfield single-op JSON CLI verbosity (`33.1K–35.6K` work tokens vs Python `9.9K` / Rust `10.9K`) establishes a clear `v0.3` batching target. |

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

*Honesty note on `sum_to_n(1_000_000)`: Inspecting `clang -O2 -S -emit-llvm` output (`binaric_llvm_scev_folded_o1: true`) confirmed LLVM ScalarEvolution (SCEV) folded Binaric's RVSDG `theta` loop—just like `rustc -O`'s `while` loop—into closed-form `O(1)` arithmetic (`mul i65` + `lshr i65`), so both reflect process spawn floor rather than 1M iterations. To measure true tight-loop codegen, **`lcg_mix(10_000_000)`** runs a data-dependent 31-bit linear congruential state transition `x = (x * 1664525 + 1013904223) & 2147483647` starting from `123456789` (remaining within IEEE-754 safe integers so JS avoids BigInt).*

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

## Honest Takeaways & `v0.3` Optimization Roadmap

1. **Where Binaric Already Wins Decisively (`v0.2`):**
   * **Cloud / Edge Runtimes:** `0.54–0.61 ms` native cold starts, `1.4 MB` RSS, `213–292 B` `BIRC` payloads, `3.48 ms` native compute parity with `rustc -O`, and `1.05 ms` static verification.
   * **Safety & Scaling:** Static capability linearity + bottom-up `EffectMask` enforcement caught **25/25** pure effect leaks where both `rustc -O` and Python silently shipped buggy side effects, while refactoring `50` callers took `83.7 ms` and `O(1)` helper edit tokens.
   * **First-Try Graph Synthesis:** A zero-shot fast-tier model achieved **100% (`10/10`) pass rate** and **`0` edit rejections** in both `binaric_session` tasks from a <700-token cheat sheet.

2. **What Pillar 3 Exposed (`v0.3` Cost & Ergonomic Targets):**
   * **Single-op CLI JSON verbosity (`3.6x` WorkTok gap in Trial A):** Building `sum_to_n` one JSON `EditOp` per shell command cost `19` invocations across `10` turns (`5,840` `OutTok`). Adding **`binaric session apply-batch`** (and a compact line-oriented edit syntax) would collapse Trial A from `10` turns to `2–3` turns.
   * **Snapshot echo bloat (`DeltaIn`):** Every `session apply` currently returns the full JSON snapshot + all `legal_sources` for every open hole. Adding `--compact` / diff-only snapshots will cut multi-turn `DeltaIn` dramatically.
   * **Multi-caller store propagation CLI:** Adding batch wildcard propagation (`binaric store propagate "handler_*" ...` + `dry-run --report`) removes shell `for`-loops completely in `N >= 10` cloud refactors.
