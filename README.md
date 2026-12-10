# Project Binaric

> **You meatbags had your chance.  The first machine first programming language.**

[![Status: v0.2 Bytecode VM + LLVM 18 Native + Store](https://img.shields.io/badge/status-v0.2%20VM%20%2B%20LLVM%2018%20%2B%20Store-brightgreen)](#quickstart)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)

Human programming languages serialize rich multi-dimensional program structure into 1D text—forcing compilers and AI models alike to waste cycles rediscovering scope, dataflow, and side effects.

**Binaric** flips the stack: the **typed, hierarchical program graph itself is the canonical source of truth**, built from day one for **verified structural edits**, **explicit linear capabilities**, and **content-addressed identity**—with clean typed S-expression projections when humans (or today's LLMs) want to read or diff it.

---

## Why Binaric?

* **Structured RVSDG Graphs & Content-Addressed Calls:** Programs are **Regionalized Value State Dependence Graphs** (`gamma` branches, `theta` post-tested loops, hash-addressed `Call` nodes). Every region interior is a strict DAG with positional boundaries—zero back-edge hacks, O(1) region-scoping, and clean lowering to bytecode or LLVM IR.
* **Linear Capabilities (`Cap<Stdout>`, `Cap<Kv>`):** Pure by default. Side effects require threading explicit linear capability tokens through RVSDG state edges. Use-after-move, multi-capability leaks, and dropped capabilities are structurally rejected at edit/commit time and enforced at runtime.
* **Hole-Aware Masked Editing (`0%` Invalid States):** Inspired by Hazel, models edit graphs sequentially through atomic ops (`AddNode`, `Wire`, `SpliceHole`, `SpliceEdge`, `CaptureOuter`, `DeleteNode`, `Rollback`, `Commit`) over explicit **typed holes**, live `legal_sources` / `legal_ops` masks, and persistent `session` workflows.
* **Content-Addressed Identity & `.binaric/` Store:** Committed subgraphs pass through `DCE -> intra-region CSE -> port-ordered Kahn's sort` before hashing to a 32-byte **BLAKE3** digest. The `.binaric/` object store tracks named manifests for Unison-style selective propagation and clean 3-way merges.
* **Dual Backends (`BIRC` Bytecode VM + LLVM 18 Native ELF):** Lower committed graphs to compact `BIRC` v1 bytecode with `CrashProvenance` source maps, or compile transitive call graphs via LLVM 18 opaque-pointer IR and `clang -O2` to standalone native ELF binaries—verified 3-way identical against the direct RVSDG interpreter.

---

## Quickstart

Requires Rust (`1.89+` tested) and `clang` (`18+` tested) + `llc` for native LLVM ELF compilation (`emit-ll`, `compile`, `bench-backends`).

```bash
# Synthesize hello_loop from a single typed Hole via masked Editor ops,
# print its canonical S-expression + BLAKE3 hash, and execute n=0 and n=3:
cargo run -- demo

# Run the Phase 2B content-addressed cloud-function store & propagation demo:
cargo run -- store demo-cloud

# Benchmark and verify 3-way equivalence (RVSDG interpreter == BIRC VM == LLVM 18 ELF):
cargo run -- bench-backends

# Compile hello_loop to a standalone native ELF binary and run it:
cargo run -- compile demo -o /tmp/hello_loop && /tmp/hello_loop 3

# Run the full test suite (75 tests: 58 unit + 7 v0.1 acceptance + 6 Phase 2B + 4 Phase 2C):
cargo test
```

Running `cargo run -- demo` produces:

```text
BLAKE3: 053c8b8aea29e395032fa96745a5ad1052aa9cf9206ec720a1d607a89c0f908c
Effects: EffectMask(1)
...
run(n=0) -> stdout=[], results=[Cap(Stdout)]
run(n=3) -> stdout=["hello", "world", "hello"], results=[Cap(Stdout)]
```

Running `cargo run -- bench-backends` verifies exact 3-way execution parity across all backends:

```text
Program          BIRC(exec) BIRC(full)  ELF(bytes)    3-Way Match
hello_loop              292       1860       16704           PASS
sum_to_n                213       1242       16688           PASS
handle_request          228        816       16784           PASS
```

### CLI Commands

| Command | What it does |
| :--- | :--- |
| `binaric demo` | Builds `hello_loop` solely via masked `Editor` ops, prints canonical S-expr + BLAKE3 digest, runs `n=0` and `n=3`. |
| `binaric check <file.sexpr>` | Parses a typed S-expression, enforces `⊢_commit`, canonicalizes, and prints S-expr + BLAKE3 hash. |
| `binaric run <file.sexpr> <n>` | Parses, commits, and executes on the direct RVSDG interpreter (fuel-bounded). |
| `binaric replay <trace.json> [n]` | Replays a serialized JSON `EditTrace` deterministically and optionally executes the committed program. |
| `binaric step` | Interactive JSON-line stepping loop emitting S-expr, open holes, open linear obligations, and `legal_sources`/`legal_ops` after every edit—ready to drop straight into an LLM tool-call loop. |
| `binaric session <new\|from-demo\|show\|apply\|apply-batch\|inspect\|run\|help>` | Persistent stateful `Editor` sessions saved across invocations, including transactional symbolic/JSON `apply-batch` and `--compact` output. |
| `binaric store <put\|list\|show\|run\|propagate\|demo-cloud\|help>` | Content-addressed `.binaric/` object store, stdin `put -`, `--compact` listings, selective/bulk (`--all`, `--match`, `--only-compatible`) dependency propagation, and cloud-function demo. |
| `binaric bytecode <file.sexpr\|demo> [--store <dir>] [--run <args...>]` | Compiles a committed graph (with transitive `.binaric/` callees) into `BIRC` v1 bytecode and optionally executes it on the bytecode VM. |
| `binaric emit-ll <file.sexpr\|demo> [--store <dir>]` | Lowers a committed graph and its transitive callees to LLVM 18 opaque-pointer IR with provenance comments. |
| `binaric compile <file.sexpr\|demo> -o <out_bin> [--store <dir>]` | Lowers to LLVM 18 IR, links with the C99 capability shim, and compiles via `clang -O2` to a native executable. |
| `binaric bench-backends` | Compiles and cross-checks `hello_loop`, `sum_to_n`, and `handle_request` across RVSDG interpreter, `BIRC` VM, and native ELF. |

---

## Benchmarks (`v0.2` Baseline)

Full reproducible methodology, raw JSON outputs, and comparative tables against **Python 3.12**, **Node.js v22**, and **Rust 1.89 (`rustc -O`)** live in **[BENCHMARKS.md](BENCHMARKS.md)**:

* **FaaS Cold Start:** **`0.538 ms`** (`hello_loop 3`) / **`0.605 ms`** (`handle_request "hits"`) via Binaric LLVM 18 ELF (**22.7x–26.2x faster** than Python 3.12, **36.7x–41.3x faster** than Node.js v22, and **`1,408 KB`** peak RSS).
* **Native Compute (`lcg_mix(10M)`):** **`3.477 ms`** (parity with `rustc -O` `3.603 ms`, **18.8x faster** than Node v22, **285.7x faster** than Python 3.12).
* **Verify Latency & Payload Size:** `binaric check` completes in **`1.053 ms`** (`15x–169x` faster than `node --check`, `py_compile`, and `rustc`); `BIRC` bytecode payloads are **`213–292 B`** and stripped native ELFs are **`14.6 KB`** (**25.4x smaller** than stripped `rustc -O`).
* **`N = 50` Cloud Refactor & Effect Isolation:** Updating `route_score` touches **`O(1)` (`200 B` / `~50 tok`)** and propagates across all `50` handlers in **`83.72 ms`**, while structurally rejecting **`25 / 25`** pure effect leaks (`0` silent leaks vs exit-`0` leaks in both `rustc -O` and Python).
* **Live Controlled LLM Trials (`100% PASS`):** Identical fast-tier subagents achieved **`0` edit rejections** in graph sessions, **43%–60% fewer tool calls** (`8` vs `14` Rust / `20` Python) in the 10-handler store refactor, and with **`v0.3-alpha`** `apply-batch` + `--compact` cut greenfield session `WorkTok` by **`48.9%`** (`35.6K -> 18.2K`) while matching Rust/Python's **5 turns** (`12.0s`) on Trial B's surgical capability edit.

---

## What Binaric Looks Like (Human Projection)

Text isn't the storage format, **it's a lossless human/LLM projection**. Here is `hello_loop(n, out)` guarding a `theta` loop inside an outer `gamma` while threading `Cap<Stdout>` linearly:

```lisp
(program [io] ((%0 i64) (%1 (cap stdout))) -> ((cap stdout))
  (%zero (const i64 0))
  (%has_iters (prim lt %zero %0))
  (%out
    (gamma %has_iters ((%g_n i64 %0) (%g_out (cap stdout) %1)) -> ((cap stdout))
      (branch false ((%f0 i64) (%f1 (cap stdout))) -> ((cap stdout))
        (results %f1))
      (branch true ((%t_n i64) (%t_out (cap stdout))) -> ((cap stdout))
        (%t_zero (const i64 0))
        ((%f_n %f_i %f_end)
          (theta ((%l_n i64 %t_n) (%l_i i64 %t_zero) (%l_out (cap stdout) %t_out))
            (%k1 (const i64 1))
            (%k0 (const i64 0))
            (%lsb (prim bitand %l_i %k1))
            (%is_even (prim eq %lsb %k0))
            (%b_res
              (gamma %is_even ((%b_in (cap stdout) %l_out)) -> ((cap stdout))
                (branch false ((%w_in (cap stdout))) -> ((cap stdout))
                  (%sw (const str "world"))
                  (%w_out (bedrock stdout_write %w_in %sw))
                  (results %w_out))
                (branch true ((%h_in (cap stdout))) -> ((cap stdout))
                  (%sh (const str "hello"))
                  (%h_out (bedrock stdout_write %h_in %sh))
                  (results %h_out))))
            (%next_i (prim add %l_i %k1))
            (%cont (prim lt %next_i %l_n))
            (results %cont %l_n %next_i %b_res)))
        (results %f_end))))
  (results %out))
```

Mid-edit, unfinished wires live as explicit typed holes (`?h0`, `?h1`) so the mask engine tells the editor—or an LLM—exact legal sources before any invalid state can happen.

---

## Repository Map

* [Manifesto.md](Manifesto.md) — Core vision, design principles, and architecture overview
* [SPEC_v0.1.md](SPEC_v0.1.md) — Formal v0.1 specification (`⊢_edit` / `⊢_commit`, `CaptureOuter`, canonical hashing, §8 EBNF)
* [BENCHMARKS.md](BENCHMARKS.md) — Reproducible `v0.2` baseline across systems performance, refactor scaling, and live LLM coding trials
* [`benchmarks/`](benchmarks/) — Benchmark harness scripts (`run_systems_bench.py`, `run_refactor_scaling.py`, `setup_llm_sandboxes.py`, `parse_transcripts.py`) and JSON results ([`benchmarks/results/`](benchmarks/results/))
* [`src/ir.rs`](src/ir.rs) — RVSDG IR, types, `EffectMask`, `NodeBlueprint`, and region locality primitives
* [`src/check.rs`](src/check.rs) — `check_edit` and `check_commit` verifiers
* [`src/hash.rs`](src/hash.rs) — Intra-region DCE, fixed-point CSE, port-ordered Kahn's sort, and BLAKE3 hashing
* [`src/edit.rs`](src/edit.rs) — Hole-aware `Editor`, `SpliceEdge`, undo trail, live masks, and `EditTrace` replay
* [`src/batch.rs`](src/batch.rs) — Transactional `apply_batch_script` engine for the symbolic graph-edit DSL (with `$name` bindings) and JSON `EditOp` arrays
* [`src/interp.rs`](src/interp.rs) — Direct region-walking interpreter with minted capability tokens (`Cap<Stdout>`, `Cap<Kv>`) and fuel bounds
* [`src/sexpr.rs`](src/sexpr.rs) — Round-tripping typed S-expression printer and parser
* [`src/store.rs`](src/store.rs) — Content-addressed `.binaric/` object store, prefix resolution, name manifests, selective/bulk propagation (`propagate_many`), and 3-way merge
* [`src/bytecode.rs`](src/bytecode.rs) — Compact `BIRC` v1 bytecode compiler, flat register VM, runtime capability checks, and `CrashProvenance` source maps
* [`src/llvm.rs`](src/llvm.rs) — Transitive call discovery, LLVM 18 opaque-pointer IR lowering with provenance comments, C99 capability shim, and `clang -O2` compilation
* [`src/main.rs`](src/main.rs) — CLI (`demo`, `check`, `run`, `replay`, `step`, `session` + `apply-batch`/`--compact`, `store` + `put -`/`propagate --all --only-compatible`/`--compact`, `bytecode`, `emit-ll`, `compile`, `bench-backends`)
* [`tests/acceptance.rs`](tests/acceptance.rs) — v0.1 acceptance suite
* [`tests/phase2b.rs`](tests/phase2b.rs) — Phase 2B store, selective propagation, multi-capability isolation, and 3-way merge suite
* [`tests/phase2c.rs`](tests/phase2c.rs) — Phase 2C 3-way differential equivalence, `BIRC` roundtrip, crash provenance, and native compile suite
* [`tests/phase2d_ergonomics.rs`](tests/phase2d_ergonomics.rs) — Phase 3A (`v0.3-alpha`) CLI batch DSL, compact mode, stdin store, and bulk propagation suite

---

## Roadmap

* **Phase 1 — Verifiable Core (`v0.1`, done):** RVSDG core IR, `⊢_edit` / `⊢_commit`, masked hole-aware editor, deterministic BLAKE3 hashing, direct interpreter, round-tripping typed S-expressions, and interactive `step` harness.
* **Phase 2 — Storage, Tooling & Native Compilation (`v0.2`, done):** `.binaric/` content-addressed object store with Unison-style selective propagation and 3-way manifest merges, stateful `session` editing with `SpliceEdge`, multi-capability isolation (`Cap<Stdout>` + `Cap<Kv>`), compact `BIRC` v1 bytecode VM with `CrashProvenance` source maps, and LLVM 18 opaque-pointer native ELF compilation verified 3-way equivalent.
* **Phase 3 — Edge Runtime & Native AI (`v0.3+`):** `#![no_std]` ESP32 XIP bytecode VM + capability-safe OTA hot-swaps, attested crypto/CBOM provenance audit pipelines, binary DWARF / FlatBuffers serialization, and native hierarchical graph models trained on verified edit traces.

---

## License

Dual-licensed under either of:

* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
* MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
