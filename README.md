# Project Binaric

> **Stop shoving graphs into text just so AI and compilers can parse them back into graphs.**

[![Status: v0.1 Vertical Slice](https://img.shields.io/badge/status-v0.1%20working%20vertical%20slice-brightgreen)](#quickstart)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)

Human programming languages serialize rich multi-dimensional program structure into 1D text—forcing compilers and AI models alike to waste cycles rediscovering scope, dataflow, and side effects.

**Binaric** flips the stack: the **typed, hierarchical program graph itself is the canonical source of truth**, built from day one for **verified structural edits**, **explicit linear capabilities**, and **content-addressed identity**—with clean typed S-expression projections when humans (or today's LLMs) want to read or diff it.

---

## Why Binaric?

* **Structured RVSDG Graphs, Not Spaghetti Text:** Programs are **Regionalized Value State Dependence Graphs** (`gamma` branches, `theta` post-tested loops). Every region interior is a strict DAG with positional boundaries—zero back-edge hacks, O(1) region-scoping, and clean lowering to interpreters or LLVM/MLIR.
* **Linear Capabilities (`Cap<Stdout>`):** Pure by default. Side effects require threading explicit linear capability tokens through RVSDG state edges. Use-after-move and dropped capabilities are structurally rejected—not caught at 3am in prod.
* **Hole-Aware Masked Editing (`0%` Invalid States):** Inspired by Hazel, models edit graphs sequentially through atomic ops (`AddNode`, `Wire`, `SpliceHole`, `CaptureOuter`, `DeleteNode`, `Rollback`, `Commit`) over explicit **typed holes** and live `legal_sources` / `legal_ops` masks.
* **Deterministic Content-Addressed Identity:** Committed subgraphs pass through `DCE -> intra-region CSE -> port-ordered Kahn's sort` before hashing to a 32-byte **BLAKE3** digest. Permute independent nodes or insert dead code and you get the exact same canonical bytes and hash.

---

## Quickstart

Requires Rust (`1.89+` tested).

```bash
# Synthesize hello_loop from a single typed Hole via masked Editor ops,
# print its canonical S-expression + BLAKE3 hash, and execute n=0 and n=3:
cargo run -- demo

# Run the full suite (33 unit tests + 6 end-to-end acceptance tests):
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

### CLI Commands

| Command | What it does |
| :--- | :--- |
| `binaric demo` | Builds `hello_loop` solely via masked `Editor` ops, prints canonical S-expr + BLAKE3 digest, runs `n=0` and `n=3`. |
| `binaric check <file.sexpr>` | Parses a typed S-expression, enforces `⊢_commit`, canonicalizes, and prints S-expr + BLAKE3 hash. |
| `binaric run <file.sexpr> <n>` | Parses, commits, and executes on the direct RVSDG interpreter (fuel-bounded). |
| `binaric replay <trace.json> [n]` | Replays a serialized JSON `EditTrace` deterministically and optionally executes the committed program. |
| `binaric step` | Interactive JSON-line stepping loop emitting S-expr, open holes, open linear obligations, and `legal_sources`/`legal_ops` after every edit—ready to drop straight into an LLM tool-call loop. |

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
* [`src/ir.rs`](src/ir.rs) — RVSDG IR, types, `EffectMask`, `NodeBlueprint`, and region locality primitives
* [`src/check.rs`](src/check.rs) — `check_edit` and `check_commit` verifiers
* [`src/hash.rs`](src/hash.rs) — Intra-region DCE, fixed-point CSE, port-ordered Kahn's sort, and BLAKE3 hashing
* [`src/edit.rs`](src/edit.rs) — Hole-aware `Editor`, undo trail, live masks, and `EditTrace` replay
* [`src/interp.rs`](src/interp.rs) — Direct region-walking interpreter with minted capability tokens and fuel bounds
* [`src/sexpr.rs`](src/sexpr.rs) — Round-tripping typed S-expression printer and parser
* [`src/main.rs`](src/main.rs) — CLI (`demo`, `check`, `run`, `replay`, `step`)
* [`tests/acceptance.rs`](tests/acceptance.rs) — v0.1 acceptance suite

---

## Roadmap

* **Phase 1 — Verifiable Core (`v0.1`, done):** RVSDG core IR, `⊢_edit` / `⊢_commit`, masked hole-aware editor, deterministic BLAKE3 hashing, direct interpreter, round-tripping typed S-expressions, and interactive `step` harness.
* **Phase 2 — Storage, Tooling & Native Compilation (`v0.2`):** Canonical binary serialization, Unison-style unhashed name manifests for selective propagation and clean Git merges, LLVM/MLIR lowering with binary-to-node provenance source maps, and LLM graph-vs-text edit benchmarks.
* **Phase 3 — Edge Runtime & Native AI (`v0.3+`):** Scheduled microcontroller bytecode (ESP32 XIP + capability-safe OTA hot-swaps), attested compliance/CBOM queries, and native hierarchical graph models trained on verified edit traces.

---

## License

Dual-licensed under either of:

* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
* MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
