# Project Binaric — v0.1 Core Specification

**Goal:** Build the smallest verifiable Rust vertical slice proving RVSDG graph execution, linear capability conservation, Hazel-style hole-aware masked editing, canonical BLAKE3 identity, and round-tripping typed S-expressions on a "Hello World+" benchmark (`hello_loop`).

**Explicit v0.1 Non-Goals:** LLVM/MLIR lowering, FlatBuffers binary layout, GPU logit-mask kernels, custom graph transformers, `Fn` / nested lambdas / `Apply`, `Div` / `MAY_TRAP`, `CRYPTO` / `MEMORY` flags, `Named(String)` resources, `phi` mutual recursion, and floating-point literals (all deferred to v0.2+).

---

## 1. Type & Capability System

* **Unrestricted (Copy) Types:**
  * `I64` — 64-bit signed integer
  * `Bool` — boolean
  * `Str` — UTF-8 string value
* **Linear Capability Types:**
  * `Cap<R>` where `R: ResourceId` is a nominal resource identifier. In v0.1, `ResourceId = Stdout` only. Linear values cannot be duplicated or silently dropped.
* **Capability Unforgeability & Conservation:**
  * No non-`Hole` node may mint or destroy a `Cap<R>`. Runtime capability tokens are minted exclusively by `HostEnv` at program entry (`HostEnv::call` / `exec`) and validated on return.
  * Every non-`Hole` node and Bedrock contract (asserted at startup) satisfies **signature conservation**: the multiset of linear `Cap<R>` inputs equals the multiset of linear `Cap<R>` outputs.
  * By exact linearity and signature conservation, a committed root `Program`'s linear results necessarily equal its linear arguments (same resources, same counts).
* **Derived Coarse Effect Mask (`EffectMask: u64`):**
  * v0.1 flags: `PURE = 0`, `IO = 1 << 0`.
  * Computed bottom-up as the monotone bitwise OR over all nodes directly in a region (with `Gamma` and `Theta` folding their child regions into their own node effect): `eff(R) = ⋃_{v ∈ R} eff(v)`.
  * Checked at the root `Program` boundary: `(eff(body) & !declared_effects) == 0`.

---

## 2. RVSDG Program & Port Model

A `Program` *is* the root abstraction (`declared_effects`, `body: RegionId`, `regions`, `nodes`), where `body.args` and `body.results` define the program signature. Each `Region` owns:
* Ordered `args: Vec<Type>` (region entry sources)
* Ordered `results: Vec<Type>` (region exit sinks)
* Direct child `nodes` and explicit `result_srcs: Vec<SrcPort>`

Ports and edges are explicitly addressed:
* `SrcPort = RegionArg(RegionId, u16) | NodeOut(NodeId, u16)`
* `DstPort = NodeIn(NodeId, u16) | RegionResult(RegionId, u16)`
* `Edge = (src: SrcPort, dst: DstPort)`

Every `DstPort` has in-degree `== 1` by representation (`Node.inputs` and `Region.result_srcs`).

**Positional Boundaries & Strict Region Locality:**
* Every edge satisfies `region(src) == region(dst)`. Values never cross region boundaries as edges.
* `Gamma` and `Theta` boundaries are **positional**:
  * For `Gamma`: `in[0]` is the `Bool` predicate on the parent side; `in[1 + i]` maps positionally to `branches[*].args[i]`; `branches[*].results[j]` maps positionally to `out[j]`.
  * For `Theta`: `in[i]` maps positionally to `body.args[i]`; `body.results[0]` is the `Bool` continue predicate; `body.results[1 + i]` loops back to `body.args[i]` and exits to `out[i]`.
* Because boundaries are positional rather than cross-region edges, scope checking is O(1), loop feedback does not introduce cycles into the region DAG, and linearity checking stays strictly compositional per region.

---

## 3. Minimal v0.1 Node Inventory

| Node Kind | Inputs -> Outputs | Effect | Region / Semantics |
| :--- | :--- | :--- | :--- |
| `Const(Lit)` | `() -> (T)` | `PURE` | `Lit` is `I64`, `Bool`, or `Str`. |
| `PrimOp(Add \| Sub \| Mul \| BitAnd)` | `(I64, I64) -> (I64)` | `PURE` | Wrapping 64-bit integer / bitwise arithmetic. |
| `PrimOp(Eq \| Lt)` | `(I64, I64) -> (Bool)` | `PURE` | Signed integer comparison. |
| `BedrockCall(StdoutWrite)` | `(Cap<Stdout>, Str) -> (Cap<Stdout>)` | `IO` | Host primitive writing a line to stdout while moving `Cap<Stdout>`. |
| `Gamma { branches: [RegionId; 2] }` | `(Bool, T_1..T_m) -> (U_1..U_k)` | `eff(branches[0]) \| eff(branches[1])` | `in[0]` selects branch (`0` = `false`, `1` = `true`). Both branches have `args = [T_1..T_m]` and `results = [U_1..U_k]`. |
| `Theta { body: RegionId }` | `(T_0..T_{m-1}) -> (T_0..T_{m-1})` | `eff(body)` | Post-tested loop. `body.args = [T_0..T_{m-1}]`; `body.results = [Bool, T_0..T_{m-1}]` (`result[0]` = continue bit). |
| `Par { branches: Vec<RegionId>, branch_inputs, branch_outputs }` (v0.9a) | `(concat branch_inputs) -> (concat branch_outputs)` | `⋃ eff(branches[i])` | Structured fork-join: 1..=64 branches, unordered, may run at the same time. Branch `i` has `args = branch_inputs[i]`, `results = branch_outputs[i]`; every input port belongs to exactly one branch, so a linear value reaches one branch (linearity is the race checker, no extra rule). See `BEDROCK_CONTRACTS.md` § `par`. |
| `Spawn { target, arg_types, effects }` (v0.9b) | `(Cap<Sched>, A_1..A_n) -> (Cap<Sched>, Sum[(), (A_1..A_n, I64)])` | `effects \| SCHED` | Detached task: starts subgraph `target` (which must take `A_1..A_n` and may return anything; the host reclaims the caps among a finished task's results) on the arguments. Tag 0 when started; tag 1 hands every argument back with an errno if the host refuses. A `Call`-like dependency for stores, bundles and audits. See `BEDROCK_CONTRACTS.md` § Channels and tasks. |
| `Hole(Type)` | `() -> (Type)` | `PURE` | **Edit-state only.** Represents an unfinished typed wire; forbidden at commit. |

---

## 4. Typing, Linearity & Commit Judgments (`Γ ⊢ G : τ ! ε`)

Binaric splits validation into two judgments so graphs stay structurally valid mid-edit while guaranteeing soundness on commit:

* **Edit-State Invariant (`⊢_edit`, enforced after every atomic edit):**
  1. Every edge is region-local (`region(src) == region(dst)`), type-exact (`type(src) == type(dst)`), and preserves DAG acyclicity within its region.
  2. Every `DstPort` has in-degree `== 1` (unwired inputs automatically connect to fresh typed `Hole` nodes). Every `Hole` has out-degree **`== 1`**.
  3. **Affine Linearity:** Every linear `SrcPort` (`Cap<R>`) has out-degree **`<= 1`** (use-after-move is impossible even mid-edit; unconsumed linear tokens are tracked as open obligations).
  4. **Signature & Conservation:** `Gamma` input `0` is `Bool` (not forwarded into branch args) and both branches share `[T_1..T_m] -> [U_1..U_k]`; `Theta` `body.results[0]` is `Bool` (not a loop-carried output) and `body` preserves `[T_0..T_{m-1}]`; every non-`Hole` node preserves its linear `Cap<R>` multiset.

* **Commit Invariant (`⊢_commit`, required by `COMMIT` before canonicalization & hashing):**
  1. All `⊢_edit` invariants hold.
  2. **Zero `Hole` nodes** exist in any region.
  3. **Exact Linearity:** Every linear `SrcPort` (`Cap<R>`) in every region has out-degree **`== 1`**.
  4. **Effect Soundness:** The root region satisfies `(eff(body) & !declared_effects) == 0`.

A failing `COMMIT` is a pure rejection and does **not** push onto the undo trail. The interpreter accepts only `CommittedProgram` (post-`⊢_commit`, post-DCE/CSE).

---

## 5. Atomic Edit Algebra & Live Masking

Programs are constructed and edited through seven sequential operations (each accepted op pushes a step onto the undo trail):

1. `AddNode(region, blueprint)` — inserts a node specified by a typed `NodeBlueprint` (`Const`, `PrimOp`, `BedrockCall`, `Gamma { forwarded_types, output_types }`, `Theta { loop_types }`) in `region`; every new input port (and any newly created child region result port) is auto-wired to a fresh typed `Hole`.
2. `Wire(src, dst)` — connects `src -> dst` in the same region, retiring `dst`'s current `Hole` (or detaching its prior source and releasing any consumed linear token, replacing disconnected non-hole outputs safely).
3. `SpliceHole(hole_id, blueprint, out_port)` — replaces `hole_id` with a new node whose `out_port` feeds `hole_id`'s single consumer, populating the new node's inputs and child region results with fresh `Hole`s.
4. `CaptureOuter(outer_src, target_region)` — threads an outer `SrcPort` down the region ancestry chain into `target_region`:
   * Rejects if `outer_src` is linear with `uses(outer_src) > 0`, or if `outer_src` fails acyclicity against the ancestor structural node living in `region(outer_src)`.
   * Crossing a `Gamma` with a `Copy` type adds a forwarded input + branch arg; crossing a `Gamma` with a linear `Cap<R>` **also** appends a new `Gamma` output + result `Hole`s in **both** branches (making the new `Gamma` output an open obligation in the outer region).
   * Crossing a `Par` (v0.9a) adds an input to the **entered branch only** (inserted at the end of that branch's slice of the node inputs); a linear `Cap<R>` also appends a branch output + result `Hole` in that branch (later outputs of the `Par` are renumbered).
   * Crossing a `Theta` with a `Copy` type auto-wires the new loop-carried result directly back to the new loop arg (invariant pass-through); crossing a `Theta` with a linear `Cap<R>` leaves the new loop-carried result as a `Hole`.
5. `DeleteNode(node_id)` — removes `node_id` (and any owned child regions), rewires all consumers of its outputs to fresh typed `Hole`s, and cleans up orphaned `Hole`s previously feeding its inputs.
6. `Rollback(steps)` — reverts the last `steps` operations via the undo trail, restoring prior session IDs (`%`, `?`).
7. `Commit` — verifies `⊢_commit`, canonicalizes (`DCE -> CSE -> sort`), and returns `CommittedProgram`.

**Live Mask Queries & Hosted LLM Interface:**
* Masks are recomputed fresh from the current graph state (never cached on the undo trail).
* `legal_sources(dst_port)`: a candidate `src` (in-region or outer via `CaptureOuter`) is unmasked iff `type(src) == type(dst_port)`, wiring `src -> dst_port` (or threading to the ancestor structural node) preserves regional DAG acyclicity, and if `src` is linear, `uses(src) == 0` (excluding `dst_port`).
* `legal_ops(hole_id)`: returns `NodeBlueprint` templates whose `(op_effect & !program.declared_effects) == 0` and whose output contains a port matching `hole_id`'s type.
* Any rejected edit leaves the graph unchanged and returns a structured `{ reason, legal_sources, legal_ops }` diagnostic. Hosted LLM APIs consume legal choices directly via tool-call schema enums.

---

## 6. Canonicalization & BLAKE3 Hashing

Canonical hashing runs exclusively on committed (`⊢_commit`) graphs via a deterministic three-stage pipeline:

1. **Intra-Region Dead Code Elimination (DCE):** Repeatedly eliminate pure nodes within each region whose outputs do not reach any `RegionResult` (or any retained effectful/structural node). Because linear capabilities are conserved to the root, every `IO` node remains live.
2. **Intra-Region Fixed-Point CSE:** Within each region independently (never across `Gamma`/`Theta` boundaries), merge identical pure `Const` / `PrimOp` nodes with equal payloads and identical port-ordered inputs until fixed point.
3. **Bottom-Up Region Canonicalization & Port-Ordered Kahn's Sort:**
   * Recursively canonicalize child regions (`Gamma` branches `0, 1`; `Theta` body; `Match` arms and `Par` branches in index order) first so child digests are known.
   * Node kind tags: `Const 0`, `PrimOp 1`, `BedrockCall 2`, `Gamma 3`, `Theta 4`, `Hole 5`, `Call 6`, `Inject 7`, `Match 8`, `PeriphCall 9`, `Seq 10`, `Par 11`, `Spawn 12`. The `Spawn` payload is the 32-byte target hash, the argument type list, then the target's effect mask (`u64` LE). The `Par` payload is the branch count (`u32` LE) then, per branch, its input type list and output type list; the branch regions follow **in branch order** (never sorted: branch order fixes output order).
   * Within each region, run Kahn's topological sort breaking ties among ready nodes solely by the structural key:
     `(kind_tag, canonical_payload_bytes, port_ordered_input_keys, child_region_hashes)`
     where each input key is `(0u8, arg_idx, 0u16)` for `RegionArg` or `(1u8, src_rank, src_port)` for `NodeOut`.
   * **Consumer tie-break (v0.8a):** two ready nodes with *equal* structural keys (nodes CSE must not merge, such as two `buf_new 4 0` or two linear `Inject`s) are ordered by a consumer signature: a BLAKE3 over the sorted list of each output's uses, as `(out_port, consumer kind_tag + payload, in_port, consumer signature)` or `(out_port, result index)`. It reads only graph shape, never `NodeId`s, and is consulted only on a structural tie, so every program that canonicalized before v0.8a keeps its bytes.
   * **Hard Tie Invariant:** Any remaining tie after that returns `HashError::NonDeterministicTie`—never fall back to internal `NodeId`s.
4. **Explicit Canonical Byte Encoding -> BLAKE3:** Hash syntax (never derived effect masks):
   * Domain prefix: `b"binaric-rvsdg-v0.1"`
   * Program `declared_effects` (`u64` LE) + root region bytes
   * Primitives: `I64` as 8-byte LE two's complement, `Bool` as `0u8`/`1u8`, `Str` as `u32` LE byte length + raw UTF-8 (no Unicode normalization)
   * Edges in canonical order as `(src_kind_tag, rank_or_arg_idx, src_port, dst_kind_tag, dst_rank_or_result_idx, dst_port)`

**Guarantee:** Inserting dead pure nodes or permuting independent nodes yields the exact same canonical bytes and BLAKE3 digest.

---

## 7. Direct RVSDG Interpreter

Execution runs strictly over `CommittedProgram` (post-DCE/CSE) with zero CFG reconstruction:
* `HostEnv::call` / `exec(prog, args, host, fuel)` validates argument types, mints one opaque `token_id` per linear argument, runs `prog.body`, and verifies the exact set of minted linear tokens returns unchanged in count and identity.
* Each `Region` evaluates its canonically sorted nodes into a local value frame.
* `Gamma`: evaluates predicate `in[0]`, forwards `in[1..=m]` as `args` to `branches[pred as usize]`, and returns its `results`.
* `Theta`: initializes loop state from `in[0..m]`, runs `body`, then repeats while `results[0] == Bool(true)` (feeding `results[1..=m]` into the next iteration's `args`), returning `results[1..=m]` upon exit. Each iteration decrements `fuel` (returning `InterpError::OutOfFuel` if exhausted).
* `BedrockCall(StdoutWrite)`: forwards the string to `HostEnv::stdout_write` and moves the linear `Cap<Stdout>` token through.

---

## 8. Typed S-Expression Grammar & "Hello World+" Reference Program

### Explicit EBNF Grammar

```ebnf
program     ::= "(program" effects "(" binding* ")" "->" "(" type* ")" stmt* result_stmt ")"
effects     ::= "[" effect_flag* "]"
effect_flag ::= "io"
type        ::= "i64" | "bool" | "str" | "(cap" "stdout" ")"
binding     ::= "(" var type ")"
stmt        ::= "(" var expr ")"
              | "((" var+ ")" expr ")"
              | "(" hole_id "(hole" type ")" ")"
expr        ::= "(const" "i64" int_lit ")"
              | "(const" "bool" ("true" | "false") ")"
              | "(const" "str" string_lit ")"
              | "(prim" prim_op val val ")"
              | "(bedrock" "stdout_write" val val ")"
              | "(gamma" val "(" cap_bind* ")" "->" "(" type* ")" branch branch ")"
              | "(theta" "(" cap_bind* ")" stmt* result_stmt ")"
branch      ::= "(branch" ("false" | "true") "(" binding* ")" "->" "(" type* ")" stmt* result_stmt ")"
cap_bind    ::= "(" var type val ")"
result_stmt ::= "(results" val* ")"
val         ::= var | hole_id
prim_op     ::= "add" | "sub" | "mul" | "bitand" | "eq" | "lt"
```

### Reference Program: `hello_loop`

`hello_loop(n, out)` wraps `theta` in an outer `gamma` (`0 < n`) so `hello_loop(0, out)` prints nothing (returning `out` untouched), while `hello_loop(3, out)` prints `hello`, `world`, `hello`. Note that unused `Copy` outputs (`%f_n`, `%f_i`) on `theta` are normal in RVSDG because `theta` outputs always mirror its loop-carried inputs.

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

**Mid-Edit Hole & Live Mask Example** (inside `branch false` before wiring `stdout_write`):

```lisp
(branch false ((%w_in (cap stdout))) -> ((cap stdout))
  (?h0 (hole (cap stdout)))
  (?h1 (hole str))
  (%w_out (bedrock stdout_write ?h0 ?h1))
  (results %w_out))
;; Open obligations: %w_in : (cap stdout) [uses=0]
;; legal_sources(NodeIn(%w_out, 0)):
;;   UNMASKED = [%w_in]
;;   MASKED   = [%l_out (linear uses=1), %1 (linear uses=1), %w_out (cycle)]
```

---

## 9. Minimal Rust Layout & v0.1 Acceptance Suite

Single Cargo crate `binaric` (`MIT OR Apache-2.0`, dependencies: `blake3`, `serde`, `serde_json`, `thiserror`):

```text
src/
  ir.rs       # Type, ResourceId, EffectMask, Region, NodeKind, NodeBlueprint, SrcPort, DstPort
  check.rs    # ⊢_edit and ⊢_commit verifiers + derived effect masks
  hash.rs     # DCE -> intra-region CSE -> port-ordered Kahn's sort + canonical BLAKE3
  edit.rs     # Editor, undo trail, 7 edit ops, live legal_sources / legal_ops masks, EditTrace
  interp.rs   # Direct region-walking interpreter + HostEnv trait + fuel limit
  sexpr.rs    # Round-tripping typed S-expression printer & parser per §8 EBNF
  main.rs     # CLI (demo, check, run, replay, step JSON harness)
```

**v0.1 Acceptance Tests:**
1. **Masked Synthesis + Execution:** Starting from root signature `(i64, Cap<Stdout>) -> (Cap<Stdout>) ! [io]` with a single result `Hole`, construct `hello_loop` via `Editor` ops, commit, and verify `hello_loop(0)` -> `[]`, `hello_loop(-2)` -> `[]`, `hello_loop(3)` -> `["hello", "world", "hello"]`.
2. **Negative Soundness Suite:** Verify both live masks and `check`/`interp` reject: use-after-move on `Cap<Stdout>`, dropped `Cap<Stdout>` in one `Gamma` arm, cycle wiring, ancestor `CaptureOuter` cycle, cross-region wire, `IO` inside a `PURE` program, and an infinite `Theta` -> `InterpError::OutOfFuel`.
3. **`CAPTURE_OUTER` Coverage:** Capture both an outer `Const` (copy) and an outer `Cap<Stdout>` (linear) through `Gamma` and `Theta`, verifying auto-pass-through vs. result holes and sibling-branch holes, then complete wiring and execute.
4. **Canonical Hash Stability & Sensitivity:** Verify `Sub(a, b)` and `Sub(b, a)` siblings inserted in opposite orders produce the identical hash, while `Sub(a, b)` vs `Sub(b, a)` alone hash differently; duplicate `(const i64 1)` merges via CSE; dead pure nodes vanish via DCE without altering the hash.
5. **S-Expr Round-Trip:** `commit(parse(print(G)))` produces the exact same **`canonical_bytes`** and BLAKE3 digest as `G`, and mid-edit graphs with holes round-trip cleanly.
6. **Deterministic Trace Replay & CLI Harness:** Replay a serialized JSON `EditTrace` of `hello_loop` with zero LLM calls and verify identical hash + output, plus an interactive JSON-line `step` harness ready to benchmark stock LLMs (measuring task success, edit steps, rejects/rollbacks, and tokens vs. a text baseline).
