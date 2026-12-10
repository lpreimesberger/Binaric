# Project Binaric: An AI-Native Graph Programming Language

> **Core Thesis:** Human programming languages serialize multi-dimensional program structure into 1D text, forcing both compilers and AI models to continuously rediscover scope, dataflow, and side effects. Project Binaric makes the typed, hierarchical program graph itself the canonical source of truth—optimizing for **verified structural edits, explicit capabilities, and content-addressed identity**, while keeping clean human projections for auditing, debugging, and intent.

---

## 1. Canonical Program Graph (RVSDG)

Project Binaric adopts the **Regionalized Value State Dependence Graph (RVSDG)** as its canonical source representation, merging explicit dataflow and state dependencies with structured hierarchical regions:

* **Structured Regions:** Control flow and modularity live in explicit region nodes—`gamma` (branches), `theta` (loops), `lambda` (functions), and `phi` (mutually recursive groups)—rather than unstructured basic-block jumps or floating graph nodes.
* **Strict Regional DAGs:** Every region interior is a strict directed acyclic graph with ordered boundary ports.

This structure resolves foundational compiler and AI-generation challenges simultaneously:
* **Lexical scope** reduces to simple region containment rather than fragile global dominance tracking.
* **Loops** are encapsulated in `theta` regions, eliminating arbitrary back-edges so topological ordering holds unconditionally inside every region.
* **Mutual recursion** forms a `phi` region, providing a natural Strongly Connected Component (SCC) unit for compilation and hashing.
* **Canonical identity** becomes deterministic without solving general graph isomorphism, thanks to strict DAG interiors and ordered ports.
* **Lowering** flows cleanly to both structured edge bytecode and optimizing native backends like LLVM/MLIR.

---

## 2. Content-Addressed Identity & Selective Propagation

* **Structural Identity:** Committed subgraphs are uniquely identified by a deterministic cryptographic hash (BLAKE3) computed over their canonical graph structure, explicit type signatures, and canonically ordered constants. Because subgraph interiors are immutable, hermetic caching and reproducible builds fall out by construction.
* **Unhashed Names & Selective Propagation:** Following the Unison model, human-readable identifiers live in an unhashed `name -> hash` manifest outside the core hash. Engineers and AI models retain strong semantic naming signals, modifying a leaf subgraph never triggers accidental hash-ripple cascades across callers (propagating updates to dependents is an explicit policy choice), and version-control merges simplify to manifest updates rather than three-way graph surgery.
* **Isolated Semantic Indices:** Dense behavioral embeddings and vector search indices live strictly in unhashed sidecars for discovery—never coupled to identity, linking, constraint masking, or compliance verification.

---

## 3. Linear Capabilities & Explicit Effects

* **Pure by Default, Fine-Grained Authority:** Computation is pure unless granted authority through **linear capability tokens** threaded explicitly along RVSDG state edges. Rather than coarse global flags, capabilities represent concrete resources—a specific peripheral bus, file handle, or cryptographic key slot—enforced by affine/linear ownership. This yields both instance-level isolation and compositional higher-order polymorphism (higher-order subgraphs naturally thread whatever capability state their inputs carry).
* **Derived Effect Summaries:** Every subgraph carries a monotone coarse summary of its effect categories (such as `IO`, `CRYPTO`, `MEMORY`, and `MAY_TRAP`) derived directly from its operations and capabilities. This enables constant-time filtering during AI generation and instant static auditing across call graphs.
* **Path to Algebraic Effects:** Richer algebraic effect handlers and full effect rows remain a natural future extension layered cleanly on top of this linear-capability foundation.

---

## 4. Verified Structural Editing & Real-Time Constraint Masking

* **Sequential, Hole-Aware Editing:** Rather than generating raw text token-by-token or relying on fragile unconstrained parallel graph diffusion, models construct and modify programs through atomic, sequential graph edits—including ergonomic region helpers such as automatically threading an outer binding across nested region boundaries.
* **Edit States vs. Committed Programs:** Inspired by Hazel, in-progress modifications operate over an explicit editing state containing **typed holes**. Models can synthesize top-down, delete nodes, and rewire edges without ever putting the graph into an invalid syntax or type state. A subgraph can only be committed and content-hashed once all holes are filled and verified.
* **Two-Tier Logit Masking:** Before sampling, a fast coarse filter prunes structurally illegal choices—region scope violations, cycles, already-consumed linear capabilities, and incompatible effect boundaries. Exact type unification and ownership checks then validate top candidates, paired with explicit rollback and registered, capability-preserving adapters to prevent generation dead ends.

---

## 5. Split Storage, Tooling & Human Projections

* **Core vs. Derived Artifacts:** The canonical hashed core is strictly separated from derived, target- or model-versioned artifacts—including execution schedules, vector search embeddings, name manifests, and neural graph features. Upgrading an AI model or compiler backend never invalidates source hashes or build caches.
* **First-Class Human Projections & Provenance:** Eliminating text as the storage format does not eliminate human accountability. Binaric treats two human-facing artifacts as first-class requirements:
  * A compact, round-tripping **typed projection** for readable `git diff` output, code review, intent specification, and bootstrapping text-trained LLMs.
  * **Binary-to-node provenance source maps** emitted during lowering, tracing any production crash address directly back to its node hash and human-readable projection.

---

## 6. AI Architecture & Evolution Path

* **Bootstrapping with Frontier Models:** Rather than blocking on training a custom graph neural network from scratch, Binaric begins by connecting existing LLMs to the real-time constraint engine through the compact typed S-expression projection. This enables an immediate empirical benchmark comparing verified graph editing against raw text editing on valid-edit rate, token efficiency, and capability safety.
* **Toward Native Graph Models:** Verified `(graph, edit_trace, execution_trace)` datasets harvested from this loop provide the training foundation for native hierarchical graph models. Training separates verifiable rewards cleanly by oracle: type and capability soundness from the static checker, semantic equivalence from differential test suites, and runtime efficiency from the backend compiler.

---

## 7. Portable Execution, Hot-Swapping & Auditable Compliance

* **Cloud to Microcontroller:** OS syscalls and hardware peripherals bind to explicit capability contracts at load time. The same verified subgraphs compile natively via LLVM/MLIR for servers and desktops or lower into compact scheduled bytecode for constrained microcontrollers (such as ESP32). Subgraph-level over-the-air (OTA) hot-swaps require only pushing a verified subgraph core—unrestricted for pure subgraphs and coordinated at quiescent capability boundaries for stateful ones.
* **Attested Boundaries & Exact CBOMs:** Critical cryptographic primitives sit behind opaque, attested boundaries validated by a trusted checker over the shipped artifact, with policy allowlists enforced during both AI generation and build verification. Every declared cryptographic primitive and capability boundary is tracked transitively with zero dead code, turning Cryptographic Bills of Materials (CBOMs) into deterministic graph queries.

---

## 8. Phased Roadmap

* **Phase 1 — Verifiable Core (v0.1):** Formal typing and capability judgment (`Γ ⊢ G : τ ! ε`), RVSDG verifier, hole-aware sequential editor with real-time masking, reference interpreter, round-tripping typed S-expression projection, and a head-to-head benchmark of stock LLMs editing Binaric graphs versus traditional source code.
* **Phase 2 — Storage, Tooling & Native Compilation (v0.2):** Canonical binary serialization, Unison-style name manifests and Git integration, LLVM/MLIR lowering with binary provenance maps, and corpus extraction tooling.
* **Phase 3 — Edge Runtime & Native AI (v0.3+):** Scheduled embedded runtime with capability-safe OTA hot-swapping, attested compliance audit pipeline, and native graph-model training on verified edit traces.

```claude
[Claude] Future Work (Post-v1, Not Planned): Deductive Verification (e.g. Why3):
- What it is: tools in the Why3 family (WhyML specs -> proof obligations -> SMT solvers / Coq) prove *functional correctness* of a program against a written spec. Binaric's checks today are different in kind: type, linearity and effect checking are cheap, decidable, and run on every edit. Deductive proof is slow, needs human-written loop invariants, can time out unpredictably, and cannot sit in the edit loop. Nothing in v0.x depends on it.
- Where it could plug in later:
  1. Fast-path equivalence: "native BLAKE3 == its reference graph" is currently differential fuzzing (`RVSDG interp == BIRC VM == LLVM ELF`), which is evidence, not proof. A verifier is how that gap would be closed for a short list of high-value entries.
  2. The "pre/post-conditions on edges" and "proof-completion reward" lines in §2/§3: a verifier backend is one way to give them teeth. RVSDG translates naturally (`gamma` -> conditional, pure subgraph -> function); `theta` is the hard part, since it needs a loop invariant.
- What it does not buy (the crusty-engineer caveat, and it is a fair one): a proof certifies a *model* of the program against a *spec*. It says nothing about spec bugs, solver or compiler bugs, or the hardware misbehaving (voltage droop, bit flips, flash corruption, marginal timing). Real-world robustness on an ESP32 comes from the runtime defences already in this document (hash verification of shipped subgraphs, effect/capability gates, differential testing on real targets, watchdogs), not from proofs. Proofs are best aimed at *logic* bugs in small, stable, high-value code (crypto primitives, the primop set), as verified-crypto projects have done, and treated as one more layer, not as a replacement for testing on real hardware.
- Cost to keep in mind: a proof only counts if the solver (or a proof-assistant kernel) is trusted, which enlarges the trusted base the rest of this design works to keep small.
- Status: parked. Revisit only if a concrete proposal appears for (1) or (2).
```
