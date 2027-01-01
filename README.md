<p align="center"><img src="assets/logo/binaric-logo.svg" alt="Binaric logo" width="160"></p>

# Project Binaric - an AI-first Programming Language

> **You meatbags had your chance.**  
>
> ![Status: v0.20 · RVSDG + Linear Caps + CNSA 2.0 / TPM 2.0 + Canon](https://img.shields.io/badge/status-v0.20%20%C2%B7%20RVSDG%20%2B%20Linear%20Caps%20%2B%20CNSA%202.0%20%2F%20TPM%202.0%20%2B%20Canon-brightgreen)
> ![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)

**[Live site (served by Binaric `bhttpd`)](https://binariccanon.com/)** · **[Canon package directory](https://thatcatcamp.github.io/binaric-directory/)** · **[Open fine-tuned models & dataset](https://huggingface.co/CATCamp)** · **[Prebuilt binaries](https://github.com/lpreimesberger/Binaric/releases)** · **[Discussions](https://github.com/lpreimesberger/Binaric/discussions)** · **[Sponsor CAT Camp](https://github.com/sponsors/thatcatcamp)**

Human programming languages serialize rich multi-dimensional program structure into 1D text—forcing compilers and AI models alike to waste cycles rediscovering scope, dataflow, and side effects.

**Binaric** flips the stack: the **typed, hierarchical program graph itself is the canonical source of truth**, built from day one for **verified structural edits**, **explicit linear capabilities**, and **content-addressed identity**—with clean typed S-expression projections when humans (or today's LLMs) want to read or diff it.

---

## Why Binaric?

- **Structured RVSDG Graphs & the Binaric Canon:** Programs are **Regionalized Value State Dependence Graphs** (`gamma` branches, `theta` post-tested loops, structured fork-join `par`, hash-addressed `Call` nodes). Committed cells pass through `DCE -> intra-region CSE -> port-ordered Kahn's sort` and hash to a 32-byte **BLAKE3** digest (`HASH_FORMAT_VERSION = 3`). Share and consume signed libraries across the Canon via `binaric pkg search` / `pin` / `sync`.
- **Linear Capabilities (`CapLaw`, Zero Ambient Authority):** Pure by default. Side effects require threading explicit linear capability tokens (`stdout`, `kv`, `secret`, `clock`, `http`, `mono`, `stdin`, `stderr`, `log`, `fs_root`, `file`, `dns`, `net`, `net_scoped`, `conn`, `listener`, `tls`, `sched`, `env`, `proc`, `child`, `args`, `keystore`, `key:*`, `tx`/`rx`, `tx_t`/`rx_t`, and hardware pins/buses) governed by `CapLaw` (`Preserve`, `MintDerived`, `Destroy`, `DestroyTotal`, `Hand`) and verified 1-to-1 at runtime across every backend.
- **Post-Quantum & Hardware-Sealed Crypto (CNSA 2.0 + TPM 2.0):** Ships **ML-DSA-87** (default `.bnr` and `BOTA` OTA signer), **ML-KEM-1024**, **SHA-384/512**, **HMAC-SHA384/512**, **AES-256-GCM**, sealed **HKDF**, narrow **ECDSA P-384** + `tls_accept_with_key`, `Cap<KeyStore>`, `--profile cnsa-2.0`, and a pure-Rust **TPM 2.0** provider (`tpm2://`, `tpm2+swtpm://`) with salted parameter encryption, PCR policies, and authValue protection—zero `libtss2` dependency.
- **Hole-Aware Masked Editing (`0%` Invalid States):** Inspired by Hazel, models edit graphs sequentially through atomic ops (`AddNode`, `Wire`, `SpliceHole`, `SpliceEdge`, `CaptureOuter`, `DeleteNode`, `Rollback`, `Commit`) over explicit **typed holes**, live `legal_sources` / `legal_ops` masks, and persistent `session` workflows.
- **Multi-Target Verified Execution:** Run directly on the RVSDG interpreter, lower to compact `BIRC` v1 bytecode for the hardened zero-alloc `#![no_std]` XIP VM (verified on ESP32-S3 with signed `BOTA` OTA and `waiti` interrupt wakeup), or compile via LLVM 18 + `clang -O2` to standalone native ELF executables.
- **Real-World Dogfood:** [**binariccanon.com**](https://binariccanon.com/) is served live over HTTP/1.1 + TLS 1.3 (with gzip, `ETag`, `Last-Modified`, and hardened security headers) by [**bhttpd**](https://github.com/lpreimesberger/bhttpd), a compiled Binaric web server (`149` cells, `4,334` ops).

---

## Quickstart (60 Seconds)

### Option A — Prebuilt Release Binary

Download the latest archive for Linux (`x86_64` / `aarch64`, built on Ubuntu 22.04 / glibc 2.35+ with bundled `libbinaric_crypto_rt.a`), or Windows (`x86_64` / `aarch64`, with bundled `binaric_crypto_rt.lib`; `binaric compile` there needs LLVM clang and the Visual Studio Build Tools) (macOS builds are paused; build from source with `cargo install --path .`) from [**GitHub Releases**](https://github.com/lpreimesberger/Binaric/releases), put `binaric` on your `PATH`, and run:

```bash
# Synthesize hello_loop from a typed Hole via masked Editor ops,
# print its canonical S-expression + BLAKE3 hash, and execute n=0 and n=3:
binaric demo

# Search the Binaric Canon package directory:
binaric pkg search http

# Print the compact compiler-generated reference card for LLM agents:
binaric skill --compact

# Install the agent skill (SKILL.md + card) into ~/.claude/skills/binaric
# (--project for ./.claude/skills, --dir for any other agent). Each release
# also ships it as binaric-skill.zip:
binaric skill install

# Compile hello_loop to a standalone native ELF binary (requires clang):
binaric compile demo -o /tmp/hello_loop && /tmp/hello_loop 3
```

### Option B — Build from Source

Requires Rust (`1.89+` tested) and `clang` (`18+` tested) + `llc` for native LLVM ELF compilation (`emit-ll`, `compile`, `bench-backends`).

```bash
cargo run -- demo
cargo run -- store demo-cloud
cargo run -- cloud demo
cargo run -- embed demo
cargo run -- bench-backends
cargo run -- compile demo -o /tmp/hello_loop && /tmp/hello_loop 3

# Run the full workspace test suite (803 tests across 62 integration test suites + unit tests):
cargo test --workspace
```

Running `binaric demo` produces:

```text
BLAKE3: d667dd966a89e13a4a5427f5e319dc4d2f4ee642c126839da185b76592efa813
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

---

## Open Fine-Tuned Models & GBNF Grammar

Open-weights **Qwen2.5-Coder 7B & 14B** models fine-tuned on **`9,020` compiler-verified Binaric RVSDG rows** (`0` eval leakage) live under [**huggingface.co/CATCamp**](https://huggingface.co/CATCamp):

- **GGUF exports + `binaric.gbnf` + Ollama Modelfiles:** [`CATCamp/binaric-qwen2.5-coder-gguf`](https://huggingface.co/CATCamp/binaric-qwen2.5-coder-gguf)
- **Pure `bf16` LoRA adapters:** [`14B v3 LoRA`](https://huggingface.co/CATCamp/binaric-qwen2.5-coder-14b-v3-lora) · [`7B v3 LoRA`](https://huggingface.co/CATCamp/binaric-qwen2.5-coder-7b-v3-lora)
- **Compiler-verified SFT dataset:** [`CATCamp/binaric-rvsdg-sft-v3`](https://huggingface.co/datasets/CATCamp/binaric-rvsdg-sft-v3)
- **`llama.cpp` syntax grammar (synced against `binaric skill --inventory`):** [`grammars/binaric.gbnf`](grammars/binaric.gbnf)

### Held-out 25-Task Benchmark (`+card, --retries 2`)

| Model | Runtime / Size | 1st-shot Chk | Final Chk | Functional Test | Avg Att | Latency |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| 7B Base | `bf16` | 3/25 (12%) | 5/25 (20%) | 4/25 (16%) | 2.68 | — |
| 14B Base | `bf16` | 6/25 (24%) | 7/25 (28%) | 7/25 (28%) | 2.52 | — |
| 7B v3 `Q4_K_M` | RTX 3060 · 4.4 GB | 22/25 (88%) | 24/25 (96%) | 21/25 (84%) | 1.16 | 2.37 s |
| **7B v3 `Q8_0` + GBNF** | **RTX 3060 · 7.6 GB** | **21/25 (84%)** | **24/25 (96%)** | **22/25 (88%)** | **1.24** | **4.41 s** |
| **14B v3 `Q4_K_M` + GBNF** | **RTX 3060 · 8.4 GB** | **24/25 (96%)** | **24/25 (96%)** | **22/25 (88%)** | **1.08** | **4.11 s** |
| **14B v3 `bf16`** | **MI325X · 28 GB** | **23/25 (92%)** | **24/25 (96%)** | **23/25 (92%)** | **1.12** | — |

```bash
# Run locally with llama-server + grammars/binaric.gbnf
hf download CATCamp/binaric-qwen2.5-coder-gguf \
  binaric-qwen25-14b-v3-Q4_K_M.gguf binaric.gbnf --local-dir .
llama-server -m binaric-qwen25-14b-v3-Q4_K_M.gguf -ngl 99 -c 4096 --port 8080

# Or with Ollama
hf download CATCamp/binaric-qwen2.5-coder-gguf \
  binaric-qwen25-14b-v3-Q4_K_M.gguf Modelfile.14b-q4 --local-dir .
ollama create binaric-14b -f Modelfile.14b-q4 && ollama run binaric-14b
```

---

### CLI Commands

| Command | What it does |
| :--- | :--- |
| `binaric demo` | Builds `hello_loop` solely via masked `Editor` ops, prints canonical S-expr + BLAKE3 digest, runs `n=0` and `n=3`. |
| `binaric check <file.sexpr> [--store <dir>] [--native] [--graph-json] [--trust <file.bpub.json>]...` | Parses a typed S-expression (resolving `@name`/`#<prefix>` calls against store when present), enforces `⊢_commit`, optionally verifies signature claims, and prints S-expr + BLAKE3 hash (or `--graph-json` schema v1). `--native` also checks that `binaric compile` can lower the program and names the first op it cannot. |
| `binaric run <file.sexpr\|file.bnr> ...` | Magic-sniffs `.bnr` bundles vs `.sexpr` files; verifies & runs `.bnr` bundles in place with default-deny authority grants (`--fuel`, `--fs-root`, `--allow-net`, `--allow-dns`, `--allow-crypto`, `--allow-sched`, `--allow-keystore`, `--key-slot`, `--key-policy`, `--min-key-tier`, `--profile cnsa-2.0`, `--secret`, `--kv`, `--allow-http`, `--no-fastpath`), or runs `<file.sexpr>` with optional `(cap args)` arguments. |
| `binaric replay <trace.json> [n]` | Replays a serialized JSON `EditTrace` deterministically and optionally executes the committed program. |
| `binaric step` | Interactive JSON-line stepping loop emitting S-expr, open holes, open linear obligations, and `legal_sources`/`legal_ops` after every edit—ready to drop straight into an LLM tool-call loop. |
| `binaric session <new\|from-demo\|show\|apply\|apply-batch\|inspect\|run\|help>` | Persistent stateful `Editor` sessions saved across invocations, including transactional symbolic/JSON `apply-batch`, `--compact` output, and `show --graph-json`. |
| `binaric store <put\|list\|unbind\|rm\|show\|run\|propagate\|migrate\|upgrade-layout\|gc\|export\|import\|init-blake3\|demo-cloud\|help>` | Content-addressed `.bin`-first dev store (`HASH_FORMAT_VERSION = 3` + per-name `names/*.ref` layout v2), stdin `put -`, `show --graph-json`, selective/bulk propagation, `migrate`, `unbind`/`rm` + `gc [--dry-run] [--prune-history]`, single-file `.bnr` bundle `export`/`import`, `init-blake3`, and cloud demo. |
| `binaric diff <old> <new> [--format ...] [--sexpr] [--deny-effect-widening] [--store <dir>]` | Semantic subgraph diff across git refs, `.bnr` bundles, stores, or individual subgraphs — including `.sexpr` projections and fail-on effect/cap widening. |
| `binaric git <init\|textconv\|help>` | `init` brings a store to layout v2 and wires idempotent `.gitignore`/`.gitattributes` + `diff.binaric.textconv`; `textconv` decodes `.bnr`/`.bin` blobs so git diffs read as `.sexpr`. |
| `binaric project <check\|test\|build\|import-dir\|export-sexpr\|help>` | Loads `binaric.json`, validates transitive closures and `birc`/`bundle`/`elf` targets against allow/deny effects, runs pure `RecordingHost` tests (incl. `cli_args`; in parallel, with `--fuel` and `--jobs`), and builds unsigned `.bnr`/`.birc`/ELF byte-reproducibly without signing or mutating `.binaric/`. `import-dir --recursive` also imports subdirectories. |
| `binaric pkg <record\|catalog-add\|catalog-export\|import-local\|search\|pin\|get\|sync\|status\|check-update\|help>` | Signed package & Canon catalog lifecycle (`PACKAGE_FORMAT_v0.1.md`): `search` defaults to the Canon directory index, `pin`/`get`/`sync` manage multi-package consumption without overwriting names, plus equivocation/fork detection and `served_by` provenance. |
| `binaric canon <sync\|submit\|search\|inspect\|sources>` | Local Canon cache under `~/.cache/binaric/canon` (or `$BINARIC_CANON_CACHE`). `sync` joins directory feeds, signed catalog mirrors, relays, and advisory messages; a catalog snapshot is accepted only when its embedded head matches the trusted head. `sync --relay <url> --trust <relay.bpub.json>` (or `sources add-relay`) reads a `binaric-canon-relay/1` log: the head must be signed by the pinned ML-DSA-87 key, the chunk hash chain and every record and message are verified, and rolled-back or conflicting heads are refused. It warns when a head is older than `--max-head-age-secs` (default 7 days) and when fewer than two advisory sources were verified. A `410 Gone` counts only with a takedown receipt signed by the relay's pinned key: a valid one is saved and the object is not asked for again, a forged one is reported and retried, and neither removes an advisory or retraction that is already cached. `submit --relay <url> --trust <relay.bpub.json>` posts `--record <file.pkg.json> [--bundle <file.bnr>]`, `--msg <file.bmsg.json>`, or `--bundle <file.bnr>` to a relay that allows your key; everything is verified locally first, and only `https://` or loopback `http://` is used. `search` ranks by trust, signed source (`catalog_signed` or `relay_signed`), and advisory status, hides retracted, security, and critical cells unless `--include-advised`, and reports how many matching cells were hidden. `--json` returns `{matches, hidden, hidden_by_status}`. |
| `binaric mcp [--cache <dir>] [--trust-dir <dir>] [--use-trust-store] [--offline] [--allow-sync] [--project <dir>]` | Read-only stdio MCP server (JSON-RPC 2.0, one object per line). Tools: `canon_search`, `canon_inspect`, `canon_advisories`, `binaric_skill`, `binaric_check`. `canon_sync` requires `--allow-sync`; `canon_pin` requires `--project` and writes only that project's `binaric.json`. |
| `binaric key <create\|info\|attest\|help>` | Pure-Rust TPM 2.0 sealed-key management (no `libtss2`): generate or `--import` `.btpm` blobs bound to PCRs and/or `--auth` passphrases, inspect offline, and attest hardware status (`ok`, `pcr-mismatch`, `srk-mismatch`, `auth-fail`, `da-lockout`). |
| `binaric ota <sign\|verify>` | Sign and verify `BOTA` firmware update envelopes (`ML-DSA-87` / `Ed25519`) for `#![no_std]` `OtaSlotManager` targets. |
| `binaric skill [--guide] [--compact] [--op <name>] [--topic <name>] [--inventory] [--stamp] [--effects <names>] [--write] [--check]`, `binaric skill install [--user\|--project\|--dir <d>]` | `install` writes the guide as an agent skill folder. Emits the compiler-verified LLM agent guide (`tools/skill/SKILL.md`), tiered `--compact` / `--op` / `--topic` reference cards, and machine-readable op inventory; `--write` refreshes marked regions and `--check` fails on drift. |
| `binaric bundle <keygen\|sign\|verify\|inspect\|help>` | Key generation (`ml-dsa-87` default, `ed25519` optional), signing, fail-closed verification of untrusted `.bnr` bundles, and inspection (`--graph-json`, `--sexpr`, roots, imports, sidecars). |
| `binaric bytecode <file.sexpr\|file.bnr\|demo> [--root <name>] [--store <dir>] [--no-fastpath] [--emit <out.birc>] [--run <args...>]` | Compiles a committed graph (`.sexpr`, `.bnr`, store target, or `demo`) into `BIRC` v1 bytecode and optionally executes it on the bytecode VM. |
| `binaric emit-ll <file.sexpr\|file.bnr\|demo> [--root <name>] [--store <dir>] [--no-fastpath]` | Lowers a committed graph and its transitive callees (with hash-pinned fast-paths unless `--no-fastpath`) to LLVM 18 opaque-pointer IR. |
| `binaric compile <file.sexpr\|file.bnr\|demo> -o <out_bin> [--root <name>] [--store <dir>] [--no-fastpath] [--strip]` | Lowers `.sexpr`, `.bnr` bundle, or store targets to LLVM 18 IR, links with the C99 capability/fast-path shim (and `libbinaric_crypto_rt.a` when crypto/TLS/gzip ops are used), and compiles via `clang -O2` to a native executable. Callees and store names resolve from `./.binaric` by default; `--strip` leaves out symbols and debug info. |
| `binaric fastpaths` | Lists registered hash-pinned native fast-path subgraphs (`name`, BLAKE3 hash, signature, effects, C runtime symbol). |
| `binaric bench-backends` | Compiles and cross-checks `hello_loop`, `sum_to_n`, and `handle_request` across RVSDG interpreter, `BIRC` VM, and native ELF. |
| `binaric cloud <demo\|init-demo\|audit\|invoke\|serve\|help>` | Accepts store targets, `.sexpr`, or `.bnr` bundles directly (`--root`); produces transitive BLAKE3 CBOM audits with `--allow`/`--deny` policy gates, persistent `birc`/`interp` invoke, and the HTTP/1.1 Lambda micro-runner. |
| `binaric embed <demo\|export\|help>` | Compiles MCU control/filter subgraphs (`compute_duty`, `control_tick`, `sensor_filter`), verifies 4-way equivalence including `#![no_std]` XIP VM + quiescent OTA hot-swaps, and exports `.birc` firmware fixtures. |


---

## Benchmarks (`v0.2`–`v0.4` + Embedded POC)

Full reproducible methodology, raw JSON outputs, and comparative tables against **Python 3.12**, **Node.js v22**, **Rust 1.89 (`rustc -O`)**, and bare-metal **RISC-V32 C (`-Os`)** live in [**BENCHMARKS.md**](BENCHMARKS.md):

- **Embedded `#![no_std]` XIP `BIRC` VM & Subgraph OTA Hot-Swap (`riscv32imc` / `riscv32imac` QEMU):** [`crates/binaric-embed`](crates/binaric-embed/src/lib.rs) compiles to **`114,529 B` (`111.8 KB`) Flash** and **`7,632 B` (`7.5 KB`) static SRAM** on ESP32-C3 (`riscv32imc`, `-Oz` LTO, zero heap alloc), executes capability-checked `control_tick_v2` loops in **`40,450` RV32 instructions/tick** (**`168.5 µs` @ 240 MHz**; `39.8x` vs native C `-Os`), swaps **`242–393 B`** verified OTA deltas immediately (pure) or at quiescent capability boundaries (stateful, zero token drops), and rejects **`3 / 3`** adversarial/malformed OTA updates at load time.

- **Live HTTP Cloud Functions (`v0.3`–`v0.4`, `api_handler` 4-subgraph Lambda):** `binaric cloud serve` cold-boots to first HTTP `200 OK` in **`1.396–1.810 ms`** (**21.2x–31.5x faster** than Python 3.12 / Node.js v22), executes multi-subgraph handlers in **`5.0 µs`** median (**`7,586.5–8,471.2 req/s`** over localhost TCP) at **`3,712 KB`** peak RSS (**5.5x–15.2x smaller** than Python/Node) from **`780–1,314 B`** `BIRC` payloads with transitive CBOM policy attestation (`--allow`/`--deny`).
- **FaaS Cold Start:** **`0.538 ms`** (`hello_loop 3`) / **`0.605 ms`** (`handle_request "hits"`) via Binaric LLVM 18 ELF (**22.7x–26.2x faster** than Python 3.12, **36.7x–41.3x faster** than Node.js v22, and **`1,408 KB`** peak RSS).
- **Native Compute (`lcg_mix(10M)`):** **`3.477 ms`** (parity with `rustc -O` `3.603 ms`, **18.8x faster** than Node v22, **285.7x faster** than Python 3.12).
- **Linear `Buf` Primops -> Native ELF (`v0.8a`, 5-way verified):** `upper` / `reverse` in-place byte-buffer transforms (`buf_of_bytes`/`buf_new` + `buf_get`/`buf_set` theta loops) lower to native LLVM 18 ELF and run 32 KiB in **`1.933–1.948 ms`** (**~1.9x slower** than `rustc -O`, **~7.7–8.3x faster** than Python 3.12) from **`291–356 B`** `BIRC` exec payloads — bit-identical across interpreter == `BIRC` VM == LLVM ELF == Rust == Python.
- **Verify Latency & Payload Size:** `binaric check` completes in **`1.053 ms`** (`15x–169x` faster than `node --check`, `py_compile`, and `rustc`); `BIRC` bytecode payloads are **`213–292 B`** and stripped native ELFs are **`14.6 KB`** (**25.4x smaller** than stripped `rustc -O`).
- **`N = 50` Cloud Refactor & Effect Isolation:** Updating `route_score` touches **`O(1)` (`200 B` / `~50 tok`)** and propagates across all `50` handlers in **`83.72 ms`**, while structurally rejecting **`25 / 25`** pure effect leaks (`0` silent leaks vs exit-`0` leaks in both `rustc -O` and Python).
- **Live Controlled LLM Trials (`v0.2`–`v0.4`):**
  - **Core & Store Refactor (`v0.3-alpha`, `100% PASS`):** Fast-tier subagents achieved **`0` edit rejections** in graph sessions, **43%–60% fewer tool calls** (`8` vs `14` Rust / `20` Python) in the 10-handler store refactor, and with `apply-batch` + `--compact` cut greenfield session `WorkTok` by **`48.9%`** (`35.6K -> 18.2K`) while matching Rust/Python's **5 turns** (`12.0s`) on Trial B's surgical capability edit.
  - **Real-World Cloud Lambda LLM Benchmark (`v0.3` -> `v0.4`, 20 runs across 2 model tiers, `100% PASS`):** Across Trial D (`api_handler` dual-key rotation + `429`), Trial E (`12`-Lambda fleet isolation), and Trial F (greenfield `webhook_gate`), `v0.4` (`not`/`and`/`or`, auto-capturing `if` sugar, `@name` calls, `@prev`) drove `fast_tier` IR/verify errors to **`0`**, cut output tokens by **`23.0%–37.2%`** and Trial D `WorkTok` by **`-35.1%`** (`42.1K -> 27.3K`), while cutting `fast_tier` fleet tool calls by **~30%–36%** vs Node/Python and booting the resulting Lambdas **21x–31x faster** at **`3.6 MB` RSS**.
  - **Tiered Skill & Sugar Trials (`v0.20`–`v0.20b`, 45-sandbox suites):** Compact skill cards, repeatable `--op` / `--topic`, surface sugar, and sharper diagnostics — full tables in [`BENCHMARKS.md` §5.7–5.8](BENCHMARKS.md).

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

- [Manifesto.md](Manifesto.md) — Core vision, design principles, and architecture overview
- [SPEC_v0.1.md](SPEC_v0.1.md) — Formal v0.1 specification (`⊢_edit` / `⊢_commit`, `CaptureOuter`, canonical hashing, §8 EBNF)
- [BEDROCK_CONTRACTS.md](BEDROCK_CONTRACTS.md) — Harmonized `v0.5`–`v0.7` Bedrock contracts (`Bytes`, bitwise primitives, `Preserve` Tier-0 contracts, and `v0.6` design queue)
- [BUNDLE_v0.1.md](BUNDLE_v0.1.md) — Harmonized single-file `.bnr` bundle format specification (`ROOTS`, `INDEX`, `OBJECTS`, `IMPORTS`, ancillary sidecars, and fail-closed verification steps)
- [PACKAGE_FORMAT_v0.1.md](PACKAGE_FORMAT_v0.1.md) — Signed package & catalog wire format (`record.pkg.json`, catalog snapshots, HTTPS mirror layout, `served_by` provenance) backing `binaric pkg`
- [SEALED_KEYS_v0.19.md](SEALED_KEYS_v0.19.md) — Design spec for `Cap<KeyStore>`, CNSA 2.0 primitives, and pure-Rust TPM 2.0 sealed keys
- [LIBRARY_COOKBOOK.md](LIBRARY_COOKBOOK.md) — Idioms and packaging checklist for pure Binaric Canon libraries
- [GRAPH_JSON_v1.md](GRAPH_JSON_v1.md) — Canonical `--graph-json` (`schema_version = 1`) export contract for the RVSDG visualizer / IDE (`tools/viewer/`)
- [`grammars/binaric.gbnf`](grammars/binaric.gbnf) — `llama.cpp` GBNF syntax grammar for bare and ```` ```sexpr ````-fenced Binaric programs (sync-tested against `binaric skill --inventory`)
- [BENCHMARKS.md](BENCHMARKS.md) — Reproducible benchmarks across systems performance, refactor scaling, live HTTP Cloud Functions, Cloud Lambda LLM coding trials, and Embedded RV32 QEMU execution
- [`benchmarks/`](benchmarks/) — Benchmark harness scripts (`run_systems_bench.py`, `run_lambda_bench.py`, `run_refactor_scaling.py`, `run_embed_bench.py`, `run_buf_bench.py`, `setup_llm_sandboxes.py`, `parse_transcripts.py`, `setup_lambda_llm_sandboxes.py`, `eval_lambda_llm_trials.py`) and JSON results ([`benchmarks/results/`](benchmarks/results/))
- [`crates/binaric-embed/`](crates/binaric-embed/src/lib.rs) — Zero-dependency `#![no_std]` XIP `BIRC` v1 VM and capability-safe `OtaSlotManager` for microcontrollers
- [`crates/binaric-crypto-rt/`](crates/binaric-crypto-rt/) — Post-quantum & CNSA 2.0 crypto runtime (`ML-DSA-87`, `ML-KEM-1024`, `Ed25519`, `ECDSA P-384`, `AES-256-GCM`, `SHA-256/384/512`, `HMAC`, `HKDF`, gzip, and pure-Rust TPM 2.0 `KeyProvider`)
- [`crates/binaric-runtime/`](crates/binaric-runtime/) — Portable standalone `.bnr` / `.birc` runtime binary
- [`crates/binaric-ui/`](crates/binaric-ui/) — Window shell for UI apps, and the launcher a double-clicked `.bnr` opens: shows the signer, advisories and requested capabilities before anything runs
- [`firmware/`](firmware/) — Bare-metal RISC-V32 QEMU Rust firmware (`rv32-qemu` + `vm_size_probe`), freestanding native C (`-Os`) baseline (`c-baseline`), and ESP32-S3 Xtensa firmware (`esp32s3`)
- [`src/ir.rs`](src/ir.rs) — RVSDG IR, types, `EffectMask`, `NodeBlueprint`, and region locality primitives
- [`src/check.rs`](src/check.rs) — `check_edit` and `check_commit` verifiers
- [`src/hash.rs`](src/hash.rs) — Intra-region DCE, fixed-point CSE, port-ordered Kahn's sort, BLAKE3 hashing, and bounded `decode_canonical_bytes` / `decode_and_verify_canonical`
- [`src/edit.rs`](src/edit.rs) — Hole-aware `Editor`, `SpliceEdge`, undo trail, live masks, and `EditTrace` replay
- [`src/batch.rs`](src/batch.rs) — Transactional `apply_batch_script` engine for the symbolic graph-edit DSL (with `$name` bindings) and JSON `EditOp` arrays
- [`src/interp.rs`](src/interp.rs) — Direct region-walking interpreter with live `TokenTracker` capability enforcement (`Cap<Stdout>`..`Cap<Listener>`, `Preserve`/`MintDerived`/`Destroy`) and fuel bounds
- [`src/os_host.rs`](src/os_host.rs) — `OsHost` implementing Linux `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` rooted FS containment and attenuated TCP/UDP/DNS networking (`NetPolicy`)
- [`src/sexpr.rs`](src/sexpr.rs) — Canonical typed S-expression printer + `v0.6a` parser (`#x"..."` byte literals, `not`/`and`/`or`, auto-capturing `if`/`then`/`else` + `match`/`arm` sugar, `(sum ...)`/`inject`, and store-resolved `@name` / `#prefix` calls)
- [`src/store.rs`](src/store.rs) — Content-addressed `.bin`-first `.binaric/` object store (`HASH_FORMAT_VERSION = 3`, per-name `names/*.ref` layout v2 + `upgrade-layout`, `Store::migrate`, `Store::gc`, `unbind_name`), prefix/`@prev` resolution, name manifests, `CallTargetResolver`, selective/bulk propagation (`propagate_many`), and 3-way merge
- [`src/diff.rs`](src/diff.rs) — Semantic subgraph diff engine (`binaric diff`) over git refs, bundles, and stores, with effect/cap widening checks and git textconv support
- [`src/project.rs`](src/project.rs) — `binaric.json` project manifest loading, `project check|test|build|import-dir|export-sexpr`, and byte-reproducible unsigned `.bnr`/`.birc`/ELF builds
- [`src/pkg.rs`](src/pkg.rs) — Signed package & catalog lifecycle (`binaric pkg record|catalog-add|catalog-export|import-local|search|get|status|check-update`), equivocation tracking, fork detection, and `served_by` provenance
- [`src/pkg_http.rs`](src/pkg_http.rs) — HTTPS mirror transport for `pkg` (refuses `file://` and non-http(s) redirects, rejects CRLF, fixes redirect paths)
- [`src/skill.rs`](src/skill.rs) — Compiler-verified LLM agent guide generator (`binaric skill --guide|--write|--check`) emitting `tools/skill/SKILL.md`
- [`src/bundle.rs`](src/bundle.rs) — Single-file `.bnr` bundle format (`BINARIC\0` v1, high-bit core/ancillary split, `OBJECTS`-relative `INDEX`, shared `derive_root_imports`, `export`/`import`, and fail-closed verification)
- [`src/graph_json.rs`](src/graph_json.rs) — Single-source-of-truth `--graph-json` (`schema_version = 1`) serializer across bundles, stores, sessions, and `.sexpr` files with `trace_emit` provenance coordinates
- [`src/blake3_ref.rs`](src/blake3_ref.rs) — Pure white-box RFC BLAKE3-256 reference implementation as a 10-subgraph pure RVSDG closure (`blake3_hash` + helpers), fitting within `#![no_std]` `binaric-embed` XIP bounds
- [`src/fastpath.rs`](src/fastpath.rs) — Hash-pinned native fast-path registry (`lookup_fastpath` / `matches_fastpath_sig`) substituting exact reference-graph `SubgraphHash` calls in `BIRC` and LLVM backends while keeping the interpreter and XIP VM as ground-truth oracles
- [`src/bytecode.rs`](src/bytecode.rs) — Compact `BIRC` v1 bytecode compiler (liveness-based register allocation), flat register VM (with optional hash-pinned fast-path dispatch), runtime capability checks, and `CrashProvenance` source maps
- [`src/llvm.rs`](src/llvm.rs) — Transitive call discovery, LLVM 18 opaque-pointer IR lowering with hash-pinned fast-path stubs and provenance comments, and `clang -O2` compilation
- [`src/llvm_shim.c`](src/llvm_shim.c) — Standalone C99 capability ledger, bump-arena, `openat2` rooted FS, TCP/UDP/DNS runtime shim, and RFC BLAKE3-256 native fast-path for LLVM 18 ELF binaries
- [`src/cloud.rs`](src/cloud.rs) — Transitive CBOM attestation, `--allow`/`--deny` policy checks, persistent `CloudRuntime`, 4-subgraph `api_handler` demo, and stdlib HTTP/1.1 micro-runner (`serve_http`)
- [`src/embed_demo.rs`](src/embed_demo.rs) — MCU control/filter subgraph demos (`compute_duty`, `control_tick`, `sensor_filter`) and `.birc` firmware fixture exporter (`binaric embed`)
- [`src/main.rs`](src/main.rs) — CLI (`demo`, `check [--store] [--graph-json]`, `run <.sexpr|.bnr> [--no-fastpath]`, `replay`, `step`, `session` + `apply-batch`/`--compact`/`show --graph-json`, `store` + `put -`/`show --graph-json`/`export`/`import`/`init-blake3`/`migrate`/`upgrade-layout`/`gc`/`unbind`, `diff`, `git` + `init`/`textconv`, `project`, `bundle` + `verify`/`inspect --graph-json`, `pkg`, `skill`, `bytecode`, `emit-ll`, `compile`, `fastpaths`, `bench-backends`, `cloud`, `embed`)
- [`tests/acceptance.rs`](tests/acceptance.rs) — v0.1 acceptance suite
- [`tests/phase2b.rs`](tests/phase2b.rs) — Phase 2B store, selective propagation, multi-capability isolation, and 3-way merge suite
- [`tests/phase2c.rs`](tests/phase2c.rs) — Phase 2C 3-way differential equivalence, `BIRC` roundtrip, crash provenance, and native compile suite
- [`tests/phase2d_ergonomics.rs`](tests/phase2d_ergonomics.rs) — Phase 3A (`v0.3-alpha`) CLI batch DSL, compact mode, stdin store, and bulk propagation suite
- [`tests/phase3b_cloud.rs`](tests/phase3b_cloud.rs) — Phase 3B (`v0.3`) 3-way `api_handler` equivalence, CBOM policy enforcement, live TCP `cloud serve`, and `cloud demo` suite
- [`tests/phase4_ergonomics.rs`](tests/phase4_ergonomics.rs) — Phase 4 (`v0.4`) `not`/`and`/`or`, auto-capturing `if`/`then`/`else` soundness, `@name`/`#<prefix>`/`@prev` store resolution, and legacy hash compatibility suite
- [`tests/phase5_embed.rs`](tests/phase5_embed.rs) — Phase 5 (`#![no_std]` Embedded) 4-way equivalence, pure unrestricted hot-swap, quiescent capability-boundary OTA swap, and adversarial OTA guard suite
- [`tests/phase6_v05_bytes.rs`](tests/phase6_v05_bytes.rs) — Phase 6 (`v0.5` Byte Foundation) multi-port CSE, 4-way equivalence across all 14 new primitives, white-box `hex_encode` + IEEE `crc32_ieee`, all 7 Tier-0 `Preserve` Bedrocks, piped binary ELF stdio, and `hello_loop` backwards compatibility
- [`tests/phase7_v06a_sums.rs`](tests/phase7_v06a_sums.rs) — Phase 7a (`v0.6a` Hash Flag Day & Sum Types) `v1 -> v2` `UnsupportedHashVersion` + `Store::migrate`, linear Sum/`Match` soundness, auto-capturing `match`/`arm` sugar, `CaptureOuter` into `Match` arms, 4-way differential equivalence across N-ary/nested/cross-subgraph/linear sums, LLVM entry alloca hoisting, and warning-free C99 `-Wall -Wextra -Werror` shims
- [`tests/phase7_v06b_tier1.rs`](tests/phase7_v06b_tier1.rs) — Phase 7b (`v0.6b`) `CapLaw` soundness, 4-way `trace_emit` + stream/stdin/stderr close, real Linux `openat2` rooted FS + adversarial escape suite, and TCP/UDP/DNS + `NetPolicy` attenuation
- [`tests/phase8_v06c_bundle.rs`](tests/phase8_v06c_bundle.rs) — Phase 7c (`v0.6c`) bounded `decode_canonical_bytes` + mutation fuzz, `.bin`-only store + split `history/*.log`, shared `IMPORTS` / `cloud` capability fix, exhaustive `.bnr` container hygiene negatives, `--graph-json` v1 + `trace_emit` provenance contract, and CLI `store export`/`import`, `bundle verify`/`inspect`, `cloud`, & default-deny `run` suite
- [`tests/phase9_v06d_blake3_fastpath.rs`](tests/phase9_v06d_blake3_fastpath.rs) — Phase 7d (`v0.6d`) 6-way RFC BLAKE3-256 reference-graph equivalence (`0..4097 B`, including `#![no_std]` XIP VM), hash-pinned `BIRC`/`LLVM` fast-path substitution, single-node edit miss fallback, `-Wall -Wextra -Werror` C99 shim verification, and CLI `.bnr` `compile`/`emit-ll`/`bytecode`/`fastpaths`/`store init-blake3` suite

---

## Roadmap

- **Phase 1 — Verifiable Core (`v0.1`, done):** RVSDG core IR, `⊢_edit` / `⊢_commit`, masked hole-aware editor, deterministic BLAKE3 hashing, direct interpreter, round-tripping typed S-expressions, and interactive `step` harness.
- **Phase 2 — Storage, Tooling & Native Compilation (`v0.2`, done):** `.binaric/` content-addressed object store with Unison-style selective propagation and 3-way manifest merges, stateful `session` editing with `SpliceEdge`, multi-capability isolation (`Cap<Stdout>` + `Cap<Kv>`), compact `BIRC` v1 bytecode VM with `CrashProvenance` source maps, and LLVM 18 opaque-pointer native ELF compilation verified 3-way equivalent.
- **Phase 3A — Agent Graph-Edit Ergonomics (`v0.3-alpha`, done):** Transactional symbolic batch DSL (`session apply-batch`), `--compact` snapshots, stdin S-expr input (`store put -`), and bulk `--only-compatible` propagation (`-48.9%` greenfield LLM session tokens).
- **Phase 3B — Cloud Functions / Lambda Runtime (`v0.3`, done):** `Cap<Secret>`, `Cap<Clock>`, and `Cap<Http>` capabilities across all 3 execution backends, transitive BLAKE3 CBOM attestation with `--allow`/`--deny` policy gates, and the stdlib HTTP/1.1 micro-runner (`binaric cloud`).
- **Phase 4 — Language & Agent Ergonomics (`v0.4`, done):** Boolean prims (`not`/`and`/`or`), auto-capturing `if`/`then`/`else` `Gamma` sugar, `@name` / `#prefix` store calls, and `<name>@prev` propagation — driving `fast_tier` Cloud Lambda IR/verify errors to **`0`** (`-23%` to `-37%` `OutTok`).
- **Phase 5 — Embedded `#![no_std]` XIP VM & Quiescent OTA Hot-Swap (`done`):** Zero-alloc `#![no_std]` `binaric-embed` crate (`25.3 KB` Flash / `4.6 KB` static SRAM on `riscv32imc`), bare-metal `qemu-system-riscv32` firmware (`rv32imac`), `242–393 B` pure/quiescent-boundary OTA swaps, and Pillar 6 benchmark vs freestanding C (`-Os`).
- **Phase 6 — `v0.5` Byte Foundation & Tier-0 `Preserve` Bedrocks (`done`):** `Type::Bytes` (`#x"..."` hex literals), multi-output CSE + 14 bitwise/bytes/UTF-8 prims (`bitor`/`bitxor`/`bitnot`/`shl`/`shr_u`/`shr_s`, `bytes_*`, `str_as_bytes`/`str_from_bytes`), white-box `hex_encode` & IEEE `crc32_ieee` (`0xCBF43926`) verified 4-way identical (`Interp == std BIRC == LLVM 18 ELF + C99 bump-arena == #![no_std] XIP VM`), and all 7 `Preserve` Bedrock contracts (`kv_lookup`, constant-time `secret_eq`, `mono_now_ns`, `sleep_ms`, `stream_read`, `stream_write`, `stderr_write`).
- **Phase 7a — `v0.6a` Hash Flag Day & General N-ary Sum Types (`done`):** `HASH_FORMAT_VERSION = 2` (`"binaric-rvsdg-v0.6"`, canonical contract IDs + `Store::migrate` CLI/API), first-class N-ary `Type::Sum` (`Inject`/`Match`, linear iff any variant carries a linear field, auto-capturing `(match ... (arm ...))` sugar, `CaptureOuter` through `Match`), and BIRC `FLAG_SUM_TYPES` (`1 << 2`) across all 4 backends (`Interp == std BIRC == LLVM 18 ELF == #![no_std] XIP VM`, RV32 QEMU peak stack `19,044 B`).
- **Phase 7b — `v0.6b` Derived Capabilities, `CapLaw`, Tier-1 FS/NET & Provenance Tracing (`done`):** Static + runtime `CapLaw` (`Preserve` / `MintDerived` / `Destroy`) with 1-to-1 live capability ledger enforcement (`TokenTracker`, `#![no_std]` tombstone `TokenLedger` on BIRC opcode `31`, and C99 `g_caps[]`), plus 29 Tier-0/1 Bedrock contracts (`trace_emit` with provenance + `BINARIC_TRACE_OUT`, `stream_close`/`stdin_close`/`stderr_close`, `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` rooted `fs_*`, and `NetPolicy`-attenuated `net_*`/`conn_*`/`udp_*`) verified across all 4 backends (`112/112` tests passing, RV32 QEMU peak stack `19,044 B`).
- **Phase 7c — `v0.6c` `.bnr` Bundle Format, Canonical Decoder & `.bin`-First Store (`done`):** Bounded `decode_canonical_bytes` + canonical fixed-point verification, `.bin`-first `Store::get` with split `.binaric/history/*.log`, shared least-privilege `IMPORTS` derivation (`cloud.rs` fix), portable `.bnr` bundles (`store export`/`import`, `bundle verify`/`inspect`, magic-sniffed `binaric run` with default-deny authority grants, and `cloud` bundle support), and canonical `--graph-json` v1 export with zero new external crates (`119/119` tests passing, RV32 QEMU peak stack `19,044 B`).
- **Phase 7d — `v0.6d` White-Box BLAKE3 Reference Graph, Hash-Pinned Fast-Paths & `.bnr` Native Compilation (`done`):** Arbitrary-length pure 10-subgraph RFC BLAKE3-256 reference graph (`src/blake3_ref.rs`, fitting within `#![no_std]` `binaric-embed` limits), hash-pinned native fast-path dispatch (`src/fastpath.rs` in `BIRC` + LLVM C99 shim with `--no-fastpath` toggle and automatic single-node-edit fallback), `binaric store init-blake3` / `binaric fastpaths`, and direct `.bnr` `--root` compilation on `compile` / `emit-ll` / `bytecode` (`123/123` tests passing).
- **Phase 8a — `v0.7a` Sealed Crypto, Family-Typed Caps & Signed `.bnr` Bundles (`done`):** New `binaric-crypto-rt` crate (ML-DSA-87 FIPS 204, Ed25519, AES-256-GCM, HMAC-SHA256, SHA-256, RNG; keys stay opaque host handles), BIRC cap encoding widened to `(family, param)` (`FLAG_PARAM_CAPS`, set only when a program uses a parameterized cap, so older hashes and images are unchanged), `Cap<Key<alg>>` / `Cap<PublicRng>` / `KeyRng` / `NonceCounter`, and the `CRYPTO` effect (every sealed contract, including `sha256` and `verify_*`, carries it). `.bnr` `SIGNATURES` (`0x8002`) are now real: **ML-DSA-87 is the default signer**, Ed25519 is optional. CLI: `binaric bundle keygen [--alg ml-dsa-87|ed25519] -o <prefix>`, `bundle sign <f.bnr> --key <k.bkey.json>`, `bundle verify|run|store import --trust <k.bpub.json> [--require-signed]`; crypto caps need `--allow-crypto` on `run`. Verified across `Interp == BIRC == LLVM ELF (+ libbinaric_crypto_rt) == #![no_std] XIP VM`.
- **Phase 8b — `v0.7b`–`v0.7c` Hardware Tier, Peripherals & Signed `BOTA` OTA (`done`):** `HW`/`RAW` effect tiers (bits 8/9; `RAW` reserved, deny-by-default), `NodeKind::PeriphCall { op, param }` (`gpio_set`/`gpio_get`, `pwm_set`, `i2c_xfer`, `spi_xfer`, `tone_play`, `led_write`, `touch_read`, `fill_rect`, `file_read`/`file_write`, `draw_text`), pure `seq` ordering barrier (`NodeKind::Seq`, canonical tag 10), device policy enforcement ([`devices/`](devices/), `binaric device check`, `run --policy`), signed ESP32-S3 firmware OTA updates (`BOTA`, `binaric ota sign`/`verify`, ML-DSA-87 / Ed25519 verified inside `#![no_std]` `OtaSlotManager`), and live ESP32-S3 hardware validation (`phase11`–`phase16`).
- **Phase 9 — `v0.8a` Linear Byte Buffers `Buf` (`done`):** Linear mutable `Type::Buf` excluded from sums, 8 byte-buffer prims (`buf_new`, `buf_of_bytes`, `buf_len`, `buf_get`, `buf_set`, `buf_write`, `buf_read`, `buf_freeze`) verified across `Interp == BIRC == LLVM == #![no_std] XIP VM` (`phase17`).
- **Phase 10 — `v0.8b` Sealed TLS 1.3 (`done`):** `Cap<Tls>` sessions (`tls_connect`, `tls_accept`, `tls_read`, `tls_write`, `tls_close`) over `Cap<Conn>` with `[net crypto]` effect tracking across interp, BIRC, and LLVM runtime (`phase18`, `phase18b`).
- **Phase 11 — `v0.9a` Structured Fork-Join `par` (`done`):** `NodeKind::Par` partitioning linear capabilities disjointly across parallel branches—concurrent worker threads on `OsHost`, deterministic sequential schedule on `RecordingHost` and stop-at-first-failure on `#![no_std]` embed (`phase19`–`phase19d`).
- **Phase 12 — `v0.9b` `Cap<Sched>`, Detached `spawn` & `Bytes` Channels (`done`):** `spawn`, MPSC-style linear `Tx`/`Rx` byte channels (`chan_new`, `tx_dup`, `chan_send`, `chan_recv`, `tx_close`, `rx_close`), and deterministic `EDEADLK` deadlock detection (`phase20`–`phase20e`).
- **Phase 13 — `v0.10` `env` / `proc` / `Child` & Compiler Skill Generator (`done`):** Allowlisted `Cap<Env>` + `env_get`, allowlisted `Cap<Proc>` + `proc_spawn` + linear `Cap<Child>` process management, and compiler-verified `binaric skill --write` / `--check` (`tools/skill/SKILL.md`, `phase21`–`phase21b`).
- **Phase 14 — `v0.11` Carrying Channels `Tx:F` / `Rx:F` & Timers (`done`):** Monomorphic capability-transferring channels over `conn`, `listener`, `file`, `child`, `tx`, and `rx` under `CapLaw::Hand`, plus `chan_send_after` monotonic timers (`phase22`–`phase22c`).
- **Phase 15 — `v0.12` Shared Receive Queues `rx_dup` (`done`):** Receiver-side mirror of `tx_dup` (`rx_dup`, `rx_dup_F`) with reference-counted FIFO unicast delivery and per-channel deadlock counts.
- **Phase 16 — `v0.13` Parametric Typed Channels `Tx<T>` / `Rx<T>` (`done`):** Recursive `ResourceId::{TxT,RxT}(Box<Type>)` and `HASH_FORMAT_VERSION = 3` (`"binaric-rvsdg-v0.13"`), `NodeKind::ChanTyped` (BIRC op `35`, `(cap (tx_t T))` / `(cap (rx_t T))` / `(typed <op> <T> ...)`), recursive `CapLaw` multiset over arbitrary linear/copy `Sum`s, Cloud CBOM + `IMPORTS` tracking, and `Editor`/`batch`/`graph_json` parity (`phase23`).
- **Phase 17 — `v0.14` / `v0.14.1` Async on the Device & Interrupt Wakeup (`done`):** Explicit `FrameStack` resumable `#![no_std]` VM (`phase21`), in-VM cooperative tasks/channels/timers with slice compacting collector and deadlock detection (`phase23`–`phase23b`), typed hardware event watchers (`gpio_watch_t`, `touch_watch_t`, `stdin_watch_t`, `chan_send_after_t`, `phase24`–`phase24b`), no `Pending<T>`, verified on ESP32-S3 silicon (`events_loop`) with `waiti` interrupt wakeup at 6 wakes/min idle (`phase25`).
- **Phase 18 — `v0.15`–`v0.18` HTTP, CLI & Canon Ecosystem (`done`):** Total `/2` destructors (`v0.15`), `fs_stat/2` mtime + `conn_peer_addr` + pure `gzip_compress`/`gzip_decompress` (`v0.16`), `conn_set_timeouts` (`v0.17`), `(cap args)` on native ELFs + `cli_args` in `project test` (`v0.18`), store layout v2 + `gc`/`unbind`, `binaric git init|textconv`, `binaric diff`, `binaric project`, signed package catalog (`binaric pkg`), `pkg pin`/`sync`, and Canon directory search by default.
- **Phase 19 — `v0.19a`–`v0.19e` CNSA 2.0 & Pure-Rust TPM 2.0 Sealed Keys (`done`):** `SHA-384/512`, `HMAC-SHA384/512`, `ML-KEM-1024`, sealed `HKDF`, `Cap<KeyStore>`, `key_open_*`/`key_release_*/2`, `--profile cnsa-2.0`, `binaric key create|info|attest`, salted TPM 2.0 parameter encryption with SRK pinning, and DA-protected `authValue` / PCR policies with zero `libtss2`.
- **Phase 20 — `v0.20` ECDSA P-384, Hardening, Models & Live Dogfood (`done`):** Narrow `ECDSA P-384` + sealed-key `tls_accept_with_key` (`v0.20a`), tiered `binaric skill --compact/--op/--topic` + surface sugar + sharper diagnostics (`v0.20b`), hardened `binaric-embed` (`read_type` depth bound, signature-before-validate OTA, O(1) linearity bitmask, `no_std` SHA-256 structural hashes, iterative `reclaim_slot`, backward-branch fuel lockstep — `#7–#10`), [`grammars/binaric.gbnf`](grammars/binaric.gbnf) + inventory sync test, open fine-tuned Qwen2.5-Coder 7B & 14B models ([`CATCamp`](https://huggingface.co/CATCamp)), and [`bhttpd`](https://github.com/lpreimesberger/bhttpd) serving [binariccanon.com](https://binariccanon.com/).
- **Next (`v0.21+`):** Signed messaging envelope (`binaric-msg-v1`, [#2](https://github.com/lpreimesberger/Binaric/issues/2)), hash-exact Canon cell retractions ([#11](https://github.com/lpreimesberger/Binaric/issues/11)), third-party signed advisories with executable witnesses ([#13](https://github.com/lpreimesberger/Binaric/issues/13)), ML-KEM-1024 private vulnerability disclosure ([#14](https://github.com/lpreimesberger/Binaric/issues/14)), opt-in ESP32 light sleep, DWARF native crash provenance, and native hierarchical graph models.

---

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.