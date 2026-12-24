# Checkpoint — 2026-12-14

Where Binaric stands after the package / git / project / diff run (signed package & catalog, `binaric git`, `binaric diff`, `binaric project`, store layout v2 + `gc`/`unbind`) landed on top of `v0.14` / `v0.14.1` async + interrupt wakeup (`v0.9a` through `v0.14.1`). The design source of truth is still `BEDROCK_CONTRACTS.md`; the package wire format is `PACKAGE_FORMAT_v0.1.md`; the LLM agent guide is `tools/skill/SKILL.md`. This file is a bookmark for picking the work back up.

## Shipped this run

| Release | What | Commits |
| :--- | :--- | :--- |
| v0.9a | `par`: structured fork-join. Linearity partitions caps between branches, so there are no data races by construction. | `96af4dc` docs, `3a624e1` |
| v0.9b | `Cap<Sched>`; `Bytes` channels with linear `Tx`/`Rx`; detached `spawn`; deadlock returns `EDEADLK` instead of hanging. | `35e909a`, `c38e0e1` docs, `9aaf6a4` |
| v0.10 | `env_get` over an allowlisted snapshot; `proc_spawn` with an absolute-path exec allowlist, no shell, explicit environment. | `f0d178b` docs, `002b928` + `6d43487` |
| v0.11 | Carrying channels `Tx:F`/`Rx:F` move one cap per message (`conn listener file child tx rx`) under the new `Hand` law; `chan_send_after` timers; `select` is fan-in, not a primitive. | `1445cf3` docs, `c54c31d`, `0dfc753` |
| v0.12 | `rx_dup`: shared receive queues — several receivers on one queue, for a worker pool without a dispatcher. | `2a5d1d3` docs, `a3cd54b` |
| v0.13 | Parametric typed channels `Tx<T>`/`Rx<T>` (`ResourceId::{TxT,RxT}(Box<Type>)`, `HASH_FORMAT_VERSION = 3`, `NodeKind::ChanTyped`, BIRC op 35, `(cap (tx_t T))` / `(cap (rx_t T))` / `(typed ...)`, CBOM/IMPORTS, skill, editor/batch parity). | `0d985b1`..`151b5f4` + v0.13 completion commit |
| v0.14 | Async on the device: resumable VM, cooperative tasks with channels, timers and the deadlock rule on the ESP32, typed hardware watchers. No `Pending<T>`. | `28cfc94`, `0e4b0eb` docs, `7f5639e`, `6500fa8`, `0ec8e9e`, `ba1f9bb`, `079bf4f`, `f403202` |
| v0.14.1 | Interrupt wakeup on ESP32-S3 (`waiti` halt, GPIO0/GPIO17 touch INT/USB-RX/alarm ISRs, 6 wakes/min idle), plus `ctrl_1000` hot-path recovery and CI `espup` cache/token fixes. | `2eb11dd` docs, `fd50252`, `2b2630b`, `998b8c6`, `ae0daf3`, `f14768a` |
| v0.15 | Total destructors: `/2` closes for every Destroy contract except `child_wait` (`[Cap<C>] -> [Bool ok, I64 err]`, host always releases the handle). `CapLaw::DestroyTotal`, BIRC ops 110..=136, typed ops 11/12. HASH_FORMAT_VERSION unchanged. | uncommitted |
| v0.16 | Additive bedrocks for HTTP servers: `fs_stat/2` (epoch-ms mtime), `conn_peer_addr`, pure `gzip_compress` / `gzip_decompress` (capped, deterministic; shared `binaric-crypto-rt` code). BIRC ops 137..=140, contract table append-only, HASH_FORMAT_VERSION unchanged. | uncommitted |

## Shipped since `v0.14.1` (this run)

| Area | What | Commits |
| :--- | :--- | :--- |
| store layout v2 + gc + unbind | Per-name `names/*.ref` layout v2 (`HASH_FORMAT_VERSION = 3` unchanged), shared layout-consistency check + orphaned-name detection, optional `write_sexpr_cache`, `Store::gc` (roots = names + history, follows `call_targets` edges), `store upgrade-layout`, `store gc [--dry-run] [--prune-history]`, and `store unbind <name>` (alias `rm`) so probe/scratch names no longer stick around in `.binaric`. | `7096e78`, `90ef186`, `b9f2dee` |
| git workflow | `binaric git init [--store <dir>] [--upgrade] [--no-sexpr-cache]` (layout v2 + idempotent `.gitignore`/`.gitattributes` + `diff.binaric.textconv`) and `binaric git textconv` (byte-driven `.bnr`/`.bin` decode so git diffs read as `.sexpr`). | `a1fe269` |
| semantic diff | `binaric diff <old> <new>` across git refs / `.bnr` bundles / stores / single subgraphs, with `--format`, `--sexpr`, `--deny-effect-widening`, and `--git-store <path>`; CI PR-diff job dogfoods it against the shared `CARGO_TARGET_DIR` binary. | `657b07f`, `49f1fda`, `23c013c`, `8b1e4d7` |
| project | `binaric.json` manifest + `binaric project check|test|build|import-dir|export-sexpr`; validates transitive closures and `birc`/`bundle`/`elf` targets, builds unsigned `.bnr`/`.birc`/ELF byte-reproducibly (never signs, never mutates `.binaric/`). | `352aaf0`, `9d7fecf` |
| pkg | Signed package & catalog (`PACKAGE_FORMAT_v0.1.md`): `binaric pkg record|catalog-add|catalog-export|import-local|search|get|status|check-update`, HTTPS mirror transport (`pkg_http` refuses `file://` and non-http(s) redirects, rejects CRLF), equivocation tracking + fork detection (tip-aware: linear sequence gaps are not forks), `served_by` provenance, policy + `--effect` gates, and `pkg get --id <bundle_id> --mirror <url>` without `--index`. | `b774383`..`3b5cc8c` + `ed4f73a`, `d5859cc`, `9a72160`, `3b88136` |
| skill | `binaric skill` guide regenerated from the compiler; `tools/skill/SKILL.md` now covers author/check/store/run/diff/package, plus clarified parser/linearity diagnostics. | `dd262c1`, `c36b3f6` |

Fixes made along the way:
- `OsHost` had inherited the trait's no-op clock: `sleep_ms` did nothing and `mono_now_ns` read 0 under `binaric run`. Both are real now (`0dfc753`).
- `skill.rs` clippy lints (`f14b25c`).
- `binaric-runtime run` takes `--allow-env`, `--allow-exec` and `--exec-cwd`, the same as `binaric run`.
- Both `binaric run` and `binaric-runtime run` take `--allow-sched`; before it, a bundle using `spawn` or channels could not be granted `Cap<Sched>`.
- `host_api_edges_reclaim_and_par_moves` (phase21b) was flaky: it killed `cat` after end of stdout but before the process had exited, getting 137 instead of 0 about one run in six. It now waits for the exit. One unexplained failure in 40 runs was seen right after the fix; 160 runs since were clean.
- Completed `v0.13` integration & bit-rot cleanup: added `TypeArena::is_empty`, canonical decode tag `13` (`ChanTyped`), `NodeKind::ChanTyped` in `derive_root_imports`/`derive_root_imports_from_map`/`audit_cloud_function`, recursive `check_type_well_formed` on `TxT`/`RxT` (rejecting empty sums and `Buf`), S-expr `(cap (tx_t T))`/`(cap (rx_t T))`/`(typed ...)`, `skill` generator & `tools/skill/SKILL.md` typed-channel table, `Editor::legal_ops` (`PrimOp::ALL`) + `NodeBlueprint::Seq` + `Editor::open_linear_types` + `batch` catch-up, and `interp`/`llvm` clippy cleanup.

Gates at this checkpoint: `cargo fmt --all -- --check`, `cargo fmt --manifest-path firmware/esp32s3/Cargo.toml -- --check` (also in CI), `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (551 passed, 0 failed), `cargo check -p binaric-embed --no-default-features`, `cargo run -- skill --check`, `cargo test --test bootstrap_oracle` (frozen corpus drift brake; bless rules in `tools/bootstrap/README.md`), and the ESP32-S3 firmware clippy + release build all pass. CI runs the same clippy/fmt under Rust `1.100.0` (local stable `1.89.0`).

## Engine support

| Feature | interp / BIRC on `OsHost` | `no_std` VM (ESP32) | LLVM |
| :--- | :--- | :--- | :--- |
| `par` | concurrent | sequential; stops at the first failing branch | refuses |
| `Bytes` channels, `spawn`, timers | concurrent, deadlock detection | cooperative tasks, in-VM channels and timers (v0.14) | refuses |
| typed watchers (`gpio`/`touch`/`stdin`, `chan_send_after_t`) | timer and stdin real; gpio/touch `ENOSYS` (scripted on `RecordingHost`) | real; interrupt wakeup (`waiti` halt on GPIO0, GPIO17 touch INT, USB-RX, alarm); polls touch only while finger down | refuses |
| env / proc | real | `ENOSYS` | refuses |
| carrying channels, timers | real | in-VM (v0.14 phase 2) | refuses |
| `rx_dup` (shared receive queues) | real | in-VM (v0.14 phase 2) | refuses |
| `Tx<T>`/`Rx<T>` typed channels | real (incl. linear `Sum` fan-in) | in-VM (v0.14 phase 2b) | refuses |
| v0.19a CNSA 2.0 primitives (`sha384`/`sha512`, `hmac_sha384/512`, `ml_kem_1024`, sealed `hkdf_*`; ops 144..=162) | real, shared `interp::eval_v019a_bedrock` | decodes and validates every op; `sha384`/`sha512` via `EmbedHost`; keyed ops answer `ENOSYS` | real (`libbinaric_crypto_rt.a`) |
| v0.19b `Cap<KeyStore>`, `key_open_*` / `key_release_*/2`, `file://` + `software://` slots, `--key-policy`, `--profile cnsa-2.0` (ops 163..=178) | real, shared `interp::eval_v019b_bedrock` | decodes and validates every op; `key_open_*` answers `ENOSYS` | real (`libbinaric_crypto_rt.a`, shim key flags) |
| v0.19c pure-Rust TPM 2.0 `KeyProvider` (`tpm2://`, `tpm2+swtpm://`), `.btpm` blobs, `binaric key create\|info\|attest` (no new ops) | real (`Tpm2KeyProvider`; swtpm suite + ignored live `/dev/tpmrm0` test) | `key_open_*` answers `ENOSYS` | real (same provider in `libbinaric_crypto_rt.a`, no libtss2) |
| v0.19d TPM salted parameter-encryption session (AES-CFB, ECDH+KDFe / RSA-OAEP salt, response-HMAC verification) on `Create` / `Unseal`, `.btpm` schema 2 `srk_name_hex` SRK pin (no new ops) | real (`tpm2.rs` + `tpm2_sess.rs`; swtpm wire-tap / tamper / pin tests; live `/dev/tpmrm0` test) | unchanged (`key_open_*` answers `ENOSYS`) | real (same provider in `libbinaric_crypto_rt.a`; new pure-Rust deps `p384`, `rsa`, `cfb-mode`, `aes`) |
| v0.19e TPM authValue-protected keys: `key create/attest --auth env:VAR\|file:PATH\|-`, slot URI `&auth=`, salted HMAC / policy (PolicyPCR+PolicyAuthValue) authorization sessions (authValue only inside HMAC / CFB keys, never in clear), DA-protected (no `noDA`), `.btpm` schema 3 `auth_required`, `--key-policy` `require_auth` (no new ops) | real (`tpm2.rs`; swtpm auth matrix, DA counter, lockout, wire-tap and require_auth tests; live `/dev/tpmrm0` test with correct auth only) | unchanged (`key_open_*` answers `ENOSYS`) | real (same provider in `libbinaric_crypto_rt.a`; `&auth=env:` / `file:` read in the running ELF) |
| v0.20a `KeyAlg::EcdsaP384` (wire 8) + `keygen\|sign\|verify_ecdsa_p384`, `key_destroy_ecdsa_p384/2`, `key_open\|release_ecdsa_p384`, `tls_accept_with_key` (ops 179..=185) | real (`interp::eval_v019a_bedrock` / `eval_tls_accept_with_key`; RFC 6979 A.2.6, Python `cryptography`, swtpm hw-native TPM key, sealed fallback, loopback TLS 1.3 with a vault-held key) | decodes; answers `ENOSYS` (`verify` too) | real (`binaric_rt_*_ecdsa_p384`, `binaric_rt_tls_accept_with_key` in `libbinaric_crypto_rt.a`; `p384` gains the `ecdsa` feature, no new top-level crate) |
| v0.21a capability-safe display-list UI: `(cap window)` (wire 29), effect `ui`, `ui_size\|set_title\|measure_text\|present\|poll_event` (ops 186..=190), BUI1 (`src/bui.rs`), `UiHost` (`src/ui.rs`) | real (`interp::eval_ui_bedrock`; `RecordingHost` scripted window; `OsHost::with_ui`; no real window backend yet) | decodes; answers `ENOSYS` | refused at compile (run as `.bnr` in binaric-ui) |

## Decided

- **ESP32 `par` errors stay stop-at-first-failure.** Std runs every branch and returns the lowest-index error. The device VM returns that same error and does not run later branches, so a failing `par` spends no more fuel than it was given. That is the permanent rule in `BEDROCK_CONTRACTS.md` §6, locked by `tests/phase19d_v09a_par_embed.rs` (`first_failing_branch_stops_the_par_on_embed`). Matching the std schedule would spend the fuel the device rule refuses to spend.
- **Skill → runner is in the tree.** `benchmarks/setup_lambda_llm_sandboxes.py` and `benchmarks/setup_llm_sandboxes.py` write `BINARIC_GUIDE.md` from `binaric skill --guide --effects …`. The lambda script still appends trial-only command notes. The sandboxes have not been regenerated.

## Open, smallest first

1. **Opt-in light sleep** (designed in BEDROCK §6, interrupt wakeup). v0.14.1 interrupt wakeup is done and verified on the board: the core halts with `waiti` and wakes on the BOOT edge, the touch INT (GPIO17), serial RX and the alarm. An idle minute is 6 wakes. Light sleep only pays off on battery and drops the USB console.

## Plans (untracked)

- `PACKAGE-PLAN.md` (Grok): implemented — the signed package & catalog run above (`PACKAGE_FORMAT_v0.1.md`, `binaric pkg`).
- `GIT-WORKFLOW-PLAN.md` (Grok): implemented — `binaric git init|textconv` + `binaric diff` + the CI PR-diff job.
- `SKILL-PLAN.md` (Grok): reviewed, with comments inline; `tools/skill/SKILL.md` has since been regenerated.
- `BOOTSTRAP-PLAN.md` (Grok): reviewed, with comments inline. Agreed to let it simmer until the IR stops changing. If anything starts early, it should be the stage-0 oracle corpus alone, as a drift brake on `hash.rs` and `bytecode.rs`.

## Working rules, for whoever picks this up

- Docs first: design section in `BEDROCK_CONTRACTS.md`, pushed, then build.
- Push with `git push origin HEAD:main`. Before pushing, run `git fetch` and check `git log HEAD..origin/main`. Never force-push.
- Stage only your own files; DeepSeek shares the tree. Restore `benchmarks/results/embed.json` after any bench run.
- Never commit `.bkey.json` files. Signing keys live in `~/.config/binaric/keys`.
- Keep the board silent. `BOOT_APP` is `Events` (the v0.14 watcher demo, verified on the board 2026-12-13); `Canvas` is the other silent mode.
