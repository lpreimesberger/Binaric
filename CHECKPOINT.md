# Checkpoint — 2026-12-13

Where Binaric stands after shipping `v0.14` / `v0.14.1` async + interrupt wakeup on top of the concurrency run (`v0.9a` through `v0.14.1`). The design source of truth is still `BEDROCK_CONTRACTS.md`. This file is a bookmark for picking the work back up.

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

Fixes made along the way:
- `OsHost` had inherited the trait's no-op clock: `sleep_ms` did nothing and `mono_now_ns` read 0 under `binaric run`. Both are real now (`0dfc753`).
- `skill.rs` clippy lints (`f14b25c`).
- `binaric-runtime run` takes `--allow-env`, `--allow-exec` and `--exec-cwd`, the same as `binaric run`.
- Both `binaric run` and `binaric-runtime run` take `--allow-sched`; before it, a bundle using `spawn` or channels could not be granted `Cap<Sched>`.
- `host_api_edges_reclaim_and_par_moves` (phase21b) was flaky: it killed `cat` after end of stdout but before the process had exited, getting 137 instead of 0 about one run in six. It now waits for the exit. One unexplained failure in 40 runs was seen right after the fix; 160 runs since were clean.
- Completed `v0.13` integration & bit-rot cleanup: added `TypeArena::is_empty`, canonical decode tag `13` (`ChanTyped`), `NodeKind::ChanTyped` in `derive_root_imports`/`derive_root_imports_from_map`/`audit_cloud_function`, recursive `check_type_well_formed` on `TxT`/`RxT` (rejecting empty sums and `Buf`), S-expr `(cap (tx_t T))`/`(cap (rx_t T))`/`(typed ...)`, `skill` generator & `tools/skill/SKILL.md` typed-channel table, `Editor::legal_ops` (`PrimOp::ALL`) + `NodeBlueprint::Seq` + `Editor::open_linear_types` + `batch` catch-up, and `interp`/`llvm` clippy cleanup.

Gates at this checkpoint: `cargo fmt --all -- --check`, `cargo fmt --manifest-path firmware/esp32s3/Cargo.toml -- --check` (also in CI), `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (457 passed, 0 failed), `cargo check -p binaric-embed --no-default-features`, `cargo run -- skill --check`, and the ESP32-S3 firmware clippy + release build all pass.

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

## Decided

- **ESP32 `par` errors stay stop-at-first-failure.** Std runs every branch and returns the lowest-index error. The device VM returns that same error and does not run later branches, so a failing `par` spends no more fuel than it was given. That is the permanent rule in `BEDROCK_CONTRACTS.md` §6, locked by `tests/phase19d_v09a_par_embed.rs` (`first_failing_branch_stops_the_par_on_embed`). Matching the std schedule would spend the fuel the device rule refuses to spend.
- **Skill → runner is in the tree.** `benchmarks/setup_lambda_llm_sandboxes.py` and `benchmarks/setup_llm_sandboxes.py` write `BINARIC_GUIDE.md` from `binaric skill --guide --effects …`. The lambda script still appends trial-only command notes. The sandboxes have not been regenerated.

## Open, smallest first

1. **Opt-in light sleep** (designed in BEDROCK §6, interrupt wakeup). v0.14.1 interrupt wakeup is done and verified on the board: the core halts with `waiti` and wakes on the BOOT edge, the touch INT (GPIO17), serial RX and the alarm. An idle minute is 6 wakes. Light sleep only pays off on battery and drops the USB console.

## Plans under review (untracked)

- `PACKAGE-PLAN.md` (Grok): harmonized after review round 1 with Claude and Deep (`0` new VM effects/entries; three-clock model over bundles, author sequences, and multi-head catalog snapshots).
- `SKILL-PLAN.md` (Grok): reviewed, with comments inline.
- `BOOTSTRAP-PLAN.md` (Grok): reviewed, with comments inline. Agreed to let it simmer until the IR stops changing. If anything starts early, it should be the stage-0 oracle corpus alone, as a drift brake on `hash.rs` and `bytecode.rs`.

## Working rules, for whoever picks this up

- Docs first: design section in `BEDROCK_CONTRACTS.md`, pushed, then build.
- Push with `git push origin HEAD:main`. Before pushing, run `git fetch` and check `git log HEAD..origin/main`. Never force-push.
- Stage only your own files; DeepSeek shares the tree. Restore `benchmarks/results/embed.json` after any bench run.
- Never commit `.bkey.json` files. Signing keys live in `~/.config/binaric/keys`.
- Keep the board silent. `BOOT_APP` is `Events` (the v0.14 watcher demo, verified on the board 2026-12-13); `Canvas` is the other silent mode.
