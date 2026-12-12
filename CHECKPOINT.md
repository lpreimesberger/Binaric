# Checkpoint — 2026-12-12

Where Binaric stands after the concurrency run (v0.9a through v0.11). The design source of truth is still `BEDROCK_CONTRACTS.md`. This file is a bookmark for picking the work back up.

## Shipped this run

| Release | What | Commits |
| :--- | :--- | :--- |
| v0.9a | `par`: structured fork-join. Linearity partitions caps between branches, so there are no data races by construction. | `96af4dc` docs, `3a624e1` |
| v0.9b | `Cap<Sched>`; `Bytes` channels with linear `Tx`/`Rx`; detached `spawn`; deadlock returns `EDEADLK` instead of hanging. | `35e909a`, `c38e0e1` docs, `9aaf6a4` |
| v0.10 | `env_get` over an allowlisted snapshot; `proc_spawn` with an absolute-path exec allowlist, no shell, explicit environment. | `f0d178b` docs, `002b928` + `6d43487` |
| v0.11 | Carrying channels `Tx:F`/`Rx:F` move one cap per message (`conn listener file child tx rx`) under the new `Hand` law; `chan_send_after` timers; `select` is fan-in, not a primitive. | `1445cf3` docs, `c54c31d`, `0dfc753` |

Fixes made along the way:
- `OsHost` had inherited the trait's no-op clock: `sleep_ms` did nothing and `mono_now_ns` read 0 under `binaric run`. Both are real now (`0dfc753`).
- `skill.rs` clippy lints (`f14b25c`).
- `binaric-runtime run` takes `--allow-env`, `--allow-exec` and `--exec-cwd`, the same as `binaric run`.
- Both `binaric run` and `binaric-runtime run` take `--allow-sched`; before it, a bundle using `spawn` or channels could not be granted `Cap<Sched>`.
- `host_api_edges_reclaim_and_par_moves` (phase21b) was flaky: it killed `cat` after end of stdout but before the process had exited, getting 137 instead of 0 about one run in six. It now waits for the exit. One unexplained failure in 40 runs was seen right after the fix; 160 runs since were clean.

Gates at this checkpoint: `cargo fmt`, `cargo clippy --workspace --all-targets -D warnings`, `cargo test --workspace` (363 passed, 0 failed), the `binaric-embed` no_std build, and the ESP32-S3 firmware clippy and release build all pass.

## Engine support

| Feature | interp / BIRC on `OsHost` | `no_std` VM (ESP32) | LLVM |
| :--- | :--- | :--- | :--- |
| `par` | concurrent | sequential; stops at the first failing branch | refuses |
| `Bytes` channels, `spawn` | concurrent, deadlock detection | tasks run inline; channels `ENOSYS` | refuses |
| env / proc | real | `ENOSYS` | refuses |
| carrying channels, timers | real | `ENOSYS` | refuses |

## Open, smallest first

1. **The ESP32 VM's `par` error semantics.** It stops at the first failing branch; the std engines run every branch and return the lowest-index error. Make them match, or document the difference as permanent.
2. **`rx_dup`.** Several receivers on one queue, for a worker pool without a dispatcher. Needs a deadlock rule for competing receivers. Today a pool is a dispatcher plus one `Tx:conn` per worker.
3. **Typed messages `Tx<T>`.** Any `T`, including a `Sum` of "a conn" or "stop". Needs a recursive `ResourceId` (decision 10). Lifts the limit that a carrying channel can't also take a timer or control message.
4. **Async I/O (`Pending`) for the ESP32.** Single-threaded hosts; should share one design with fan-in waiting.
5. **Skill → runner.** Have `benchmarks/setup_lambda_llm_sandboxes.py` write `binaric skill` output as `BINARIC_GUIDE.md` (see the comments in `SKILL-PLAN.md`). Check first whether the Python bench side is still DeepSeek's.

## Plans under review (untracked)

- `SKILL-PLAN.md` (Grok): reviewed, with comments inline.
- `BOOTSTRAP-PLAN.md` (Grok): reviewed, with comments inline. Agreed to let it simmer until the IR stops changing. If anything starts early, it should be the stage-0 oracle corpus alone, as a drift brake on `hash.rs` and `bytecode.rs`.

## Working rules, for whoever picks this up

- Docs first: design section in `BEDROCK_CONTRACTS.md`, pushed, then build.
- Push with `git push origin HEAD:main`. Before pushing, run `git fetch` and check `git log HEAD..origin/main`. Never force-push.
- Stage only your own files; DeepSeek shares the tree. Restore `benchmarks/results/embed.json` after any bench run.
- Never commit `.bkey.json` files. Signing keys live in `~/.config/binaric/keys`.
- Keep the board silent (BOOT_APP Canvas).
