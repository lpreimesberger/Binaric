# Binaric Sample Fixtures for the Viewer / IDE

This directory holds stable, live-generated fixtures produced by the pinned release CLI at [`../bin/binaric`](../bin/binaric) (built from commit `aa21af7`, v0.14, `--graph-json` schema v1, hash format v3) against the contract in [`GRAPH_JSON_v1.md`](../../GRAPH_JSON_v1.md).

> **Note on `tools/bin/binaric`:** `/tools/bin/` is gitignored so the ~4.3 MB ELF binary stays runnable on disk without bloating git history. If you rebuild after pulling updates, refresh it with:
>
> ```bash
> cargo build --release && cp target/release/binaric tools/bin/binaric && chmod +x tools/bin/binaric
> ```

---

## Fixtures

| Sample | Files | Exercised Viewer / IDE Features |
| :--- | :--- | :--- |
| **`hello_loop`** | `hello_loop.bnr`, `hello_loop.graph.json` | Nested `gamma` conditionals + `theta` loop + linear `Cap<Stdout>` threading across region boundaries |
| **`cloud_api`** | `cloud_api.bnr`, `cloud_api.graph.json` | Multi-root 4-subgraph closure (`api_handler`, `auth_check`, `bump_counter`, `format_hit_json`), cross-subgraph `call` navigation, `IMPORTS`, and 5 capabilities (`stdout`, `kv`, `secret`, `clock`, `http`) |
| **`fs_trace_demo`** | `fs_trace_demo.bnr`, `fs_trace_demo.graph.json`, `fs_trace_demo.trace.jsonl` | Rooted `Cap<FsRoot>` + `Cap<Log>`, `MintDerived` (`fs_open` -> `Cap<File>`), `Destroy` (`fs_close`), `match` (`match_arm` 0 & 1), and 2 live `trace_emit` JSONL events whose `(subgraph, region, node)` match `node.provenance` 1-to-1 |
| **`mid_edit`** | `mid_edit.session.json`, `mid_edit.graph.json` | Uncommitted interactive edit session (`source_kind = "session"`) with 4 `open_holes` (`legal_sources` masks) and 3 `open_linear_obligations` (`Cap<Stdout>`) |
| **`par_fork_join`** | `par_fork_join.sexpr`, `par_fork_join.bnr`, `par_fork_join.graph.json` | `par` (structured fork-join): two concurrent branches (`par_branch` regions 0 and 1), one printing through `Cap<Stdout>` and one containing a `gamma`; the `Cap<Stdout>` is threaded in and out of the `par` node |
| **`spawn_chan`** | `spawn_chan.sexpr`, `spawn_chan_producer.sexpr`, `spawn_chan.bnr`, `spawn_chan.graph.json` | `spawn` (detached task, dashed galaxy route to `producer`) + typed channels (`chan_new_t`, `chan_send_t`, `chan_recv_t`, `tx_close_t`, `rx_close_t` as `bedrock` nodes carrying `#<hash>` contract ids), `Cap<Sched>` and `tx_t`/`rx_t` caps, `seq` ordering barrier, `match` on the `chan_new_t` result, and `#<hash>`-suffixed typed contracts in `IMPORTS` |
| **`events_loop`** | `events_loop.bnr`, `events_loop.graph.json` (source: `firmware/esp32s3/apps/events_loop.sexpr`) | Device app (v0.14): typed event watchers (`gpio_watch_t`, `touch_watch_t`, `stdin_watch_t`, `chan_send_after_t`), hardware contracts (`binaric.hw.fill_rect`, `draw_text`) on `pin:0`, `touch:0`, `display:0`, multi-effect nodes (`sched,hw`, `sched,clock`, `sched,io`), a 143-node `theta` receive loop over a typed `Sum` channel. Large (about 600 KB of JSON) |
| **`blake3_ref`** | `blake3_ref.bnr`, `blake3_ref.graph.json` | Dense pure white-box RFC BLAKE3-256 reference graph (10-subgraph `Call` closure, 33-var `theta`, 64-bit bitwise arithmetic, zero capabilities) for stress-testing viewer layout and navigation |

---

## Quick Commands

```bash
# Verify every .bnr bundle container, canonical hash, closure, and IMPORTS
for f in tools/samples/*.bnr; do
  ./tools/bin/binaric bundle verify "$f"
done

# Rebuild the v0.14 fixtures (spawn_chan needs its task in the store first; the hash in
# spawn_chan.sexpr is the hash of spawn_chan_producer.sexpr)
S=$(mktemp -d)
./tools/bin/binaric store put tools/samples/spawn_chan_producer.sexpr --name producer --store "$S"
./tools/bin/binaric store put tools/samples/spawn_chan.sexpr --name spawn_chan --store "$S"
./tools/bin/binaric store export spawn_chan -o /tmp/spawn_chan.bnr --store "$S" --meta "spawn + typed channels demo"
./tools/bin/binaric check tools/samples/par_fork_join.sexpr --graph-json          # straight from source
./tools/bin/binaric check firmware/esp32s3/apps/events_loop.sexpr --graph-json    # device app, no bundle needed
./tools/bin/binaric run tools/samples/spawn_chan.bnr --allow-sched               # prints (sum 0) true 42 (sum 0)
./tools/bin/binaric run tools/samples/par_fork_join.bnr 7                        # prints "forking", 49, 7
rm -rf "$S"

# Open any fixture in the viewer (double-clickable page)
tools/viewer/view.sh tools/samples/spawn_chan.bnr /tmp/spawn_chan.view.html

# Inspect or re-export Graph JSON (schema_version = 1)
./tools/bin/binaric bundle inspect tools/samples/cloud_api.bnr --graph-json
./tools/bin/binaric session show tools/samples/mid_edit.session.json --graph-json

# Execute bundles directly with default-deny capability grants
./tools/bin/binaric run tools/samples/hello_loop.bnr 3

# Execute fs_trace_demo inside a sandbox directory and emit live trace JSONL
SANDBOX=$(mktemp -d)
./tools/bin/binaric run tools/samples/fs_trace_demo.bnr --fs-root "$SANDBOX" --trace-out /tmp/fs.trace.jsonl hello.txt "hi viewer"
./tools/bin/binaric run tools/samples/fs_trace_demo.bnr --fs-root "$SANDBOX" --trace-out /tmp/fs.trace.jsonl ../escape.txt "blocked"
rm -rf "$SANDBOX" /tmp/fs.trace.jsonl

# Execute pure white-box BLAKE3-256 directly via .bnr (and with v0.6d+ builds: binaric compile tools/samples/blake3_ref.bnr -o /tmp/blake3_ref)
./tools/bin/binaric run tools/samples/blake3_ref.bnr "hello"
```
