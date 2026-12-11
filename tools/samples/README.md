# Binaric Sample Fixtures for the Viewer / IDE

This directory holds stable, live-generated fixtures produced by the pinned release CLI at [`../bin/binaric`](../bin/binaric) (built from commit `01fb7ce`, `v0.6c` + `--graph-json` schema v1) against the contract in [`GRAPH_JSON_v1.md`](../../GRAPH_JSON_v1.md).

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
| **`blake3_ref`** | `blake3_ref.bnr`, `blake3_ref.graph.json` | Dense pure white-box RFC BLAKE3-256 reference graph (10-subgraph `Call` closure, 33-var `theta`, 64-bit bitwise arithmetic, zero capabilities) for stress-testing viewer layout and navigation |

---

## Quick Commands

```bash
# Verify every .bnr bundle container, canonical hash, closure, and IMPORTS
for f in tools/samples/*.bnr; do
  ./tools/bin/binaric bundle verify "$f"
done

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
