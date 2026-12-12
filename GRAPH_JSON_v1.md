# Binaric Graph JSON Export Contract (`schema_version = 1`)

**Status:** Shipped (`src/graph_json.rs`). Single source of truth for the human RVSDG visualizer / IDE (`tools/viewer/`).

---

## 1. CLI Entry Points (Live Graph Generators)

All four commands emit the exact same `GraphJsonDocument` (`schema_version: 1`):

```bash
# 1. Portable .bnr bundle (all closure subgraphs + ROOTS + verified IMPORTS + sidecar metadata)
binaric bundle inspect app.bnr --graph-json

# 2. Content-addressed .binaric/ dev store target (+ full transitive call closure)
binaric store show api_handler --store .binaric --graph-json

# 3. Mid-edit interactive session (includes open_holes + legal_sources + open_linear_obligations)
binaric session show my_edit.session.json --graph-json

# 4. Standalone .sexpr file (auto-resolves transitive callees if --store or .binaric/ is present)
binaric check program.sexpr [--store .binaric] --graph-json
```

---

## 2. Schema Reference (`schema_version = 1`)

### Top-Level Envelope (`GraphJsonDocument`)

| Field | Type | Presence | Notes |
| :--- | :--- | :--- | :--- |
| `schema_version` | `u32` | always | Always `1`. Breaking changes bump this integer. |
| `source_kind` | `string` | always | `"bundle"` \| `"store"` \| `"session"` \| `"sexpr"`. |
| `bundle` | `BundleGraphMeta` | optional | Present only when `source_kind == "bundle"`. |
| `entry` | `string \| null` | always | 64-hex primary root hash, or `null` for uncommitted sessions. |
| `subgraphs` | `SubgraphGraphJson[]` | always | For `"bundle"`: `ROOTS` first in `ROOTS` order, then remaining closure ascending by hash. |
| `open_holes` | `HoleGraphJson[]` | omitted if empty | Mid-edit open holes (`?hN`) with exact `legal_sources` masks. |
| `open_linear_obligations` | `LinearObligationJson[]` | omitted if empty | Unconsumed linear capabilities still needing a consumer. |

### Bundle Metadata (`BundleGraphMeta`)

| Field | Type | Notes |
| :--- | :--- | :--- |
| `bundle_id` | `string` | 64-hex `BLAKE3("binaric-bundle-v1" \|\| ROOTS)`. |
| `bundle_version` | `u16` | Container format version (`1`). |
| `hash_version` | `u32` | Canonical object format version (`2`). |
| `file_bytes` | `usize` | Total `.bnr` file size in bytes. |
| `signature_status` | `string` | `"unsigned"` or `"signature present, not verified (treated as unsigned)"`. |
| `meta` | `string \| null` | Optional UTF-8 `META` sidecar text (`skip_serializing_if` `None`). |
| `sidecars_present` | `string[]` | Sidecar labels present in container (`names`, `signatures`, `meta`, `0x8xxx`). |
| `roots` | `{ name, hash, imports }[]` | `imports = { contracts: string[], entry_caps: string[], effects: u64 }`. |
| `names` | `{ name, hash }[]` | Non-root symbol bindings from `NAMES` sidecar (if not `--strip`ped). |

### Subgraph (`SubgraphGraphJson`)

| Field | Type | Notes |
| :--- | :--- | :--- |
| `hash` | `string \| null` | 64-hex BLAKE3 digest (`null` for uncommitted sessions). |
| `name` | `string \| null` | Symbol name if known from `ROOTS` / `NAMES` / store manifest. |
| `is_root` | `bool` | `true` for entry root(s) and standalone targets. |
| `declared_effects` | `u64` | Bitmask (`1=IO, 2=KV, 4=SECRET, 8=CLOCK, 16=HTTP, 32=FS, 64=NET`). |
| `declared_effect_names` | `string[]` | Human-readable flags (`["io", "fs", ...]`). |
| `derived_effects` | `u64 \| null` | Verified effect mask (`null` for uncommitted sessions). |
| `derived_effect_names` | `string[]` | Verified effect names. |
| `body_region` | `u32` | Root region ID (`0` in committed canonical objects). |
| `sexpr` | `string` | Canonical lossless typed S-expression projection. |
| `call_targets` | `string[]` | Direct callee 64-hex hashes referenced by `call` nodes. |
| `regions` | `RegionGraphJson[]` | All regions sorted by `id` (preorder DFS in canonical objects). |

### Region (`RegionGraphJson`)

| Field | Type | Notes |
| :--- | :--- | :--- |
| `id` | `u32` | `RegionId`. |
| `parent_node` | `u32 \| null` | Enclosing `gamma`/`theta`/`match`/`par` node ID (`null` for `body`). |
| `role` | `string` | `"body"` \| `"gamma_false"` \| `"gamma_true"` \| `"theta_body"` \| `"match_arm"` \| `"par_branch"` (v0.9a). |
| `arm_index` | `usize` | Optional, present only when `role == "match_arm"` (the variant tag) or `role == "par_branch"` (the branch index). |
| `args` | `PortJson[]` | Region input boundary ports (`RegionArg`). |
| `results` | `PortJson[]` | Region output boundary ports (`RegionResult`). |
| `nodes` | `NodeGraphJson[]` | Nodes in topological region order (canonical Kahn order when committed). |
| `edges` | `EdgeGraphJson[]` | All intra-region data/capability wires to node inputs and region results. |

### Port (`PortJson`), Node (`NodeGraphJson`), and Edge (`EdgeGraphJson`)

- **`PortJson`**: `{ index: u16, type: string, is_linear: bool, cap_resource: string | null }`
  - `is_linear == true` holds for both `Cap<R>` tokens and any `Type::Sum` containing a linear field.
  - `cap_resource` is non-null for direct `(cap <res>)` ports (`"stdout"`, `"fs_root"`, `"file"`, `"net"`, `"conn"`, etc.).
- **`NodeGraphJson`**:
  - Core fields: `id: u32`, `kind` (`"const" | "prim" | "bedrock" | "call" | "gamma" | "theta" | "inject" | "match" | "par" | "spawn" | "seq" | "hole"`), `label`, `child_regions: u32[]`, `inputs: PortJson[]`, `outputs: PortJson[]`, `is_linear_touching: bool`, `provenance`.
  - Kind-specific optional fields (`omitted` when absent):
    - `const`: `lit_kind` (`"i64"|"bool"|"str"|"bytes"`), `lit_value` (`#x"..."` for bytes).
    - `prim`: `prim` (canonical operator name, e.g. `"bytes_slice"`).
    - `bedrock`: `bedrock`, `contract_id` (e.g. `"binaric.fs.open/1"`), `cap_law` (`"preserve"` \| `"mint_derived(parent->child)"` \| `"mint_derived(parent->child1,child2)"` (v0.9b `chan_new`) \| `"destroy(target)"`), `effect`. Hardware contracts (v0.7b `PeriphCall`) also use `kind: "bedrock"`: `contract_id` is `binaric.hw.*`, `effect` is `hw` (or later `raw`), and the instance is in the label and the cap type (e.g. `"bedrock gpio_set pin:5"`, cap `"pin:5"`). Viewers that want a hardware badge can key off the `binaric.hw.` prefix or the `hw`/`raw` effect.
    - `call`: `call_target` (64-hex hash), `call_target_name` (if resolved), `effect`.
    - `inject`: `inject_tag`, `sum_type`.
    - `match`: `sum_type`.
    - `spawn` (v0.9b detached task): `call_target`, `call_target_name` (if resolved), `effect` (the target's effects plus `sched`); `label` is `"spawn @<name>"` or `"spawn #<12 hex>"`. `inputs` are the `Cap<Sched>` then the task's arguments; `outputs` are the `Cap<Sched>` and `Sum[(), (args..., i64)]`.
    - `par` (v0.9a structured fork-join): no extra fields; `label` is `"par (<n> branches)"`, `child_regions` lists the branch regions in branch order, `inputs`/`outputs` are the concatenation of the branches' inputs/outputs (branch 0 first).
    - `hole`: `hole_type`.
- **`EdgeGraphJson`**: `{ from: EndpointJson, to: EndpointJson, type: string, is_linear: bool, cap_resource: string | null }`
  - `EndpointJson` is tagged by `kind`:
    - `{"kind": "region_arg", "region": u32, "port": u16}`
    - `{"kind": "node_out", "node": u32, "port": u16}`
    - `{"kind": "node_in", "node": u32, "port": u16}`
    - `{"kind": "region_result", "region": u32, "port": u16}`

---

## 3. Trace Overlay Contract (`BINARIC_TRACE_OUT` / `trace_emit`)

When a bundle or compiled binary runs with `--trace-out trace.jsonl` (or `BINARIC_TRACE_OUT=trace.jsonl`), `trace_emit` writes newline-delimited JSON objects:

```json
{"subgraph":"<64-hex>","region":0,"node":3,"level":2,"msg_hex":"68656c6c6f"}
```

Each node's `provenance` object in `--graph-json` uses the exact same canonical coordinates:

```json
"provenance": {"subgraph": "<64-hex>", "region": 0, "node": 3}
```

A viewer highlights or annotates live trace events by matching `(record.subgraph, record.region, record.node)` directly against `subgraphs[].regions[].nodes[].provenance`.

---

## 4. Viewer Architecture Boundary

- Live human UI / RVSDG viewer work belongs under **`tools/viewer/`**, completely decoupled from compiler/runtime crates (`src/`, `crates/`, `firmware/`, `tests/`).
- Recommended default: a **zero-build static HTML/SVG/JS** app (`tools/viewer/index.html` + ES modules) with **zero new Rust or npm dependencies**, consuming `--graph-json` output (and optional `.jsonl` trace overlays) directly.
