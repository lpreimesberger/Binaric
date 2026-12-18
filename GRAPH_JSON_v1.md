# Binaric Graph JSON Export Contract (`schema_version = 1`)

**Status:** Shipped (`src/graph_json.rs`). Single source of truth for the human RVSDG visualizer / IDE (`tools/viewer/`).

---

## 1. CLI Entry Points (Live Graph Generators)

All four commands emit the exact same `GraphJsonDocument` (`schema_version: 1`):

```bash
# 1. Portable .bnr bundle (all closure subgraphs + ROOTS + verified IMPORTS + sidecar metadata)
binaric bundle inspect app.bnr --graph-json [--trust <file.bpub.json>]... [--require-signed] [--strict]

# 2. Content-addressed .binaric/ dev store target (+ full transitive call closure)
binaric store show api_handler --store .binaric --graph-json [--trust <file.bpub.json>]...

# 3. Mid-edit interactive session (includes open_holes + legal_sources + open_linear_obligations)
binaric session show my_edit.session.json --graph-json

# 4. Standalone .sexpr file (auto-resolves transitive callees if --store or .binaric/ is present)
binaric check program.sexpr [--store .binaric] --graph-json [--trust <file.bpub.json>]...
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
| `hash_version` | `u32` | Canonical object format version (`3` as of v0.14). |
| `file_bytes` | `usize` | Total `.bnr` file size in bytes. |
| `signature_status` | `string` | `"unsigned"`, `"verified (<alg>, ...)"` (e.g. `"verified (ml-dsa-87)"`), `"invalid signature (treated as unsigned)"`, or `"signature present, not verified (treated as unsigned)"`. |
| `provenance_status` | `string` | Omitted when `null`. `"none"` \| `"verified"` \| `"unverified"` \| `"invalid"` across embedded `SEC_PROVENANCE` proofs. |
| `signers` | `BundleSignerJson[]` | Omitted if empty. `{ alg: string, pubkey_sha256: string, verdict: "valid" \| "invalid" \| "unknown_alg", trusted?: bool }` (`trusted` is populated when `--trust` keys are supplied). |
| `meta` | `string \| null` | Optional UTF-8 `META` sidecar text (`skip_serializing_if` `None`). |
| `sidecars_present` | `string[]` | Non-critical sidecar labels present in container (`names`, `signatures`, `builds`, `meta`, `provenance`, `debug_names`, `0x8xxx`). |
| `roots` | `{ name, hash, imports }[]` | `imports = { contracts: string[], entry_caps: string[], effects: u64 }`. |
| `names` | `{ name, hash }[]` | Non-root symbol bindings from `NAMES` sidecar (if not `--strip`ped). |

### Subgraph (`SubgraphGraphJson`)

| Field | Type | Notes |
| :--- | :--- | :--- |
| `hash` | `string \| null` | 64-hex BLAKE3 digest (`null` for uncommitted sessions). |
| `name` | `string \| null` | Symbol name if known from `ROOTS` / `NAMES` / store manifest. |
| `is_root` | `bool` | `true` for entry root(s) and standalone targets. |
| `sealed` | `bool` | `true` **only** when `origin.verification == "verified"` (backed by an offline-verified `SignedPackageRecord` in `SEC_PROVENANCE` v2 plus BLAKE3 Merkle proof down package-internal callees); `false` for local cells, legacy claim-only v1 provenance, invalid proofs, or `--strip` bundles. |
| `origin` | `CellOrigin` | Omitted when `null`. `{ kind: "package", package: string, seq: u64, author_fingerprint: string, bundle_id: string, license: string, imported_root?: string, mirror_url?: string, verification: "verified" \| "unverified" \| "invalid", trusted?: bool }` (`imported_root` is set on directly imported roots and omitted on transitive package-internal callees; `trusted` is populated when `--trust` keys are supplied). |
| `declared_effects` | `u64` | Bitmask, see [Effect bits](#effect-bits) below. |
| `declared_effect_names` | `string[]` | Human-readable flags (`["io", "fs", ...]`), lowercase names from the table below, in bit order. |
| `derived_effects` | `u64 \| null` | Verified effect mask (`null` for uncommitted sessions). |
| `derived_effect_names` | `string[]` | Verified effect names. |
| `body_region` | `u32` | Root region ID (`0` in committed canonical objects). |
| `sexpr` | `string` | Lossless typed S-expression projection. Emits `@name` for `call`/`spawn` targets present in known names (falling back to `#<64-hex>` when unnamed or `--strip`ped) and substitutes non-colliding human `%var` names when `debug_names` exist (canonical bytes/hashes are unchanged). |
| `var_names` | `DebugVarNames` | Omitted when absent/empty. `{ region_args?: Record<"<region>:<port>", string>, node_outputs?: Record<"<node>:<port>", string> }` (non-hashed debug metadata persisted in `.binaric/debug/<hash>.names.json` and bundle sidecar `0x8006`, omitted by `--strip`). |
| `call_targets` | `string[]` | Direct callee 64-hex hashes referenced by `call` and `spawn` nodes. |
| `regions` | `RegionGraphJson[]` | All regions sorted by `id` (preorder DFS in canonical objects). |

#### Ancillary Sidecars & `--strip`

`names` (`0x8001`), `provenance` (`0x8005`), and `debug_names` (`0x8006`) are non-critical ancillary bundle sections (never hashed into cell digests or `bundle_id`):
- `provenance` v2 (`"binaric-bundle-provenance/2"`) embeds one deduplicated `SignedPackageRecord` per upstream package; `Bundle::from_bytes` verifies each record's signature offline and propagates `verification: "verified"` transitively along BLAKE3-verified call edges. Legacy claim-only v1 `0x8005` maps decode with `verification: "unverified"` and `sealed: false`.
- `binaric bundle sign` preserves `provenance` and `debug_names` (and refuses to sign a bundle with invalid outer signatures or invalid provenance).
- `binaric store export --strip` omits `names`, `provenance`, and `debug_names` while keeping the exact same `bundle_id` and canonical cell hashes (`sealed` becomes `false`, `origin`/`var_names` are omitted, and non-root call targets print as `#<64-hex>`).
- **CLI trust flags:** `--trust <file.bpub.json>` annotates `signers[].trusted` and `origin.trusted` on `bundle inspect` (auditor mode — does not fail unsigned bundles unless paired with `--require-signed` or `--strict`), `store show --graph-json`, and `check --graph-json`. `--require-signed` requires a valid (and trusted, if `--trust` is given) outer signature; `--strict` additionally requires `provenance_status` to be `"verified"` or `"none"` (with every provenance author matching `--trust` when supplied). `bundle verify`, `run`, `store import`, codegen, cloud, `binaric-runtime`, and `DevicePolicy::check_bundle` unconditionally reject bundles with invalid outer signatures or invalid provenance signatures.

#### Effect bits

`declared_effects`, `derived_effects` and `roots[].imports.effects` use `EffectMask` (`src/ir.rs`). Names are what `*_effect_names`, node `effect` and `binaric skill --effects` print. Consumers must tolerate unknown future bits and names.

| Bit | Value | Name | Meaning |
| :--- | :--- | :--- | :--- |
| 0 | `1` | `io` | Terminal and logs (`stdout`, `stderr`, `stdin`, `log`, streams). |
| 1 | `2` | `kv` | Key-value store. |
| 2 | `4` | `secret` | Secrets. |
| 3 | `8` | `clock` | Wall clock and monotonic timers. |
| 4 | `16` | `http` | HTTP responses. |
| 5 | `32` | `fs` | Files. |
| 6 | `64` | `net` | Network (also TLS). |
| 7 | `128` | `crypto` | Cryptography (random bytes, hashing, keys, AEAD, signatures). |
| 8 | `256` | `hw` | Bounded peripherals (GPIO, PWM, I2C, SPI, audio, LEDs, touch, display, storage). Can change the physical world, not the capability model. |
| 9 | `512` | `raw` | Raw hardware (MMIO, port I/O, DMA). Reserved; no contract emits it yet; policies should deny it. |
| 10 | `1024` | `sched` | Channels and tasks (`Cap<Sched>`, `Cap<Tx>`, `Cap<Rx>`, `spawn`, typed channels). |
| 11 | `2048` | `proc` | Processes (`Cap<Proc>`, `Cap<Child>`). |
| 12 | `4096` | `env` | Environment (`Cap<Env>`). |

A node's single-valued `effect` field is the comma-joined names of its mask (`"sched,hw"` for `gpio_watch_t`, `"sched,clock"` for `chan_send_after_t`), or `"pure"`.

### Region (`RegionGraphJson`)

| Field | Type | Notes |
| :--- | :--- | :--- |
| `id` | `u32` | `RegionId`. |
| `parent_node` | `u32 \| null` | Enclosing `gamma`/`theta`/`match`/`par` node ID (`null` for `body`). |
| `role` | `string` | `"body"` \| `"gamma_false"` \| `"gamma_true"` \| `"theta_body"` \| `"match_arm"` \| `"par_branch"` (v0.9a). |
| `arm_index` | `usize` | Optional, present only when `role == "match_arm"` (the variant tag) or `role == "par_branch"` (the branch index). |
| `sexpr_span` | `SexprSpan` | Omitted when `null`. `{ start_line, start_col, end_line, end_col, start_byte, end_byte }` (1-based line/col, 0-based UTF-8 byte offsets slicing the exact `(…)` form in `SubgraphGraphJson.sexpr`). |
| `args` | `PortJson[]` | Region input boundary ports (`RegionArg`). |
| `results` | `PortJson[]` | Region output boundary ports (`RegionResult`). |
| `nodes` | `NodeGraphJson[]` | Nodes in topological region order (canonical Kahn order when committed). |
| `edges` | `EdgeGraphJson[]` | All intra-region data/capability wires to node inputs and region results. |

### Port (`PortJson`), Node (`NodeGraphJson`), and Edge (`EdgeGraphJson`)

- **`PortJson`**: `{ index: u16, name?: string, type: string, is_linear: bool, cap_resource: string | null }`
  - `name` is optional (`omitted` when absent) and populated on `RegionGraphJson.args[]` and non-hole `NodeGraphJson.outputs[]` when debug variable names are available.
  - `is_linear == true` holds for both `Cap<R>` tokens and any `Type::Sum` containing a linear field.
  - `cap_resource` is non-null for direct `(cap <res>)` ports: `"stdout"`, `"fs_root"`, `"file"`, `"net"`, `"conn"`, `"sched"`, `"tx"`, `"rx"`, `"tx_t"`, `"rx_t"` (typed channel ends; the message type is in `type`), carrying ends like `"tx:conn"`, `"key:ed25519"`, `"env"`, `"proc"`, `"child"`, and hardware instances `"pin:5"`, `"pwm:0"`, `"i2c:0"`, `"spi:0"`, `"audio:0"`, `"led:0"`, `"touch:0"`, `"display:0"`, `"dir:0"` (plus `"ota"`). Treat unknown names as opaque; a `name:instance` prefix is the family.
- **`NodeGraphJson`**:
  - Core fields: `id: u32`, `kind` (`"const" | "prim" | "bedrock" | "call" | "gamma" | "theta" | "inject" | "match" | "par" | "spawn" | "seq" | "hole"`), `label`, `sexpr_span?: SexprSpan` (same `{ start_line, start_col, end_line, end_col, start_byte, end_byte }` shape as `RegionGraphJson.sexpr_span`, omitted when absent), `child_regions: u32[]`, `inputs: PortJson[]`, `outputs: PortJson[]`, `is_linear_touching: bool`, `provenance`.
  - Kind-specific optional fields (`omitted` when absent):
    - `const`: `lit_kind` (`"i64"|"bool"|"str"|"bytes"`), `lit_value` (`#x"..."` for bytes).
    - `prim`: `prim` (canonical operator name, e.g. `"bytes_slice"`).
    - `bedrock`: **host/runtime capability contracts, NOT sealed Canon cells** (`call_target_sealed` is omitted on them). Fields: `bedrock`, `contract_id` (e.g. `"binaric.fs.open/1"`), `cap_law` (`"preserve"` \| `"mint_derived(parent->child)"` \| `"mint_derived(parent->child1,child2)"` (v0.9b `chan_new`) \| `"destroy(target)"` \| `"destroy_total(target)"` (v0.15 `*_close/2`, `key_destroy_*/2`: outputs `(bool ok, i64 err)`, no cap) \| `"hand(keep,give)"`), `effect`. Hardware contracts (v0.7b `PeriphCall`) also use `kind: "bedrock"`: `contract_id` is `binaric.hw.*`, `effect` is `hw` (or later `raw`), and the instance is in the label and the cap type (e.g. `"bedrock gpio_set pin:5"`, cap `"pin:5"`). Viewers that want a hardware badge can key off the `binaric.hw.` prefix or the `hw`/`raw` effect.
    - `call`: `call_target` (64-hex hash), `call_target_name` (if resolved), `call_target_sealed` (`bool`: `true` only if the target hash has `verification == "verified"` package provenance, `false` if local/unprovenanced/unverified/invalid/stripped; omitted on non-call/non-spawn nodes), `effect`.
    - `inject`: `inject_tag`, `sum_type`.
    - `match`: `sum_type`.
    - `spawn` (v0.9b detached task): `call_target`, `call_target_name` (if resolved), `call_target_sealed` (`bool`: same semantics as `call`), `effect` (the target's effects plus `sched`); `label` is `"spawn @<name>"` or `"spawn #<12 hex>"`. `inputs` are the `Cap<Sched>` then the task's arguments; `outputs` are the `Cap<Sched>` and `Sum[(), (args..., i64)]`.
    - `par` (v0.9a structured fork-join): no extra fields; `label` is `"par (<n> branches)"`, `child_regions` lists the branch regions in branch order, `inputs`/`outputs` are the concatenation of the branches' inputs/outputs (branch 0 first).
    - `seq` (v0.7b ordering barrier): no extra fields; `label` is `"seq (<n>)"`; `inputs` and `outputs` are the same `n` types, passed through unchanged once all inputs exist.
    - `hole`: `hole_type`.
  - **Typed channels (v0.13, v0.14) are `kind: "bedrock"`** (the `ChanTyped` node): `bedrock` is the op name (`chan_new_t`, `tx_dup_t`, `rx_dup_t`, `chan_send_t`, `chan_recv_t`, `tx_close_t`, `rx_close_t`, the v0.15 total closes `tx_close_t/2` and `rx_close_t/2` (the surface name keeps its `/2`; `cap_law` is `"destroy_total(...)"`), and the v0.14 event sources `chan_send_after_t`, `gpio_watch_t`, `touch_watch_t`, `stdin_watch_t`), `label` is `"bedrock <op><<msg type>[, arm][, pin|panel]>"` (e.g. `"bedrock chan_send_t<i64>"`, `"bedrock gpio_watch_t<(sum ...), 0, 0>"`), `cap_law` and `effect` are set (`sched`; the event sources add `clock`, `hw` or `io`), and **`contract_id` is the full content-addressed id** `binaric.<family>.<verb>/<version>#<64-hex>`: the `#<hash>` suffix is a BLAKE3 over the message type plus, for event sources, the arm and pin/panel, so the same op over different types or instances has distinct ids (e.g. `"binaric.chan.send_t/1#<64-hex>"`). It byte-matches the corresponding entry in the bundle-level `roots[].imports.contracts`. Strip from `#` to get the base family id; viewers may still key off `bedrock`. Watchers use the families `binaric.hw.gpio_watch_t`, `binaric.hw.touch_watch_t` and `binaric.stream.stdin_watch_t`.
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
