# Binaric Library Cookbook (Humans & Agents)

A step-by-step guide to creating, licensing, testing, signing, publishing, and consuming a Binaric library — with zero registry server needed and full EU CRA / SPDX compliance built in.

> **For AI coding agents:** Read [tools/skill/SKILL.md](tools/skill/SKILL.md) (or run `binaric skill --guide`) for the complete primitive/contract inventory alongside this cookbook.
> **Naming rule:** Pick a **unique package name** per library repository (e.g. `acme-http`, `acme-codecs`). **Never** copy an example name like `my_pkg` or reuse `binaric-prims` across repositories — package names determine catalog selectors and default consumer `@namespace/...` prefixes.

---

## 1. Standard Repository Layout

Keep every library repository in this exact layout so tooling and agents never diverge:

```text
<your-unique-lib-name>/
├── README.md             # Human docs: public functions, live catalog URL, and usage examples
├── LICENSE               # Matching root license text for binaric.json's SPDX `license`
├── binaric.json          # Manifest: unique name, SPDX license, copyright, roots, targets, tests, pkg-deps
├── lib/                  # Library .sexpr modules (imported via `binaric project import-dir lib`)
├── test/                 # Optional .sexpr test wrappers (or inline via binaric.json `tests`)
├── examples/             # Optional runnable demo apps
├── keys/                 # Committed public keys ONLY (*.bpub.json) — NEVER commit *.bkey.json
├── .binaric/             # Git-native Binaric object store (`binaric git init`)
├── .gitignore            # Ignores dist/, *.bkey.json, and ephemeral .binaric caches
├── dist/                 # Auto-created build output: unsigned & signed .bnr, .pkg.json (do not commit keys)
└── docs/                 # Optional static GitHub Pages catalog (`binaric pkg catalog-export ... -o docs`)
```

Initialize the repo once:

```bash
git init
binaric git init
```

`binaric git init` upgrades `.binaric/` to layout v2, configures `binaric git textconv` so `git diff` renders binary store objects as readable `@name`-annotated `.sexpr`, and idempotently appends ephemeral store caches (`.binaric/objects/*.sexpr`, `.binaric/history/`, `.binaric/provenance/`, `.binaric/mirrors.json`, `.binaric/pkg-heads.json`, `target/binaric/`) **plus `dist/` and `*.bkey.json`** to `.gitignore`:

```gitignore
dist/
*.bkey.json
```

> **Should `.binaric/` be committed or gitignored?**
> - **Recommended (git-native Binaric repo):** **commit `.binaric/`** (`objects/*.bin`, `names/*.ref`, `manifest.json`) while keeping `binaric git init`'s selective ignores for ephemeral `.sexpr` caches, history, and package state — and exclude `dist/` and `*.bkey.json`. This lets `binaric diff origin/main HEAD --deny-effect-widening` verify PRs directly against git history.
> - **Why `Binaric`'s own compiler repo ignores `/.binaric/`:** `Binaric` itself is a Rust compiler repository where root `.binaric/` is scratch test output, not a Binaric library store. Library/app repos should commit `.binaric/` (or, only if you want `lib/*.sexpr` to be the sole source of truth and give up git-ref diffs, ignore `.binaric/` completely and rebuild it via `binaric project import-dir lib`).

---

## 2. Licensing & Copyright Headers in `.sexpr` Sources

For both open-source hygiene and closed-source takedown protection:

1. **Source headers (`lib/*.sexpr`):** Prefix every `.sexpr` file with standard REUSE / SPDX comment lines. `;` line comments are stripped before RVSDG canonicalization, so copyright headers never alter BLAKE3 subgraph hashes:

   ```sexpr
   ; SPDX-FileCopyrightText: Copyright (c) 2026 Acme Corp
   ; SPDX-License-Identifier: MIT OR Apache-2.0

   (program [] ((%x i64)) -> (i64)
     (%one (const i64 1))
     (%out (prim add %x %one))
     (results %out))
   ```

   For closed-source / proprietary code, use `; SPDX-License-Identifier: LicenseRef-Proprietary` (or `LicenseRef-<YourCompany-Name>`). Notice that even if comments and `%var` names are stripped from a leaked `.sexpr` file, canonicalization produces the exact same BLAKE3 digest your author key already signed.

2. **Package records & manifests (`binaric.json`, `.pkg.json`):** `license` is validated with strict SPDX parsing (`MIT`, `Apache-2.0`, `MIT OR Apache-2.0`, `Apache-2.0 WITH LLVM-exception`, `BSD-3-Clause`, `LicenseRef-*`). Freeform text like `"MIT license"`, `"BSD"`, `"GPL"`, or `"NOASSERTION"` is rejected. `copyright` requires 1–32 non-empty UTF-8 notice strings.

---

## 3. Writing `binaric.json` (Why `targets` Matters)

`binaric project build --all` builds whatever is listed in `targets`. If `binaric.json` has `"targets": {}`, nothing is built and `binaric project build --all` prints:

```json
{
  "name": "binaric-http",
  "targets": []
}
```

That `[]` means **no build targets were declared yet** — not that anything crashed.

To actually emit a `.bnr` library bundle, list your exported function names under `"roots"` and add a `"bundle"` target under `"targets"`:

```json
{
  "schema_version": 1,
  "name": "<your-unique-lib-name>",
  "license": "MIT OR Apache-2.0",
  "copyright": [
    "Copyright (c) 2026 <Author or Org>"
  ],
  "store": ".binaric",
  "roots": {
    "fn_one": "fn_one",
    "fn_two": "fn_two"
  },
  "targets": {
    "lib": {
      "kind": "bundle",
      "roots": ["*"],
      "out": "dist/<your-unique-lib-name>.bnr"
    }
  },
  "tests": [
    {
      "name": "fn_one_smoke",
      "root": "fn_one",
      "args": ["hello"],
      "expect_str": "hello"
    }
  ]
}
```

### Important details in `binaric.json`
- **Maps, not arrays:** Both top-level `"roots"` and `"targets"` are JSON objects (`{...}`), never arrays (`[...]`).
- **`targets.<name>.roots`:** For `"kind": "bundle"`, use `"roots": ["*"]` to export every key declared in top-level `"roots"`, or pass an explicit list of keys from `"roots"`. Binaric automatically sweeps the exact transitive call closure of those roots into the `.bnr`.
- **Single-entrypoint targets (`birc` / `elf`):** If a target has `"kind": "birc"` or `"kind": "elf"`, use `"root": "<key>"` (singular) instead of `"roots"`.
- **Auto-created output dir:** You do **not** need `mkdir -p dist` beforehand; `project build` and `store export` create parent directories automatically.

---

## 4. Day-to-Day Author, Check, Test, Build Loop

1. Write your modules in `lib/*.sexpr` (use `<op>/2` total destructors like `fs_close/2`, `conn_close/2`, `key_destroy_*/2` for effectful helpers so local capabilities close cleanly without leaking caps into error return types).
2. Import the whole DAG in topological order into `.binaric/`:
   ```bash
   binaric project import-dir lib
   ```
   *(If `test/` holds helper wrappers, import it after `lib` or run standalone `.sexpr` tests directly with `binaric run test/foo.sexpr`.)*
3. Check closures, effects, annotations, and unpropagated callees:
   ```bash
   binaric project check --strict
   ```
4. Run pure manifest tests (`interp` and `BIRC` differential check):
   ```bash
   binaric project test
   ```
   *(For effectful/capability testing from CLI: `binaric run lib/foo.sexpr --fs-root /tmp/sandbox`, or build `.bnr` and pass `--allow-crypto` / `--allow-sched` / `--allow-net` to `binaric run dist/<lib>.bnr ...`.)*
5. Build the `.bnr` bundle:
   ```bash
   binaric project build --all
   ```
   Healthy output looks like:
   ```json
   {
     "name": "<your-unique-lib-name>",
     "targets": [
       {
         "target": "lib",
         "kind": "bundle",
         "output": "dist/<your-unique-lib-name>.bnr",
         "bytes": 1842,
         "roots": 2,
         "objects": 5
       }
     ]
   }
   ```
   Inspect the bundle contents (ROOTS hashes, CBOM IMPORTS, metadata):
   ```bash
   binaric bundle inspect dist/<your-unique-lib-name>.bnr
   ```

---

## 5. Signing & Publishing to GitHub (Static Catalog)

Binaric needs **no registry server**. A static folder (`catalog/`, `bundles/`, `by-name/`) hosted on GitHub Pages (or any HTTPS static host) is a complete verifiable package mirror.

### Step A — Generate ML-DSA-87 keys once (outside the git repo)
```bash
mkdir -p ~/.config/binaric/keys
binaric bundle keygen -o ~/.config/binaric/keys/author     # defaults to ml-dsa-87
binaric bundle keygen -o ~/.config/binaric/keys/catalog

# Commit ONLY public keys in the repo:
mkdir -p keys
cp ~/.config/binaric/keys/*.bpub.json keys/
```
Find your 64-hex author fingerprint (`pubkey_sha256`) inside `keys/author.bpub.json`.

### Step B — Sign `.bnr` + `.pkg.json`, add to catalog, export mirror
```bash
LIB="<your-unique-lib-name>"
SEQ=1

# 1. Build unsigned bundle from binaric.json and sign it
#    (Alternatively export every named graph straight from .binaric/ without listing them:
#     `binaric store export --all -o "dist/${LIB}.bnr"` — run `binaric store unbind` on probes first)
binaric project build --all
binaric bundle sign "dist/${LIB}.bnr" \
  --key ~/.config/binaric/keys/author.bkey.json

# 2. Create & sign the PackageRecord (auto-reads license & copyright from ./binaric.json or --manifest)
binaric pkg record "dist/${LIB}.bnr" \
  --key ~/.config/binaric/keys/author.bkey.json \
  --name "${LIB}" \
  --seq "${SEQ}" \
  --summary "Short description of ${LIB}" \
  -o "dist/${LIB}.pkg.json"

# 3. Add to persistent catalog history & export static mirror into docs/
binaric pkg catalog-add ./catalog-src \
  --record "dist/${LIB}.pkg.json" \
  --bundle "dist/${LIB}.bnr" \
  --catalog-key ~/.config/binaric/keys/catalog.bkey.json \
  --author-trust keys/author.bpub.json

binaric pkg catalog-export ./catalog-src -o ./docs
touch ./docs/.nojekyll
```

### Step C — Prune, Document & Push to GitHub Pages
1. Make sure `README.md` (with public functions + live catalog URL) and root `LICENSE` are written, and prune orphaned scratch objects before committing `.binaric/`:
   ```bash
   binaric store gc --prune-history
   ```
2. Commit `README.md`, `LICENSE`, `binaric.json`, `lib/`, `keys/*.bpub.json`, `.binaric/`, `catalog-src/`, and `docs/` (`dist/` and `*.bkey.json` are already ignored by `binaric git init`).
3. In GitHub **Settings → Pages**, deploy from **`main` / `/docs`**.
4. Your live HTTPS catalog URL is:
   `https://<github-user>.github.io/<repo-name>`

### Releasing v2 (`--seq 2`) safely
When updating a library, guard against accidental capability/effect creep before bumping `SEQ=2`:

```bash
binaric diff origin/main HEAD --deny-effect-widening
```

Then rebuild, re-sign, bump `--seq 2`, run `catalog-add` on the **existing** `./catalog-src` (keeping `prev_snapshot` / sequence continuity intact), and re-run `catalog-export ./catalog-src -o ./docs`.

---

## 6. Consuming Published Libraries & Exporting an EU CRA SBOM

### Option A — Search & install manually via CLI
```bash
INDEX="https://<github-user>.github.io/<repo-name>"

# Discover packages (optionally filter by effect, signature, or SPDX license)
binaric pkg search --index "$INDEX" --trust keys/catalog.bpub.json --license MIT

# Verify signatures, SPDX policy, and install under `@http/...`
binaric pkg get "<author_64hex_fp>/binaric-http" \
  --index "$INDEX" \
  --catalog-trust keys/catalog.bpub.json \
  --trust keys/author.bpub.json \
  --allow-license MIT --allow-license Apache-2.0 \
  --deny-license GPL-3.0-only \
  --namespace http
```

### Option B — Declarative `pkg-deps` in `binaric.json` + `binaric pkg sync`
In a downstream app's `binaric.json`:

```json
{
  "schema_version": 1,
  "name": "my-webhook-app",
  "license": "MIT",
  "copyright": ["Copyright (c) 2026 My Company"],
  "store": ".binaric",
  "roots": { "main": "main" },
  "targets": {
    "app": { "kind": "bundle", "roots": ["main"], "out": "dist/my-webhook-app.bnr" }
  },
  "pkg-deps": [
    {
      "package": "<author_64hex_fp>/binaric-http",
      "namespace": "http",
      "indexes": ["https://<github-user>.github.io/<repo-name>"],
      "catalog_trust": ["keys/catalog.bpub.json"],
      "author_trust": ["keys/author.bpub.json"],
      "allow_licenses": ["MIT", "Apache-2.0"],
      "deny_licenses": ["GPL-3.0-only"]
    }
  ]
}
```

Then sync dependencies, write app code calling `(call @http/<root> ...)`, and generate the EU CRA SBOM + CBOM:

```bash
binaric pkg sync
binaric project check --strict
binaric project sbom --path binaric.json -o dist/sbom.cdx.json
```

`dist/sbom.cdx.json` is a deterministic **CycloneDX 1.5 JSON** document covering only the reachable zero-dead-code call closure — recording each package's author fingerprint, `seq`, BLAKE3 `bundle_id`, verified SPDX license expression, copyright notices, derived effects, and entry capabilities.

---

## 7. Quick Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `project build --all` prints `"targets": []` | `"targets": {}` in `binaric.json` | Add a `"lib": { "kind": "bundle", "roots": [...], "out": "dist/<name>.bnr" }` entry |
| `roots/targets must be JSON objects` | Wrote JSON arrays `[...]` instead of `{...}` | Change `"roots"` and `"targets"` to JSON maps |
| `pkg record requires --license <SPDX>` | Missing SPDX license or `--manifest` | Pass `--license "MIT OR Apache-2.0" --copyright "..."` or `--manifest binaric.json` |
| `invalid SPDX license expression` | Non-SPDX string (`"BSD"`, `"GPL"`, `"custom"`) | Use valid SPDX IDs/expressions or `LicenseRef-<name>` |
| `bundle verification failed` on `pkg record` | Passed unsigned `dist/<lib>.bnr` from `project build` | Run `binaric bundle sign` first (builds are always unsigned by design) |
| `unknown callee '@foo'` during `project import-dir` | Broken reference, cycle, or missing file in directory | Check spelling and ensure the callee `.sexpr` exists in the directory or `.binaric/` |
| `unsupported fs_close` / cap leak in helper | Using legacy `/1` close instead of total `/2` close | Switch to `(bedrock fs_close/2 ...)` (returns `(bool i64)` with no cap) |
