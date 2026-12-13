# dogfood — a multi-subgraph `binaric project` demo

This directory is a working example of the Git-native, multi-subgraph workflow
introduced by `binaric project` (Step 4 of `GIT-WORKFLOW-PLAN.md`). It is also
the repo's *dogfood* fixture: the tooling is exercised against this project in
CI and by hand.

The point is to show a real dependency graph of subgraphs authored as plain-text
`.sexpr` sources that reference each other **symbolically** with `@name` call
refs, then imported, checked, tested and built with a single manifest.

## Layout

```
examples/dogfood/
├── binaric.json              # project manifest (roots / targets / tests)
├── policy/
│   └── demo-device.json      # device policy for the .birc target
├── src/                      # subgraph sources, one file per store name
│   ├── double.sexpr          # pure: x * 2          (testable)
│   ├── auth_check.sexpr      # [secret]            (leaf)
│   ├── bump_counter.sexpr    # [kv]                (leaf)
│   ├── format_hit_json.sexpr # pure                (leaf)
│   └── api_handler.sexpr     # [io kv secret clock http] orchestrator
└── .binaric/                 # layout-v2 store (committed to Git)
    ├── format.json           #   store_layout: 2, hash_version: 3
    ├── names/*.ref           #   one 64-hex + newline per bound name
    └── objects/*.bin         #   canonical blobs (blake3-verified)
```

The store's canonical objects and name refs are **committed** (that is what makes
`binaric diff origin/main HEAD` work). Git-ignored: `objects/*.sexpr` sidecars,
`history/`, and `build/` (see the repo-root `.gitignore` / `.gitattributes`,
written by `binaric git init`).

## The call graph

```
api_handler ──┬── @auth_check      [secret]
              ├── @bump_counter    [kv]
              └── @format_hit_json []  (pure)

double (pure, used only by `binaric project test`)
```

`api_handler.sexpr` calls the leaves with symbolic refs such as:

```sexpr
(call @auth_check [secret] ((cap secret) str) -> ((cap secret) bool) %f_sec %f_api)
```

This is the same shape as the canonical `#<hash>` form emitted by
`binaric project export-sexpr`, except the callee is named rather than pinned to
a hash. `import-dir` resolves `@name` refs in callee-before-caller order, so a
leaf never has to be imported before its callers (a missing callee is retried
after later files are bound).

## Workflow

Run from `examples/dogfood/` (paths in `binaric.json` resolve relative to it):

```sh
# 0. First time only: create the layout-v2 store marker and wire up the
#    repo-root .gitignore / .gitattributes entries.
binaric git init --store examples/dogfood/.binaric

# 1. Import the .sexpr sources into the store (idempotent).
binaric project import-dir src --store .binaric

# 2. Validate every target against cloud/device policy (add --strict to also
#    flag superseded/unpropagated hashes and annotation mismatches).
binaric project check
binaric project check --strict

# 3. Run manifest tests. `double` is pure, so it runs under the default-deny
#    interpreter AND the BIRC VM, and the two results must agree.
binaric project test

# 4. Build outputs (bundle / bytecode image / native ELF).
binaric project build cloud-app      # -> build/cloud-app.bnr
binaric project build api-handler    # -> build/api-handler.birc
binaric project build double-native  # -> build/double
binaric project build --all
```

Because the store is committed, the canonical form of `binaric diff` also works
across two refs for a subdirectory store:

```sh
binaric diff --git-store examples/dogfood/.binaric --format markdown origin/main HEAD
```

## Targets

| target          | kind   | root(s)                    | policy / check                                  |
|-----------------|--------|----------------------------|-------------------------------------------------|
| `cloud-app`     | bundle | all four subgraphs          | CBOM `allow_effects: [io kv secret clock http]` |
| `api-handler`   | birc   | `api_handler`               | `policy/demo-device.json`                       |
| `double-native` | elf    | `double`                    | pure, no policy                                 |

The `elf` target compiles the pure `double` root to a native executable; it
prints `42` for input `21`.

## CI

The `pr-diff` job in `.github/workflows/ci.yml` runs this exact `binaric diff`
on pull requests: it checks out with `fetch-depth: 0`, fetches the base ref,
builds a trusted `binaric` binary from the base branch, and diffs
`examples/dogfood/.binaric` between `origin/<base>` and `HEAD`, uploading the
markdown report as an artifact.
