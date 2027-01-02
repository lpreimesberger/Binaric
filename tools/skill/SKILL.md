---
name: binaric
description: Author, check, store, run, diff, and package Binaric S-expression RVSDG programs (.sexpr) using the binaric CLI. Use whenever writing, editing, testing, or debugging Binaric code.
---

# Binaric

Binaric is an **S-expression RVSDG graph language** written in `.sexpr` source files. **Write Binaric `.sexpr` only — NEVER write JavaScript, Python, Rust, or hand-written `.binaric` source files** (`.binaric/` is the binary object store directory, not a source file extension). The program is a graph of nodes, and edits are accepted or rejected by the compiler.

## Quickstart (read this first)

Minimal IO program (`write_hi.sexpr` — takes linear stdout cap, writes `"hi"`, returns stdout cap):

```sexpr
(program [io] ((%out (cap stdout))) -> ((cap stdout))
  (%msg (const str "hi"))
  (%out2 (bedrock stdout_write %out %msg))
  (results %out2))
```

Minimal pure function (`double.sexpr` — returns `x * 2`):

```sexpr
(program [] ((%x i64)) -> (i64)
  (%two (const i64 2))
  (%d (prim mul %x %two))
  (results %d))
```

Syntax rules:
- **Value/operand positions** (`prim`/`bedrock`/`call` args, `if`/`cond`/`select` condition and arms, `gamma`/`theta` inits, `(results ...)`) take a `%var`, a `?hole`, an **inline literal** (`42`, `-1`, `true`/`false`, `"str"`, `#x"ab"`), a `define`d constant name, or a **nested pure single-output expression**: `(const T lit)`, `(select c a b)`, a `prim` with exactly one output and no `buf` input or output (e.g. `(prim eq (prim add %x 1) 5)`), or a pure, single-output, non-linear `(call ...)`, `(if ...)`, or `(cond ...)`. Operands desugar left to right into the same flat SSA (same hash). Nested expressions may use outer `%var`s inside `if`/`cond`/`match`/`theta`/`par` bodies.
- **Always bound at statement level** (nesting is an error): `bedrock`, `periph`, `typed`, `spawn`, `seq`, `inject`, `gamma`, `theta`, `match`, `par`, every `buf_*` prim, multi-output prims (`bytes_at`, `bytes_slice`, `str_from_bytes`, `div_*`, `rem_*`), and any effectful, multi-output, or linear `call`/`if`/`cond`. Bind them with `(%v ...)` or `((%a %b) ...)` first. Regions still end with `(results ...)`: write `(then (results "neg"))`, never a bare value.
- **File-local constants (`define`):** `(define NAME literal)` goes between the program signature and the first statement and accepts `i64`, `bool`, `str`, or `bytes` literals (duplicate or reserved names are rejected). It expands to the same `const` nodes as writing the literal inline.
- **Multi-branch conditional (`cond`):** `(cond (c1 stmt* (results ...)) ... (else stmt* (results ...)))` desugars to nested `if`s, with at least one condition clause followed by `else`.
- **Named `theta` state updates (`next`):** `(next %cont (field val) ...)` may terminate a `theta` body in place of `(results %cont ...)`. Each `field` is a loop state variable name without `%`; unlisted fields carry their current value forward in slot order (omitting a consumed linear state variable still fails linearity checking).
- **Statement bindings:** single-output expressions bind as `(%x expr)` (`((%x) expr)` is also accepted); multi-output expressions (2+ outputs, including multi-output `if`/`gamma`/`theta`/`match`/`prim`/`bedrock`/`call`) destructure as `((%a %b ...) expr)`.
- **Variadic concat:** `(prim str_concat a b c ...)` and `(prim bytes_concat a b c ...)` take 2 or more operands and left-fold, e.g. `(prim str_concat "{\"k\":" %k "}")`.
- **Literals:** `(const i64 42)`, `(const bool true)` / `(const bool false)`, `(const str "a\"b")`, `(const bytes #x"deadbeef")`. String literal escapes are Rust-style: `\\`, `\"`, `\n`, `\r`, `\t`, `\0`, and `\u{XXXX}` (no `\b`, `\f`, or bare `\uXXXX`; to write a JSON escape like `\u0041`, double the backslash as `"\\u0041"`). In bash/sh, always quote heredocs (`<<'EOF'`) so backslashes aren't collapsed.
- **Sum return types:** a single `sum` return still needs the outer return-list parens: `-> ((sum (i64) (str)))`, never bare `-> (sum (i64) (str))`.
- **Every region** (`program`, `if` `then`/`else`, `gamma` `branch`, `theta`, `match` `arm`, `par` `branch`) **must end with `(results ...)`**.
- **Conditional pure value:** `(select %cond %then_val %else_val)` chooses between two same-typed non-linear values (sugar over `gamma`, no region boilerplate needed). Both arms are evaluated whatever `%cond` is: use `if` when an arm copies or builds a large `bytes` or `str`, for example the flush step of a chunked builder.
- **Comments & SPDX headers:** `;` starts a line comment and is stripped before canonicalization/hashing. Put REUSE/SPDX headers (`; SPDX-FileCopyrightText: <year> <owner>` and `; SPDX-License-Identifier: <SPDX>`) at the top of library `.sexpr` files without affecting BLAKE3 hashes.

Workflow:
1. Author `<name>.sexpr` using one of the two shapes above (never JavaScript/Python/Rust; run `binaric skill --effects io` or `--effects pure` for a shorter filtered inventory).
2. Validate or run directly: `binaric check <name>.sexpr` and `binaric run <name>.sexpr [--store <dir>] [--fs-root <dir>] [--fuel <n|unlimited>] [args...]` (both auto-read `.binaric` if present; non-cap args can be passed directly with caps auto-supplied). Note the output channels: `binaric run` writes program stdout lines to **stdout** and `results=[...]` to **stderr**. `.sexpr` runs use the in-memory `RecordingHost` by default or `OsHost` when `--fs-root <dir>` is passed (for other OS host grants such as `--allow-crypto`, `--allow-net`, or `--allow-sched`, export a `.bnr` bundle with `store export` or `project build` and run `binaric run <file.bnr> [--fuel <n|unlimited>] ...`; long-running servers and accept loops need `--fuel unlimited` to bypass the default 10,000-step budget). Guard expensive helper/scanner calls lazily inside `if` branches rather than computing every branch eagerly before `select`, so hot loops stay well inside the fuel budget. `@name` callees resolve from the store at check/put time, so file-by-file authoring must `binaric store put` callees **before** checking or storing callers (bottom-up), or place `.sexpr` files in a directory and use `binaric project import-dir <dir>` to resolve the call DAG automatically (subdirectories are skipped with a warning unless you pass `--recursive`). On rejection, inspect `{reason, legal_ops, legal_sources}` and fix the graph — do not rewrite from scratch or switch languages.
3. Store & run: `binaric store put <name>.sexpr --name <name>` (re-putting an existing name silently rebinds it; use `store propagate` to update callers), then `binaric store run <name> [--fuel <n|unlimited>] [--store <dir>] stdout` (for `(cap stdout)`) or `binaric store run <name> 21`. Unlike `binaric run`, `store run` prints a single JSON object (`{hash, stdout, kv, results}`) to **stdout** (pass `--` before program flags so `--fuel` / `--store` aren't consumed after `--`). `store run` executes on an in-memory host where derived caps such as `(cap key:hmac_sha256)` are not pre-populated from CLI placeholders — test them via a wrapper that mints them with `keygen_*` from `(cap key_rng)`. Positional CLI arg parsing: `i64`, `bool` (`true`/`false`), `str` (raw, no quote stripping — e.g. `$'\t foo \n'`), and `bytes` (`0x<hex>`, `#x"<hex>"`, or UTF-8). `store run` prints `Str(...)` results with Rust `Debug` escaping (`\u{1b}`, `\u{2028}`).
4. Multi-subgraph projects: `binaric git init`, `binaric project import-dir|check|test|build`, and `binaric diff`.

## Laws

1. A rejection carries `reason`, `legal_ops`, and `legal_sources`. The next edit is one of those ops.
2. **Capabilities `(cap ...)` and mutable buffers `buf` are both linear**: every linear value must be used **exactly once** (threaded through ops, consumed via `buf_freeze` or a `CapLaw::Destroy` op, or returned in `(results ...)` — including an empty `buf` returned by `buf_new` even when `ok` is `false`). The host mints root caps at entry; `CapLaw` is the only mint and the only destroy. `if` and `match` both auto-capture any outer var referenced in **any** branch/arm into **all** branches/arms, so every branch/arm must consume or return a captured linear value. Passing a linear var in `theta` init moves it into the loop: return the updated value in `results[1..]` and use `theta`'s output after the loop, never the original outer var.
3. A hole (`?h`) is an unfinished edit. `session show --graph-json` lists `open_holes` and `legal_sources`.
4. The effect list on `program` covers the body, including every callee.
5. `gamma` runs the false branch first, then the true branch. `if` is that gamma with the else region first. `theta` runs at least once: outer `(const ...)` bindings are cloned in, and outer non-linear bindings (`i64`, `bool`, `str`, `bytes`, pure `sum`) are auto-threaded as read-only loop invariants in the compiled IR (visible in `store show`), while **linear values (`cap`, `buf`) must still be threaded explicitly in `theta`'s state list**. Inside `theta`, `(results %cont %state0 ...)` must list `1 + N` values (`%cont` bool first: `true` repeats, `false` exits; followed by `N` updated state vars), and the surface `theta` expression still outputs **only your `N` explicit state vars** (never `%cont`, and never the auto-threaded invariants), returning the **final iteration's** updated state. On native builds, a `bytes` or `str` made inside a `theta` and carried as loop state is copied out of the iteration's arena (`binaric_promote_bytes`) **once per iteration**, so a loop that grows one large value costs quadratic time. Nest the loops: let the hot inner loop carry small state (an index, a `buf`, a short chunk), and append to the large value in the outer loop.
6. `call` names a callee with `@name` or `#` plus 64 hex digits. Call graphs are content-addressed BLAKE3 **acyclic DAGs**, so self-recursion (`@self`) is impossible by construction; express recursion iteratively with `theta` (e.g. an explicit stack or bitmask). A cap passed to a `call` comes back in its results, unless the callee consumed it, for example through a `/2` destructor: a helper `((%c (cap conn))) -> (bool i64)` that closes its connection is fine. A call cannot mint: without a linear `sum` in its signature, every cap in its results must be one that was passed in, so `() -> ((cap stdout))` and `((cap kv)) -> ((cap kv) (cap kv))` are rejected. The callee body stays in the store; store `@name` callees bottom-up before checking/putting callers, or bulk-import with `binaric project import-dir <dir>`. `store propagate` rewrites callers from an old hash to a new one; `--only-compatible` skips an effect mismatch. `@prev` is the previous hash of the name being edited.
7. **Close with a `/2` contract.** `stream_close/2`, `fs_close/2`, `conn_close/2`, `tx_close/2`, `key_destroy_ed25519/2` and the other `<name>/2` closes take the cap and return `(bool ok, i64 err)`. No cap comes back. The host releases the resource on every path (it closes the descriptor, zeroizes the key, drops the channel end) and then reports what went wrong, so the cap is gone whatever the result says, both outputs are plain values you may ignore, and a helper can open, use and close its own `(cap file)` or `(cap key:ed25519)` with no cap in its signature (see `close_file_total.sexpr` and `destroy_key_total.sexpr`). There is no retry, because there is nothing left to retry on. The bare names (`fs_close`, `stream_close`, `tx_close`, ...) are the legacy `/1` closes. They hand the cap back in a linear sum (tag 0 empty, tag 1 the cap and an errno), which forces the cap into the caller's error type, so do not write them in new code. Two families are deliberately not total, because on failure the caller still owns something live: a hand-off (`chan_send_<kind>`, `chan_send_after`, the `*_watch_t` watchers) returns a sum where tag 0 means the given cap or message is gone and tag 1 hands it back, and `child_wait` returns a sum whose failure arm hands the child cap back (the child may still be running, and the cap is the only handle that can kill and reap it). Return such a sum or `match` it. Every arm returns the same types. Binding a linear payload in a match arm does not consume it: the arm must destroy or return it (and capturing an outer linear value into any arm captures it into every arm, so every arm must consume or return it). A failure arm builds a missing success with `(inject <sum> 0)`.
8. `par` branches take disjoint inputs. A linear value is in one branch. Independent caps stay unordered until a data dependency or a `seq` node orders them: `((%x1 %y1) (seq %x %y))` takes one or more bare `%var` values (linear or plain) and hands them back in the same order only after every input's producer has finished. For TLS (`tls_accept`/`tls_connect`), always order `conn_close/2` after `tls_close/2` via `seq` (e.g. `((%ok1 %conn2) (seq %tls_ok %conn))` then `(bedrock conn_close/2 %conn2)`), because closing `(cap conn)` while `(cap tls)` is live tears down the TLS session (`EBUSY`).
9. `spawn` takes `Cap<Sched>` plus the callee arguments and returns `Cap<Sched>` plus the sum in the shapes table.
10. Errors are `bool`, `i64`, or a `sum`.

Text leaves through `stdout_write` (buffered until exit on `OsHost`) or `stream_write` (written and flushed immediately — use for live logs in long-running servers) with the cap threaded through every node. `env_get` reads an allowlisted variable. `i64_to_str` turns a number into text. For mutable buffers (`buf`), `buf_new` has no input `buf` and (like `bytes_slice`/`str_from_bytes`) returns `(ok, buf)`, whereas every op that takes a `buf` (`buf_len`, `buf_get`, `buf_set`, `buf_write`, `buf_read`) threads `buf` first: `(buf, ok, ...)`. `buf_new` is capped at 65535 bytes (matching the embedded VM's `u16` arena). For outputs larger than 65,535 bytes, use a chunked builder: allocate a chunk `<= 32768` bytes via `buf_new`, track `used` bytes, and whenever the next write (worst-case multi-byte unit) would exceed the chunk cap, `buf_freeze` the chunk -> `bytes_slice` `[0, used)` -> `bytes_concat` onto an accumulator `bytes`, allocate a fresh chunk with `buf_new`, and flush the final chunk after the loop. A `periph` node is a hardware contract; its cap is a parameterized resource such as `(cap pin:<n>)`. A typed channel end is `(cap (tx_t <T>))` or `(cap (rx_t <T>))`; its ops use `(typed <op> <T> <args...>)`. The event sources `chan_send_after_t`, `gpio_watch_t`, `touch_watch_t` and `stdin_watch_t` send one arm of a sum `T` and take the arm index (and the pin or panel) after `T`: `(typed gpio_watch_t <T> <k> <n> %pin %edge %tx)`.

`secret_get` reads the secret named by its `str` given as `--secret <Name>=<value>`, or for a native binary as the environment variable `BINARIC_SECRET_<Name>`. Names are **case-sensitive**: `"pg_password"` reads `BINARIC_SECRET_pg_password`, not `BINARIC_SECRET_PG_PASSWORD`. A missing secret reads as `""`, the same as an empty one, so check for `""` and fail early.

Window UI: a program with `[ui]` takes `(cap window)` from the host shell and loops on `ui_poll_event`, drawing whole BUI1 frames with `ui_present` and exiting on event kind `1`; retained images (`ui_image_*`, BUI1 `DrawImage`) and the shapes, frame format and event codes are in the inventory below (`UI_BEDROCK_v0.21.md`). `binaric run` supplies a scripted window that reports close at once. `binaric-ui run` grants only the window unless `--fs-root <dir>` is passed.

Node heads: `const`, `prim`, `bedrock`, `periph`, `typed`, `call`, `gamma`, `theta`, `match`, `inject`, `par`, `spawn`, `seq`, `if`, `select`.

Commands, with `--store .binaric` when the graphs are in a store:

- `binaric check <file.sexpr>`, `binaric run <file.sexpr> [--fs-root <dir>] [--fuel <n|unlimited>] [args...]`
- `binaric session show <file.json> --graph-json`
- `binaric session apply-batch` lines: `splice-hole <hole> <blueprint> -> $name`, `splice-edge <dst> <blueprint> in <u> out <u> -> $name`, `wire <src> <dst>`, `capture <src> <region>`, `commit`. Regions: `r0`, `$name.false`, `$name.true`, `$name.body`. Sources: `r0.a0`, `$name`. Destinations: `r0.res0`, `$name.in0`.
- `binaric store put|list|show|run|propagate|unbind|rm`
- `binaric project import-dir|check|test|build|export-sexpr|sbom`
- `binaric compile <file.sexpr|name> -o <out> [--strip]` (uses `./.binaric` by default; `--strip` leaves out symbols, as does `"strip": true` on an `elf` target in `binaric.json`)
- `binaric git init`, `binaric diff <old> <new>`
- `binaric cloud audit|invoke|serve`
- `binaric canon sync|submit|search|inspect|sources` — local Canon cache (`sync --relay <url> --trust <relay.bpub.json>` adds a signed relay; `submit --relay <url> --trust <relay.bpub.json> --record <file.pkg.json> [--bundle <file.bnr>]` or `--msg <file.bmsg.json>` posts to one); search hides retracted, security, and critical cells unless `--include-advised`
- `binaric mcp` — read-only stdio MCP discovery (`canon_search`, `canon_inspect`, `canon_advisories`, `binaric_skill`, `binaric_check`); `canon_sync` needs `--allow-sync`, `canon_pin` needs `--project`

On `cloud invoke` (`--path`, `--query`, `--api-key`, `--body`) and `cloud serve`, the host supplies each capability from its type, wherever it sits in the argument list. Non-cap `str` arguments follow in order: `path`, `query["key"]` (default `"default"`), `api_key`, `body`, and raw query string (`"k1=v1&k2=v2"`).

## Project Manifest (`binaric.json`) & Library Layout

Standard library repo layout (so every project has the same shape):

```text
<your-unique-lib-name>/
├── README.md             # human overview: public API, live catalog URL, and usage
├── LICENSE               # root license text matching binaric.json's SPDX `license`
├── binaric.json          # manifest (unique name, strict SPDX license, copyright, roots, targets, tests, pkg-deps)
├── lib/                  # library .sexpr sources (imported via `binaric project import-dir lib`)
├── test/                 # optional .sexpr test wrappers
├── examples/             # optional runnable examples
├── keys/                 # committed *.bpub.json public keys ONLY (never *.bkey.json)
├── .binaric/             # git-native object store (`binaric git init`)
├── dist/                 # (gitignored) built & signed .bnr / .pkg.json artifacts (auto-created on build)
└── docs/                 # (optional) `binaric pkg catalog-export` static mirror for GitHub Pages
```

```json
{
  "schema_version": 1,
  "name": "<your-unique-lib-name>",
  "license": "MIT OR Apache-2.0",
  "copyright": ["Copyright (c) 2026 <Author or Org>"],
  "store": ".binaric",
  "roots": {
    "fn_str": "fn_str",
    "fn_bytes": "fn_bytes"
  },
  "targets": {
    "lib": {
      "kind": "bundle",
      "roots": ["*"],
      "out": "dist/<your-unique-lib-name>.bnr"
    }
  },
  "tests": [
    { "name": "t1", "root": "fn_str", "args": ["hi", "0x6162"], "expect_str": "hi" },
    { "name": "t2", "root": "fn_bytes", "args": ["#x\"61\""], "expect_bytes": "0x61" }
  ]
}
```

- **Always choose a unique `name` per library** (for example `acme-http` or `acme-codecs` — **never** copy a placeholder or reuse another repo's name like `binaric-prims`, or packages and namespaces will collide).
- `roots` and `targets` are JSON objects (maps, not arrays). For `"kind": "bundle"`, `targets.<t>.roots` takes `["*"]` (all keys in top-level `roots`) or an explicit subset of keys from `roots`; omitting `targets` (`"targets": {}`) builds nothing and prints `"targets": []`.
- Commit `.binaric/` (`objects/*.bin`, `names/*.ref`, `manifest.json`) in library/app repos using `binaric git init`'s selective ignores, while excluding `dist/` and `*.bkey.json` in `.gitignore`.
- `license` must be a strict SPDX expression (`MIT`, `Apache-2.0 OR MIT`, `Apache-2.0 WITH LLVM-exception`, `LicenseRef-Proprietary`); `copyright` is a non-empty list of notice strings.
- Each `tests` entry requires `name` and `root`, formats `bytes` args as `"0x<hex>"`, `"#x\"<hex>\""`, or UTF-8, optionally sets `"cli_args": [...]` to grant `(cap args)` (other caps remain denied), and checks the first non-cap result with `expect_bool`, `expect_i64`, `expect_str`, `expect_bytes` (always hex: `6162`, `0x6162` or `#x"6162"`), or `expect_bytes_utf8` (the same check written as UTF-8 text); setting both bytes forms on one test is an error. `binaric project test [--fuel <n|unlimited>] [--jobs <n>]` raises the 10,000-step budget of each test and sets how many run at once (default: one per CPU; output order does not change).
- Optional `"pkg-deps"` entries (`package`, `namespace`, `indexes`, `catalog_trust`, `author_trust`, `allow_licenses`, `deny_licenses`) are pulled by `binaric pkg sync`; `binaric project sbom [--path binaric.json] [-o binaric.sbom.cdx.json]` emits a CycloneDX 1.5 SBOM + CBOM over the transitive call closure.

## Packages

Packages distribute a signed `.bnr` bundle plus a cryptographically signed record (anchored in author and catalog ML-DSA-87 public keys, never in the mirror), resolved by `<author_fp>/<name>` at monotonic `<seq>`. See `LIBRARY_COOKBOOK.md` for the full walkthrough.

Produce (author + catalog owner):
1. Build unsigned `.bnr` and sign it: `binaric project build --all` (or `binaric store export (<root>... | --all) -o dist/<pkg>.bnr`), then `binaric bundle sign dist/<pkg>.bnr --key <author.bkey.json|env:VAR|->`. (`--key` and `--catalog-key` accept a file path, `env:<VAR>` with raw JSON or base64 for diskless CI/Docker signing, or `-` for stdin.)
2. Sign the package record with a unique `--name`, strict SPDX `--license`, and `--copyright` (auto-reads `license`/`copyright` defaults from `./binaric.json` if present, or pass `--manifest <path>`):
   `binaric pkg record <bundle.bnr> --key <author.bkey.json> --name <unique/pkg> --seq <n> [--license <SPDX>] [--copyright "<text>"]... [--manifest binaric.json] [--summary "<text>"] -o <record.pkg.json>`. The record also commits to the exact file (`bundle_file_blake3`), so sign the bundle first and make a new record if the `.bnr` changes at all.
3. Add it to the catalog and countersign the head: `binaric pkg catalog-add <catalog_dir> --record <record.pkg.json> --bundle <bundle.bnr> --catalog-key <catalog.bkey.json> --author-trust <author.bpub.json>...`.
4. Export a static mirror tree: `binaric pkg catalog-export <catalog_dir> -o <static_dir>`, then serve over `file://`, `http://`, or `https://` (GitHub Pages: export to `docs/` and `touch docs/.nojekyll`).

Before publishing a library repo: write a concise human `README.md` and matching root `LICENSE` file, run `binaric store gc --prune-history`, keep `dist/` and `*.bkey.json` gitignored (done automatically by `binaric git init`), and finish all 4 Produce steps so consumers can `pkg get` over HTTPS.

Consume (device / app):
1. Import a fetched record + bundle locally: `binaric pkg import-local --bundle <bundle.bnr> --record <record.pkg.json> --trust <author.bpub.json>...`.
2. Search the Binaric Canon directory (`https://thatcatcamp.github.io/binaric-directory`, overridable via `--directory <url>` or `BINARIC_DIRECTORY`) at cell granularity when no `--index` is given, or search signed catalogs when `--index` is passed:
   `binaric pkg search [<query>...] [--directory <url>] [--index <url>]... [--trust <catalog.bpub.json>]... [--pure] [--effect <name>]... [--args <csv>] [--results <csv>] [--cap <cap>]... [--name <pkg>] [--license <spdx_id>] [--author <fp>] [--limit <n>] [--tls-ca <ca.pem>] [--json | --dep-json]`.
3. Pin a Canon package (or unique cell name) into `keys/` and `binaric.json` `pkg-deps` in one step (verifies ML-DSA-87 public keys against their SHA-256 fingerprints before writing, never overwrites conflicting pinned keys, and optionally syncs immediately):
   `binaric pkg pin <package_or_cell> [--namespace <ns>] [--directory <url>] [--manifest <binaric.json>] [--keys-dir <dir>] [--allow-license <id>]... [--deny-license <id>]... [--tls-ca <ca.pem>] [--sync] [--store <dir>] [--json]`.
4. Verify, fetch, and install directly: `binaric pkg get <author_fp>/<name>[@<seq>] [--index <url>]... [--trust <author.bpub.json>]... [--catalog-trust <catalog.bpub.json>]... [--allow-license <id>]... [--deny-license <id>]... [--namespace <ns>]`.
5. Sync manifest deps & check updates: `binaric pkg sync [--manifest binaric.json]`, `binaric pkg status`, `binaric pkg check-update <author_fp>/<name>[@<seq>]`.

Local state lives under `.binaric/` (`provenance/`, `mirrors.json`, `pkg-heads.json`, `pkg-config.json`); `binaric git init` already ignores ephemeral store caches plus `dist/` and `*.bkey.json`.

The marked regions below are generated from the compiler. `binaric skill --write` refreshes them. `binaric skill --check` fails when they drift. `hash_version` in the inventory is the canonical-byte format. The stamp is the BLAKE3 of the full unfiltered inventory.

<!-- binaric:inventory -->
hash_version: 3
hash_domain: binaric-rvsdg-v0.13
inventory_stamp: 29a2dc63ba393b052c647de443c295bfc573cc13d0154d67e8f33430c23bd36b
filter: all

`hash_version` is the canonical-byte format. `inventory_stamp` is the BLAKE3 of the unfiltered inventory body, so a filtered guide cites the same stamp.

55 primops, 238 bedrock contracts, 13 peripheral ops, 15 typed-channel ops.

## Types

`i64` `bool` `str` `bytes` `buf`

A capability is `(cap <resource>)`. A sum is `(sum <variant>...)`, and each variant is `(<field>...)`.

## Shapes

Legacy close of `(cap stdout)` (`stream_close`, `/1`): `(sum () ((cap stdout) i64))`. Tag 0 is empty. Tag 1 is the cap and an errno.

Total close of `(cap stdout)` (`stream_close/2`): `bool i64`. `(bool ok, i64 err)` and no cap. The host releases the resource on every path, so the cap is gone whatever the result says.

Open of `(cap file)` (`fs_open` result 1): `(sum ((cap file)) (i64))`. Tag 0 is the new cap. Tag 1 is an errno.

Spawn of one `i64` returns `(cap sched) (sum () (i64 i64))`.

## Effects

| bit | name |
| --- | --- |
| 0 | io |
| 1 | kv |
| 2 | secret |
| 3 | clock |
| 4 | http |
| 5 | fs |
| 6 | net |
| 7 | crypto |
| 8 | hw |
| 9 | raw |
| 10 | sched |
| 11 | proc |
| 12 | env |
| 13 | ui |
| 14 | clipboard |
| 15 | trust |

## Resources

| spelling |
| --- |
| `(cap stdout)` |
| `(cap kv)` |
| `(cap secret)` |
| `(cap clock)` |
| `(cap http)` |
| `(cap mono)` |
| `(cap stdin)` |
| `(cap stderr)` |
| `(cap log)` |
| `(cap fs_root)` |
| `(cap file)` |
| `(cap dns)` |
| `(cap net)` |
| `(cap net_scoped)` |
| `(cap conn)` |
| `(cap listener)` |
| `(cap public_rng)` |
| `(cap key_rng)` |
| `(cap nonce_counter)` |
| `(cap ota)` |
| `(cap tls)` |
| `(cap sched)` |
| `(cap tx)` |
| `(cap rx)` |
| `(cap env)` |
| `(cap proc)` |
| `(cap child)` |
| `(cap args)` |
| `(cap keystore)` |
| `(cap window)` |
| `(cap clipboard)` |
| `(cap trust)` |
| `(cap exit)` |
| `(cap key:ml_dsa_87)` |
| `(cap key:ed25519)` |
| `(cap key:aes_256_gcm)` |
| `(cap key:hmac_sha256)` |
| `(cap key:hmac_sha384)` |
| `(cap key:hmac_sha512)` |
| `(cap key:ml_kem_1024)` |
| `(cap key:kdf_secret)` |
| `(cap key:ecdsa_p384)` |
| `(cap tx:conn)` |
| `(cap tx:listener)` |
| `(cap tx:file)` |
| `(cap tx:child)` |
| `(cap tx:tx)` |
| `(cap tx:rx)` |
| `(cap rx:conn)` |
| `(cap rx:listener)` |
| `(cap rx:file)` |
| `(cap rx:child)` |
| `(cap rx:tx)` |
| `(cap rx:rx)` |
| `(cap pin:<n>)` |
| `(cap pwm:<n>)` |
| `(cap i2c:<n>)` |
| `(cap spi:<n>)` |
| `(cap audio:<n>)` |
| `(cap led:<n>)` |
| `(cap touch:<n>)` |
| `(cap display:<n>)` |
| `(cap dir:<n>)` |
| `(cap (tx_t <T>))` |
| `(cap (rx_t <T>))` |

## Primops

| name | in | out | notes |
| --- | --- | --- | --- |
| `add` | `i64 i64` | `i64` | wrapping `a + b` |
| `sub` | `i64 i64` | `i64` | wrapping `a - b` |
| `mul` | `i64 i64` | `i64` | wrapping `a * b` |
| `bitand` | `i64 i64` | `i64` | `a & b` |
| `eq` | `i64 i64` | `bool` | `a == b` |
| `lt` | `i64 i64` | `bool` | `a < b` (signed) |
| `str_eq` | `str str` | `bool` | `a == b` |
| `str_concat` | `str str` | `str` | `a + b` |
| `i64_to_str` | `i64` | `str` | decimal string |
| `not` | `bool` | `bool` | `!b` |
| `and` | `bool bool` | `bool` | `a && b` |
| `or` | `bool bool` | `bool` | `a \|\| b` |
| `bytes_len` | `bytes` | `i64` | byte length |
| `bytes_eq` | `bytes bytes` | `bool` | `a == b` |
| `bytes_concat` | `bytes bytes` | `bytes` | `a + b` |
| `bytes_at` | `bytes i64` | `bool i64` | `(b, idx)` -> `(in_range, byte)`; `false, 0` if `idx < 0` or `>= len` |
| `bytes_slice` | `bytes i64 i64` | `bool bytes` | `(b, start, count)` -> `(ok, slice)`; `count` is length (not end), requires `start >= 0`, `count >= 0`, `start + count <= len` |
| `bytes_of_u8` | `i64` | `bytes` | 1-byte slice `(v & 0xff)` |
| `str_as_bytes` | `str` | `bytes` | UTF-8 bytes of `str` |
| `str_from_bytes` | `bytes` | `bool str` | `(ok, str)`; `false, ""` on invalid UTF-8 |
| `bitor` | `i64 i64` | `i64` | `a \| b` |
| `bitxor` | `i64 i64` | `i64` | `a ^ b` |
| `bitnot` | `i64` | `i64` | `!a` |
| `shl` | `i64 i64` | `i64` | `(val, shift)` masked by `shift & 63` |
| `shr_u` | `i64 i64` | `i64` | unsigned `(val, shift)` masked by `shift & 63` |
| `shr_s` | `i64 i64` | `i64` | signed `(val, shift)` masked by `shift & 63` |
| `buf_new` | `i64 i64` | `bool buf` | `(len, fill)` -> `(ok, buf)` (`ok` first, unlike `buf_get`/`buf_set`/`buf_write`/`buf_read` which return `(buf, ok, ...)`); `0 <= len <= 65535`, `fill & 0xff`, `buf` is linear — even if `!ok`, consume or return it |
| `buf_of_bytes` | `bytes` | `buf` | mutable linear `buf` copy of `bytes` |
| `buf_len` | `buf` | `buf i64` | `(buf)` -> `(buf, len)` |
| `buf_get` | `buf i64` | `buf bool i64` | `(buf, idx)` -> `(buf, ok, byte)`; `false, 0` if OOB |
| `buf_set` | `buf i64 i64` | `buf bool` | `(buf, idx, byte)` -> `(buf, ok)`; requires `0 <= byte <= 255` |
| `buf_write` | `buf i64 bytes` | `buf bool` | `(buf, offset, data)` -> `(buf, ok)`; requires `offset + len <= buf_len` |
| `buf_read` | `buf i64 i64` | `buf bool bytes` | `(buf, offset, count)` -> `(buf, ok, bytes)`; `count` is length (not end) |
| `buf_freeze` | `buf` | `bytes` | consumes `buf`, returns immutable `bytes` |
| `div_s` | `i64 i64` | `bool i64` | `(a, b)` -> `(ok, a / b)` (signed); `false, 0` on `b == 0` or `i64::MIN / -1` |
| `rem_s` | `i64 i64` | `bool i64` | `(a, b)` -> `(ok, a % b)` (signed); `false, 0` on `b == 0` or `i64::MIN % -1` |
| `div_u` | `i64 i64` | `bool i64` | `(a, b)` -> `(ok, a / b)` (unsigned); `false, 0` on `b == 0` |
| `rem_u` | `i64 i64` | `bool i64` | `(a, b)` -> `(ok, a % b)` (unsigned); `false, 0` on `b == 0` |
| `lt_u` | `i64 i64` | `bool` | `a < b` (unsigned) |
| `rotl` | `i64 i64` | `i64` | `a.rotate_left(shift & 63)` (unsigned) |
| `rotr` | `i64 i64` | `i64` | `a.rotate_right(shift & 63)` (unsigned) |
| `clz` | `i64` | `i64` | count leading zero bits (64 for `0`) |
| `ctz` | `i64` | `i64` | count trailing zero bits (64 for `0`) |
| `popcnt` | `i64` | `i64` | count set bits |
| `bytes_find` | `bytes i64 bytes` | `bool i64` | `(data,start,pat)` -> `(ok,idx)` |
| `bytes_find_any` | `bytes i64 bytes` | `bool i64` | `(data,start,set)` -> `(ok,idx)` |
| `bytes_u16_le` | `bytes i64` | `bool i64` | `(b,off)` -> `(ok,u16)` |
| `bytes_u32_le` | `bytes i64` | `bool i64` | `(b,off)` -> `(ok,u32)` |
| `bytes_u64_le` | `bytes i64` | `bool i64` | `(b,off)` -> `(ok,i64)` |
| `bytes_of_u16_le` | `i64` | `bytes` | LE 2 bytes |
| `bytes_of_u32_le` | `i64` | `bytes` | LE 4 bytes |
| `bytes_of_u64_le` | `i64` | `bytes` | LE 8 bytes |
| `buf_set_u16_le` | `buf i64 i64` | `buf bool` | `(buf,off,v)` -> `(buf,ok)` |
| `buf_set_u32_le` | `buf i64 i64` | `buf bool` | `(buf,off,v)` -> `(buf,ok)` |
| `buf_set_u64_le` | `buf i64 i64` | `buf bool` | `(buf,off,v)` -> `(buf,ok)` |

## Bedrock

| contract | name | in | out | effects | cap law |
| --- | --- | --- | --- | --- | --- |
| `binaric.stdout.write/1` | `stdout_write` | `(cap stdout) str` | `(cap stdout)` | `io` | `preserve` |
| `binaric.kv.get/1` | `kv_get` | `(cap kv) str` | `(cap kv) i64` | `kv` | `preserve` |
| `binaric.kv.put/1` | `kv_put` | `(cap kv) str i64` | `(cap kv)` | `kv` | `preserve` |
| `binaric.secret.get/1` | `secret_get` | `(cap secret) str` | `(cap secret) str` | `secret` | `preserve` |
| `binaric.clock.now_ms/1` | `clock_now_ms` | `(cap clock)` | `(cap clock) i64` | `clock` | `preserve` |
| `binaric.http.respond/1` | `http_respond` | `(cap http) i64 str` | `(cap http)` | `http` | `preserve` |
| `binaric.kv.lookup/1` | `kv_lookup` | `(cap kv) str` | `(cap kv) bool i64` | `kv` | `preserve` |
| `binaric.secret.eq/1` | `secret_eq` | `(cap secret) bytes bytes` | `(cap secret) bool` | `secret` | `preserve` |
| `binaric.mono.now_ns/1` | `mono_now_ns` | `(cap mono)` | `(cap mono) i64` | `clock` | `preserve` |
| `binaric.mono.sleep_ms/1` | `sleep_ms` | `(cap mono) i64` | `(cap mono)` | `clock` | `preserve` |
| `binaric.stream.write/1` | `stream_write` | `(cap stdout) bytes` | `(cap stdout) bool i64` | `io` | `preserve` |
| `binaric.stderr.write/1` | `stderr_write` | `(cap stderr) bytes` | `(cap stderr) bool i64` | `io` | `preserve` |
| `binaric.stream.read/1` | `stream_read` | `(cap stdin) i64` | `(cap stdin) bool bytes i64` | `io` | `preserve` |
| `binaric.trace.emit/1` | `trace_emit` | `(cap log) i64 bytes` | `(cap log)` | `io` | `preserve` |
| `binaric.stream.close/1` | `stream_close` | `(cap stdout)` | `(sum () ((cap stdout) i64))` | `io` | `destroy stdout` |
| `binaric.stdin.close/1` | `stdin_close` | `(cap stdin)` | `(sum () ((cap stdin) i64))` | `io` | `destroy stdin` |
| `binaric.stderr.close/1` | `stderr_close` | `(cap stderr)` | `(sum () ((cap stderr) i64))` | `io` | `destroy stderr` |
| `binaric.fs.open/1` | `fs_open` | `(cap fs_root) bytes i64` | `(cap fs_root) (sum ((cap file)) (i64))` | `fs` | `mint fs_root -> (cap file)` |
| `binaric.fs.subdir/1` | `fs_subdir` | `(cap fs_root) bytes` | `(cap fs_root) (sum ((cap fs_root)) (i64))` | `fs` | `mint fs_root -> (cap fs_root)` |
| `binaric.fs.root_close/1` | `fs_root_close` | `(cap fs_root)` | `(sum () ((cap fs_root) i64))` | `fs` | `destroy fs_root` |
| `binaric.fs.read/1` | `fs_read` | `(cap file) i64` | `(cap file) bool bytes i64` | `fs` | `preserve` |
| `binaric.fs.write/1` | `fs_write` | `(cap file) bytes` | `(cap file) bool i64` | `fs` | `preserve` |
| `binaric.fs.sync/1` | `fs_sync` | `(cap file)` | `(cap file) bool i64` | `fs` | `preserve` |
| `binaric.fs.close/1` | `fs_close` | `(cap file)` | `(sum () ((cap file) i64))` | `fs` | `destroy file` |
| `binaric.fs.stat/1` | `fs_stat` | `(cap fs_root) bytes` | `(cap fs_root) bool i64 i64 i64` | `fs` | `preserve` |
| `binaric.fs.list/1` | `fs_list` | `(cap fs_root) bytes` | `(cap fs_root) bool bytes i64` | `fs` | `preserve` |
| `binaric.fs.remove/1` | `fs_remove` | `(cap fs_root) bytes` | `(cap fs_root) bool i64` | `fs` | `preserve` |
| `binaric.fs.rename/1` | `fs_rename` | `(cap fs_root) bytes bytes` | `(cap fs_root) bool i64` | `fs` | `preserve` |
| `binaric.fs.mkdir/1` | `fs_mkdir` | `(cap fs_root) bytes` | `(cap fs_root) bool i64` | `fs` | `preserve` |
| `binaric.net.resolve/1` | `net_resolve` | `(cap dns) bytes` | `(cap dns) bool bytes i64` | `net` | `preserve` |
| `binaric.net.connect/1` | `net_connect` | `(cap net) bytes i64` | `(cap net) (sum ((cap conn)) (i64))` | `net` | `mint net -> (cap conn)` |
| `binaric.net.listen/1` | `net_listen` | `(cap net) bytes i64` | `(cap net) (sum ((cap listener) i64) (i64))` | `net` | `mint net -> (cap listener)` |
| `binaric.net.accept/1` | `net_accept` | `(cap listener)` | `(cap listener) (sum ((cap conn)) (i64))` | `net` | `mint listener -> (cap conn)` |
| `binaric.net.restrict/1` | `net_restrict` | `(cap net) bytes` | `(cap net) (sum ((cap net_scoped)) (i64))` | `net` | `mint net -> (cap net_scoped)` |
| `binaric.net.scoped_connect/1` | `net_scoped_connect` | `(cap net_scoped) bytes i64` | `(cap net_scoped) (sum ((cap conn)) (i64))` | `net` | `mint net_scoped -> (cap conn)` |
| `binaric.net.scoped_close/1` | `net_scoped_close` | `(cap net_scoped)` | `(sum () ((cap net_scoped) i64))` | `net` | `destroy net_scoped` |
| `binaric.conn.read/1` | `conn_read` | `(cap conn) i64` | `(cap conn) bool bytes i64` | `net` | `preserve` |
| `binaric.conn.write/1` | `conn_write` | `(cap conn) bytes` | `(cap conn) bool i64` | `net` | `preserve` |
| `binaric.conn.close/1` | `conn_close` | `(cap conn)` | `(sum () ((cap conn) i64))` | `net` | `destroy conn` |
| `binaric.listener.close/1` | `listener_close` | `(cap listener)` | `(sum () ((cap listener) i64))` | `net` | `destroy listener` |
| `binaric.udp.send/1` | `udp_send` | `(cap net) bytes i64 bytes` | `(cap net) bool i64` | `net` | `preserve` |
| `binaric.udp.recv/1` | `udp_recv` | `(cap net) bytes i64 i64 i64` | `(cap net) bool bytes bytes i64 i64` | `net` | `preserve` |
| `binaric.crypto.random_bytes/1` | `random_bytes` | `(cap public_rng) i64` | `(cap public_rng) bool bytes i64` | `crypto` | `preserve` |
| `binaric.crypto.sha256/1` | `sha256` | `bytes` | `bytes` | `crypto` | `preserve` |
| `binaric.crypto.keygen_mldsa87/1` | `keygen_mldsa87` | `(cap key_rng)` | `(cap key_rng) (sum ((cap key:ml_dsa_87) bytes) (i64))` | `crypto` | `mint key_rng -> (cap key:ml_dsa_87)` |
| `binaric.crypto.sign_mldsa87/1` | `sign_mldsa87` | `(cap key:ml_dsa_87) bytes` | `(cap key:ml_dsa_87) bool bytes i64` | `crypto` | `preserve` |
| `binaric.crypto.verify_mldsa87/1` | `verify_mldsa87` | `bytes bytes bytes` | `bool` | `crypto` | `preserve` |
| `binaric.crypto.key_destroy_mldsa87/1` | `key_destroy_mldsa87` | `(cap key:ml_dsa_87)` | `(sum () ((cap key:ml_dsa_87) i64))` | `crypto` | `destroy key:ml_dsa_87` |
| `binaric.crypto.keygen_ed25519/1` | `keygen_ed25519` | `(cap key_rng)` | `(cap key_rng) (sum ((cap key:ed25519) bytes) (i64))` | `crypto` | `mint key_rng -> (cap key:ed25519)` |
| `binaric.crypto.sign_ed25519/1` | `sign_ed25519` | `(cap key:ed25519) bytes` | `(cap key:ed25519) bool bytes i64` | `crypto` | `preserve` |
| `binaric.crypto.verify_ed25519/1` | `verify_ed25519` | `bytes bytes bytes` | `bool` | `crypto` | `preserve` |
| `binaric.crypto.key_destroy_ed25519/1` | `key_destroy_ed25519` | `(cap key:ed25519)` | `(sum () ((cap key:ed25519) i64))` | `crypto` | `destroy key:ed25519` |
| `binaric.crypto.keygen_aes256gcm/1` | `keygen_aes256gcm` | `(cap key_rng)` | `(cap key_rng) (sum ((cap key:aes_256_gcm)) (i64))` | `crypto` | `mint key_rng -> (cap key:aes_256_gcm)` |
| `binaric.crypto.aead_seal_aes256gcm/1` | `aead_seal_aes256gcm` | `(cap key:aes_256_gcm) (cap nonce_counter) bytes bytes` | `(cap key:aes_256_gcm) (cap nonce_counter) bool bytes i64` | `crypto` | `preserve` |
| `binaric.crypto.aead_open_aes256gcm/1` | `aead_open_aes256gcm` | `(cap key:aes_256_gcm) bytes bytes` | `(cap key:aes_256_gcm) bool bytes i64` | `crypto` | `preserve` |
| `binaric.crypto.key_destroy_aes256gcm/1` | `key_destroy_aes256gcm` | `(cap key:aes_256_gcm)` | `(sum () ((cap key:aes_256_gcm) i64))` | `crypto` | `destroy key:aes_256_gcm` |
| `binaric.crypto.keygen_hmac_sha256/1` | `keygen_hmac_sha256` | `(cap key_rng)` | `(cap key_rng) (sum ((cap key:hmac_sha256)) (i64))` | `crypto` | `mint key_rng -> (cap key:hmac_sha256)` |
| `binaric.crypto.hmac_sha256_sign/1` | `hmac_sha256_sign` | `(cap key:hmac_sha256) bytes` | `(cap key:hmac_sha256) bool bytes i64` | `crypto` | `preserve` |
| `binaric.crypto.hmac_sha256_verify/1` | `hmac_sha256_verify` | `(cap key:hmac_sha256) bytes bytes` | `(cap key:hmac_sha256) bool` | `crypto` | `preserve` |
| `binaric.crypto.key_destroy_hmac_sha256/1` | `key_destroy_hmac_sha256` | `(cap key:hmac_sha256)` | `(sum () ((cap key:hmac_sha256) i64))` | `crypto` | `destroy key:hmac_sha256` |
| `binaric.ota.apply/1` | `ota_apply` | `(cap ota) bytes` | `(cap ota) bool i64` | `hw` | `preserve` |
| `binaric.tls.connect/1` | `tls_connect` | `(cap conn) bytes` | `(cap conn) (sum ((cap tls)) (i64))` | `net crypto` | `mint conn -> (cap tls)` |
| `binaric.tls.accept/1` | `tls_accept` | `(cap conn)` | `(cap conn) (sum ((cap tls)) (i64))` | `net crypto` | `mint conn -> (cap tls)` |
| `binaric.tls.read/1` | `tls_read` | `(cap tls) i64` | `(cap tls) bool bytes i64` | `net crypto` | `preserve` |
| `binaric.tls.write/1` | `tls_write` | `(cap tls) bytes` | `(cap tls) bool i64` | `net crypto` | `preserve` |
| `binaric.tls.close/1` | `tls_close` | `(cap tls)` | `(sum () ((cap tls) i64))` | `net crypto` | `destroy tls` |
| `binaric.chan.new/1` | `chan_new` | `(cap sched)` | `(cap sched) (sum ((cap tx) (cap rx)) (i64))` | `sched` | `mint sched -> tx, rx` |
| `binaric.chan.tx_dup/1` | `tx_dup` | `(cap tx)` | `(cap tx) (sum ((cap tx)) (i64))` | `sched` | `mint tx -> (cap tx)` |
| `binaric.chan.send/1` | `chan_send` | `(cap tx) bytes` | `(cap tx) bool i64` | `sched` | `preserve` |
| `binaric.chan.recv/1` | `chan_recv` | `(cap rx)` | `(cap rx) bool bytes i64` | `sched` | `preserve` |
| `binaric.chan.tx_close/1` | `tx_close` | `(cap tx)` | `(sum () ((cap tx) i64))` | `sched` | `destroy tx` |
| `binaric.chan.rx_close/1` | `rx_close` | `(cap rx)` | `(sum () ((cap rx) i64))` | `sched` | `destroy rx` |
| `binaric.chan.rx_dup/1` | `rx_dup` | `(cap rx)` | `(cap rx) (sum ((cap rx)) (i64))` | `sched` | `mint rx -> (cap rx)` |
| `binaric.env.get/1` | `env_get` | `(cap env) bytes` | `(cap env) bool bytes` | `env` | `preserve` |
| `binaric.proc.spawn/1` | `proc_spawn` | `(cap proc) bytes bytes bytes` | `(cap proc) (sum ((cap child)) (i64))` | `proc` | `mint proc -> (cap child)` |
| `binaric.child.write/1` | `child_write` | `(cap child) bytes` | `(cap child) bool i64` | `proc` | `preserve` |
| `binaric.child.close_stdin/1` | `child_close_stdin` | `(cap child)` | `(cap child) bool i64` | `proc` | `preserve` |
| `binaric.child.read/1` | `child_read` | `(cap child) i64` | `(cap child) bool bytes i64` | `proc` | `preserve` |
| `binaric.child.kill/1` | `child_kill` | `(cap child)` | `(cap child) bool i64` | `proc` | `preserve` |
| `binaric.child.wait/1` | `child_wait` | `(cap child)` | `(sum (i64) ((cap child) i64))` | `proc` | `destroy child` |
| `binaric.chan.send_after/1` | `chan_send_after` | `(cap mono) i64 bytes (cap tx)` | `(cap mono) (sum () ((cap tx) i64))` | `clock sched` | `hand keep mono give (cap tx)` |
| `binaric.chan.new_conn/1` | `chan_new_conn` | `(cap sched)` | `(cap sched) (sum ((cap tx:conn) (cap rx:conn)) (i64))` | `sched` | `mint sched -> tx:conn, rx:conn` |
| `binaric.chan.tx_dup_conn/1` | `tx_dup_conn` | `(cap tx:conn)` | `(cap tx:conn) (sum ((cap tx:conn)) (i64))` | `sched` | `mint tx:conn -> (cap tx:conn)` |
| `binaric.chan.send_conn/1` | `chan_send_conn` | `(cap tx:conn) bytes (cap conn)` | `(cap tx:conn) (sum () ((cap conn) i64))` | `sched` | `hand keep tx:conn give (cap conn)` |
| `binaric.chan.recv_conn/1` | `chan_recv_conn` | `(cap rx:conn)` | `(cap rx:conn) (sum (bytes (cap conn)) (i64))` | `sched` | `mint rx:conn -> (cap conn)` |
| `binaric.chan.tx_close_conn/1` | `tx_close_conn` | `(cap tx:conn)` | `(sum () ((cap tx:conn) i64))` | `sched` | `destroy tx:conn` |
| `binaric.chan.rx_close_conn/1` | `rx_close_conn` | `(cap rx:conn)` | `(sum () ((cap rx:conn) i64))` | `sched` | `destroy rx:conn` |
| `binaric.chan.new_listener/1` | `chan_new_listener` | `(cap sched)` | `(cap sched) (sum ((cap tx:listener) (cap rx:listener)) (i64))` | `sched` | `mint sched -> tx:listener, rx:listener` |
| `binaric.chan.tx_dup_listener/1` | `tx_dup_listener` | `(cap tx:listener)` | `(cap tx:listener) (sum ((cap tx:listener)) (i64))` | `sched` | `mint tx:listener -> (cap tx:listener)` |
| `binaric.chan.send_listener/1` | `chan_send_listener` | `(cap tx:listener) bytes (cap listener)` | `(cap tx:listener) (sum () ((cap listener) i64))` | `sched` | `hand keep tx:listener give (cap listener)` |
| `binaric.chan.recv_listener/1` | `chan_recv_listener` | `(cap rx:listener)` | `(cap rx:listener) (sum (bytes (cap listener)) (i64))` | `sched` | `mint rx:listener -> (cap listener)` |
| `binaric.chan.tx_close_listener/1` | `tx_close_listener` | `(cap tx:listener)` | `(sum () ((cap tx:listener) i64))` | `sched` | `destroy tx:listener` |
| `binaric.chan.rx_close_listener/1` | `rx_close_listener` | `(cap rx:listener)` | `(sum () ((cap rx:listener) i64))` | `sched` | `destroy rx:listener` |
| `binaric.chan.new_file/1` | `chan_new_file` | `(cap sched)` | `(cap sched) (sum ((cap tx:file) (cap rx:file)) (i64))` | `sched` | `mint sched -> tx:file, rx:file` |
| `binaric.chan.tx_dup_file/1` | `tx_dup_file` | `(cap tx:file)` | `(cap tx:file) (sum ((cap tx:file)) (i64))` | `sched` | `mint tx:file -> (cap tx:file)` |
| `binaric.chan.send_file/1` | `chan_send_file` | `(cap tx:file) bytes (cap file)` | `(cap tx:file) (sum () ((cap file) i64))` | `sched` | `hand keep tx:file give (cap file)` |
| `binaric.chan.recv_file/1` | `chan_recv_file` | `(cap rx:file)` | `(cap rx:file) (sum (bytes (cap file)) (i64))` | `sched` | `mint rx:file -> (cap file)` |
| `binaric.chan.tx_close_file/1` | `tx_close_file` | `(cap tx:file)` | `(sum () ((cap tx:file) i64))` | `sched` | `destroy tx:file` |
| `binaric.chan.rx_close_file/1` | `rx_close_file` | `(cap rx:file)` | `(sum () ((cap rx:file) i64))` | `sched` | `destroy rx:file` |
| `binaric.chan.new_child/1` | `chan_new_child` | `(cap sched)` | `(cap sched) (sum ((cap tx:child) (cap rx:child)) (i64))` | `sched` | `mint sched -> tx:child, rx:child` |
| `binaric.chan.tx_dup_child/1` | `tx_dup_child` | `(cap tx:child)` | `(cap tx:child) (sum ((cap tx:child)) (i64))` | `sched` | `mint tx:child -> (cap tx:child)` |
| `binaric.chan.send_child/1` | `chan_send_child` | `(cap tx:child) bytes (cap child)` | `(cap tx:child) (sum () ((cap child) i64))` | `sched` | `hand keep tx:child give (cap child)` |
| `binaric.chan.recv_child/1` | `chan_recv_child` | `(cap rx:child)` | `(cap rx:child) (sum (bytes (cap child)) (i64))` | `sched` | `mint rx:child -> (cap child)` |
| `binaric.chan.tx_close_child/1` | `tx_close_child` | `(cap tx:child)` | `(sum () ((cap tx:child) i64))` | `sched` | `destroy tx:child` |
| `binaric.chan.rx_close_child/1` | `rx_close_child` | `(cap rx:child)` | `(sum () ((cap rx:child) i64))` | `sched` | `destroy rx:child` |
| `binaric.chan.new_tx/1` | `chan_new_tx` | `(cap sched)` | `(cap sched) (sum ((cap tx:tx) (cap rx:tx)) (i64))` | `sched` | `mint sched -> tx:tx, rx:tx` |
| `binaric.chan.tx_dup_tx/1` | `tx_dup_tx` | `(cap tx:tx)` | `(cap tx:tx) (sum ((cap tx:tx)) (i64))` | `sched` | `mint tx:tx -> (cap tx:tx)` |
| `binaric.chan.send_tx/1` | `chan_send_tx` | `(cap tx:tx) bytes (cap tx)` | `(cap tx:tx) (sum () ((cap tx) i64))` | `sched` | `hand keep tx:tx give (cap tx)` |
| `binaric.chan.recv_tx/1` | `chan_recv_tx` | `(cap rx:tx)` | `(cap rx:tx) (sum (bytes (cap tx)) (i64))` | `sched` | `mint rx:tx -> (cap tx)` |
| `binaric.chan.tx_close_tx/1` | `tx_close_tx` | `(cap tx:tx)` | `(sum () ((cap tx:tx) i64))` | `sched` | `destroy tx:tx` |
| `binaric.chan.rx_close_tx/1` | `rx_close_tx` | `(cap rx:tx)` | `(sum () ((cap rx:tx) i64))` | `sched` | `destroy rx:tx` |
| `binaric.chan.new_rx/1` | `chan_new_rx` | `(cap sched)` | `(cap sched) (sum ((cap tx:rx) (cap rx:rx)) (i64))` | `sched` | `mint sched -> tx:rx, rx:rx` |
| `binaric.chan.tx_dup_rx/1` | `tx_dup_rx` | `(cap tx:rx)` | `(cap tx:rx) (sum ((cap tx:rx)) (i64))` | `sched` | `mint tx:rx -> (cap tx:rx)` |
| `binaric.chan.send_rx/1` | `chan_send_rx` | `(cap tx:rx) bytes (cap rx)` | `(cap tx:rx) (sum () ((cap rx) i64))` | `sched` | `hand keep tx:rx give (cap rx)` |
| `binaric.chan.recv_rx/1` | `chan_recv_rx` | `(cap rx:rx)` | `(cap rx:rx) (sum (bytes (cap rx)) (i64))` | `sched` | `mint rx:rx -> (cap rx)` |
| `binaric.chan.tx_close_rx/1` | `tx_close_rx` | `(cap tx:rx)` | `(sum () ((cap tx:rx) i64))` | `sched` | `destroy tx:rx` |
| `binaric.chan.rx_close_rx/1` | `rx_close_rx` | `(cap rx:rx)` | `(sum () ((cap rx:rx) i64))` | `sched` | `destroy rx:rx` |
| `binaric.chan.rx_dup_conn/1` | `rx_dup_conn` | `(cap rx:conn)` | `(cap rx:conn) (sum ((cap rx:conn)) (i64))` | `sched` | `mint rx:conn -> (cap rx:conn)` |
| `binaric.chan.rx_dup_listener/1` | `rx_dup_listener` | `(cap rx:listener)` | `(cap rx:listener) (sum ((cap rx:listener)) (i64))` | `sched` | `mint rx:listener -> (cap rx:listener)` |
| `binaric.chan.rx_dup_file/1` | `rx_dup_file` | `(cap rx:file)` | `(cap rx:file) (sum ((cap rx:file)) (i64))` | `sched` | `mint rx:file -> (cap rx:file)` |
| `binaric.chan.rx_dup_child/1` | `rx_dup_child` | `(cap rx:child)` | `(cap rx:child) (sum ((cap rx:child)) (i64))` | `sched` | `mint rx:child -> (cap rx:child)` |
| `binaric.chan.rx_dup_tx/1` | `rx_dup_tx` | `(cap rx:tx)` | `(cap rx:tx) (sum ((cap rx:tx)) (i64))` | `sched` | `mint rx:tx -> (cap rx:tx)` |
| `binaric.chan.rx_dup_rx/1` | `rx_dup_rx` | `(cap rx:rx)` | `(cap rx:rx) (sum ((cap rx:rx)) (i64))` | `sched` | `mint rx:rx -> (cap rx:rx)` |
| `binaric.stream.close/2` | `stream_close/2` | `(cap stdout)` | `bool i64` | `io` | `destroy total stdout` |
| `binaric.stdin.close/2` | `stdin_close/2` | `(cap stdin)` | `bool i64` | `io` | `destroy total stdin` |
| `binaric.stderr.close/2` | `stderr_close/2` | `(cap stderr)` | `bool i64` | `io` | `destroy total stderr` |
| `binaric.fs.root_close/2` | `fs_root_close/2` | `(cap fs_root)` | `bool i64` | `fs` | `destroy total fs_root` |
| `binaric.fs.close/2` | `fs_close/2` | `(cap file)` | `bool i64` | `fs` | `destroy total file` |
| `binaric.net.scoped_close/2` | `net_scoped_close/2` | `(cap net_scoped)` | `bool i64` | `net` | `destroy total net_scoped` |
| `binaric.conn.close/2` | `conn_close/2` | `(cap conn)` | `bool i64` | `net` | `destroy total conn` |
| `binaric.listener.close/2` | `listener_close/2` | `(cap listener)` | `bool i64` | `net` | `destroy total listener` |
| `binaric.tls.close/2` | `tls_close/2` | `(cap tls)` | `bool i64` | `net crypto` | `destroy total tls` |
| `binaric.chan.tx_close/2` | `tx_close/2` | `(cap tx)` | `bool i64` | `sched` | `destroy total tx` |
| `binaric.chan.rx_close/2` | `rx_close/2` | `(cap rx)` | `bool i64` | `sched` | `destroy total rx` |
| `binaric.chan.tx_close_conn/2` | `tx_close_conn/2` | `(cap tx:conn)` | `bool i64` | `sched` | `destroy total tx:conn` |
| `binaric.chan.rx_close_conn/2` | `rx_close_conn/2` | `(cap rx:conn)` | `bool i64` | `sched` | `destroy total rx:conn` |
| `binaric.chan.tx_close_listener/2` | `tx_close_listener/2` | `(cap tx:listener)` | `bool i64` | `sched` | `destroy total tx:listener` |
| `binaric.chan.rx_close_listener/2` | `rx_close_listener/2` | `(cap rx:listener)` | `bool i64` | `sched` | `destroy total rx:listener` |
| `binaric.chan.tx_close_file/2` | `tx_close_file/2` | `(cap tx:file)` | `bool i64` | `sched` | `destroy total tx:file` |
| `binaric.chan.rx_close_file/2` | `rx_close_file/2` | `(cap rx:file)` | `bool i64` | `sched` | `destroy total rx:file` |
| `binaric.chan.tx_close_child/2` | `tx_close_child/2` | `(cap tx:child)` | `bool i64` | `sched` | `destroy total tx:child` |
| `binaric.chan.rx_close_child/2` | `rx_close_child/2` | `(cap rx:child)` | `bool i64` | `sched` | `destroy total rx:child` |
| `binaric.chan.tx_close_tx/2` | `tx_close_tx/2` | `(cap tx:tx)` | `bool i64` | `sched` | `destroy total tx:tx` |
| `binaric.chan.rx_close_tx/2` | `rx_close_tx/2` | `(cap rx:tx)` | `bool i64` | `sched` | `destroy total rx:tx` |
| `binaric.chan.tx_close_rx/2` | `tx_close_rx/2` | `(cap tx:rx)` | `bool i64` | `sched` | `destroy total tx:rx` |
| `binaric.chan.rx_close_rx/2` | `rx_close_rx/2` | `(cap rx:rx)` | `bool i64` | `sched` | `destroy total rx:rx` |
| `binaric.crypto.key_destroy_mldsa87/2` | `key_destroy_mldsa87/2` | `(cap key:ml_dsa_87)` | `bool i64` | `crypto` | `destroy total key:ml_dsa_87` |
| `binaric.crypto.key_destroy_ed25519/2` | `key_destroy_ed25519/2` | `(cap key:ed25519)` | `bool i64` | `crypto` | `destroy total key:ed25519` |
| `binaric.crypto.key_destroy_aes256gcm/2` | `key_destroy_aes256gcm/2` | `(cap key:aes_256_gcm)` | `bool i64` | `crypto` | `destroy total key:aes_256_gcm` |
| `binaric.crypto.key_destroy_hmac_sha256/2` | `key_destroy_hmac_sha256/2` | `(cap key:hmac_sha256)` | `bool i64` | `crypto` | `destroy total key:hmac_sha256` |
| `binaric.fs.stat/2` | `fs_stat/2` | `(cap fs_root) bytes` | `(cap fs_root) bool i64 i64 i64 i64` | `fs` | `preserve` |
| `binaric.conn.peer_addr/1` | `conn_peer_addr` | `(cap conn)` | `(cap conn) bool bytes i64 i64` | `net` | `preserve` |
| `binaric.compress.gzip_compress/1` | `gzip_compress` | `bytes i64` | `bool bytes i64` | `[]` | `preserve` |
| `binaric.compress.gzip_decompress/1` | `gzip_decompress` | `bytes i64` | `bool bytes i64` | `[]` | `preserve` |
| `binaric.conn.set_timeouts/1` | `conn_set_timeouts` | `(cap conn) i64 i64` | `(cap conn) bool i64` | `net` | `preserve` |
| `binaric.args.count/1` | `args_count` | `(cap args)` | `(cap args) i64` | `io` | `preserve` |
| `binaric.args.get/1` | `args_get` | `(cap args) i64` | `(cap args) bool bytes` | `io` | `preserve` |
| `binaric.crypto.sha384/1` | `sha384` | `bytes` | `bytes` | `crypto` | `preserve` |
| `binaric.crypto.sha512/1` | `sha512` | `bytes` | `bytes` | `crypto` | `preserve` |
| `binaric.crypto.keygen_hmac_sha384/1` | `keygen_hmac_sha384` | `(cap key_rng)` | `(cap key_rng) (sum ((cap key:hmac_sha384)) (i64))` | `crypto` | `mint key_rng -> (cap key:hmac_sha384)` |
| `binaric.crypto.hmac_sha384_sign/1` | `hmac_sha384_sign` | `(cap key:hmac_sha384) bytes` | `(cap key:hmac_sha384) bool bytes i64` | `crypto` | `preserve` |
| `binaric.crypto.hmac_sha384_verify/1` | `hmac_sha384_verify` | `(cap key:hmac_sha384) bytes bytes` | `(cap key:hmac_sha384) bool` | `crypto` | `preserve` |
| `binaric.crypto.key_destroy_hmac_sha384/2` | `key_destroy_hmac_sha384/2` | `(cap key:hmac_sha384)` | `bool i64` | `crypto` | `destroy total key:hmac_sha384` |
| `binaric.crypto.keygen_hmac_sha512/1` | `keygen_hmac_sha512` | `(cap key_rng)` | `(cap key_rng) (sum ((cap key:hmac_sha512)) (i64))` | `crypto` | `mint key_rng -> (cap key:hmac_sha512)` |
| `binaric.crypto.hmac_sha512_sign/1` | `hmac_sha512_sign` | `(cap key:hmac_sha512) bytes` | `(cap key:hmac_sha512) bool bytes i64` | `crypto` | `preserve` |
| `binaric.crypto.hmac_sha512_verify/1` | `hmac_sha512_verify` | `(cap key:hmac_sha512) bytes bytes` | `(cap key:hmac_sha512) bool` | `crypto` | `preserve` |
| `binaric.crypto.key_destroy_hmac_sha512/2` | `key_destroy_hmac_sha512/2` | `(cap key:hmac_sha512)` | `bool i64` | `crypto` | `destroy total key:hmac_sha512` |
| `binaric.crypto.keygen_ml_kem_1024/1` | `keygen_ml_kem_1024` | `(cap key_rng)` | `(cap key_rng) (sum ((cap key:ml_kem_1024) bytes) (i64))` | `crypto` | `mint key_rng -> (cap key:ml_kem_1024)` |
| `binaric.crypto.ml_kem_1024_encap/1` | `ml_kem_1024_encap` | `(cap key_rng) bytes` | `(cap key_rng) (sum (bytes (cap key:kdf_secret)) (i64))` | `crypto` | `mint key_rng -> (cap key:kdf_secret)` |
| `binaric.crypto.ml_kem_1024_decap/1` | `ml_kem_1024_decap` | `(cap key:ml_kem_1024) bytes` | `(cap key:ml_kem_1024) (sum ((cap key:kdf_secret)) (i64))` | `crypto` | `mint key:ml_kem_1024 -> (cap key:kdf_secret)` |
| `binaric.crypto.key_destroy_ml_kem_1024/2` | `key_destroy_ml_kem_1024/2` | `(cap key:ml_kem_1024)` | `bool i64` | `crypto` | `destroy total key:ml_kem_1024` |
| `binaric.crypto.key_destroy_kdf_secret/2` | `key_destroy_kdf_secret/2` | `(cap key:kdf_secret)` | `bool i64` | `crypto` | `destroy total key:kdf_secret` |
| `binaric.crypto.hkdf_sha384_derive_aes256gcm/1` | `hkdf_sha384_derive_aes256gcm` | `(cap key:kdf_secret) bytes bytes` | `(cap key:kdf_secret) (sum ((cap key:aes_256_gcm)) (i64))` | `crypto` | `mint key:kdf_secret -> (cap key:aes_256_gcm)` |
| `binaric.crypto.hkdf_sha384_derive_hmac_sha384/1` | `hkdf_sha384_derive_hmac_sha384` | `(cap key:kdf_secret) bytes bytes` | `(cap key:kdf_secret) (sum ((cap key:hmac_sha384)) (i64))` | `crypto` | `mint key:kdf_secret -> (cap key:hmac_sha384)` |
| `binaric.crypto.hkdf_sha512_derive_hmac_sha512/1` | `hkdf_sha512_derive_hmac_sha512` | `(cap key:kdf_secret) bytes bytes` | `(cap key:kdf_secret) (sum ((cap key:hmac_sha512)) (i64))` | `crypto` | `mint key:kdf_secret -> (cap key:hmac_sha512)` |
| `binaric.crypto.hkdf_sha384_derive_kdf_secret/1` | `hkdf_sha384_derive_kdf_secret` | `(cap key:kdf_secret) bytes bytes` | `(cap key:kdf_secret) (sum ((cap key:kdf_secret)) (i64))` | `crypto` | `mint key:kdf_secret -> (cap key:kdf_secret)` |
| `binaric.crypto.key_open_ml_dsa_87/1` | `key_open_ml_dsa_87` | `(cap keystore) str` | `(cap keystore) (sum ((cap key:ml_dsa_87) bytes) (i64))` | `crypto` | `mint keystore -> (cap key:ml_dsa_87)` |
| `binaric.crypto.key_open_ed25519/1` | `key_open_ed25519` | `(cap keystore) str` | `(cap keystore) (sum ((cap key:ed25519) bytes) (i64))` | `crypto` | `mint keystore -> (cap key:ed25519)` |
| `binaric.crypto.key_open_aes_256_gcm/1` | `key_open_aes_256_gcm` | `(cap keystore) str` | `(cap keystore) (sum ((cap key:aes_256_gcm)) (i64))` | `crypto` | `mint keystore -> (cap key:aes_256_gcm)` |
| `binaric.crypto.key_open_hmac_sha256/1` | `key_open_hmac_sha256` | `(cap keystore) str` | `(cap keystore) (sum ((cap key:hmac_sha256)) (i64))` | `crypto` | `mint keystore -> (cap key:hmac_sha256)` |
| `binaric.crypto.key_open_hmac_sha384/1` | `key_open_hmac_sha384` | `(cap keystore) str` | `(cap keystore) (sum ((cap key:hmac_sha384)) (i64))` | `crypto` | `mint keystore -> (cap key:hmac_sha384)` |
| `binaric.crypto.key_open_hmac_sha512/1` | `key_open_hmac_sha512` | `(cap keystore) str` | `(cap keystore) (sum ((cap key:hmac_sha512)) (i64))` | `crypto` | `mint keystore -> (cap key:hmac_sha512)` |
| `binaric.crypto.key_open_ml_kem_1024/1` | `key_open_ml_kem_1024` | `(cap keystore) str` | `(cap keystore) (sum ((cap key:ml_kem_1024) bytes) (i64))` | `crypto` | `mint keystore -> (cap key:ml_kem_1024)` |
| `binaric.crypto.key_open_kdf_secret/1` | `key_open_kdf_secret` | `(cap keystore) str` | `(cap keystore) (sum ((cap key:kdf_secret)) (i64))` | `crypto` | `mint keystore -> (cap key:kdf_secret)` |
| `binaric.crypto.key_release_ml_dsa_87/2` | `key_release_ml_dsa_87/2` | `(cap key:ml_dsa_87)` | `bool i64` | `crypto` | `destroy total key:ml_dsa_87` |
| `binaric.crypto.key_release_ed25519/2` | `key_release_ed25519/2` | `(cap key:ed25519)` | `bool i64` | `crypto` | `destroy total key:ed25519` |
| `binaric.crypto.key_release_aes_256_gcm/2` | `key_release_aes_256_gcm/2` | `(cap key:aes_256_gcm)` | `bool i64` | `crypto` | `destroy total key:aes_256_gcm` |
| `binaric.crypto.key_release_hmac_sha256/2` | `key_release_hmac_sha256/2` | `(cap key:hmac_sha256)` | `bool i64` | `crypto` | `destroy total key:hmac_sha256` |
| `binaric.crypto.key_release_hmac_sha384/2` | `key_release_hmac_sha384/2` | `(cap key:hmac_sha384)` | `bool i64` | `crypto` | `destroy total key:hmac_sha384` |
| `binaric.crypto.key_release_hmac_sha512/2` | `key_release_hmac_sha512/2` | `(cap key:hmac_sha512)` | `bool i64` | `crypto` | `destroy total key:hmac_sha512` |
| `binaric.crypto.key_release_ml_kem_1024/2` | `key_release_ml_kem_1024/2` | `(cap key:ml_kem_1024)` | `bool i64` | `crypto` | `destroy total key:ml_kem_1024` |
| `binaric.crypto.key_release_kdf_secret/2` | `key_release_kdf_secret/2` | `(cap key:kdf_secret)` | `bool i64` | `crypto` | `destroy total key:kdf_secret` |
| `binaric.crypto.keygen_ecdsa_p384/1` | `keygen_ecdsa_p384` | `(cap key_rng)` | `(cap key_rng) (sum ((cap key:ecdsa_p384) bytes) (i64))` | `crypto` | `mint key_rng -> (cap key:ecdsa_p384)` |
| `binaric.crypto.sign_ecdsa_p384/1` | `sign_ecdsa_p384` | `(cap key:ecdsa_p384) bytes` | `(cap key:ecdsa_p384) bool bytes i64` | `crypto` | `preserve` |
| `binaric.crypto.verify_ecdsa_p384/1` | `verify_ecdsa_p384` | `bytes bytes bytes` | `bool` | `crypto` | `preserve` |
| `binaric.crypto.key_destroy_ecdsa_p384/2` | `key_destroy_ecdsa_p384/2` | `(cap key:ecdsa_p384)` | `bool i64` | `crypto` | `destroy total key:ecdsa_p384` |
| `binaric.crypto.key_open_ecdsa_p384/1` | `key_open_ecdsa_p384` | `(cap keystore) str` | `(cap keystore) (sum ((cap key:ecdsa_p384) bytes) (i64))` | `crypto` | `mint keystore -> (cap key:ecdsa_p384)` |
| `binaric.crypto.key_release_ecdsa_p384/2` | `key_release_ecdsa_p384/2` | `(cap key:ecdsa_p384)` | `bool i64` | `crypto` | `destroy total key:ecdsa_p384` |
| `binaric.net.tls_accept_with_key/1` | `tls_accept_with_key` | `(cap conn) (cap key:ecdsa_p384) bytes` | `(cap conn) (cap key:ecdsa_p384) (sum ((cap tls)) (i64))` | `net crypto` | `mint conn -> (cap tls)` |
| `binaric.ui.size/1` | `ui_size` | `(cap window)` | `(cap window) i64 i64 i64` | `ui` | `preserve` |
| `binaric.ui.set_title/1` | `ui_set_title` | `(cap window) str` | `(cap window) bool i64` | `ui` | `preserve` |
| `binaric.ui.measure_text/1` | `ui_measure_text` | `(cap window) i64 i64 i64 str` | `(cap window) i64 i64` | `ui` | `preserve` |
| `binaric.ui.present/1` | `ui_present` | `(cap window) bytes` | `(cap window) bool i64` | `ui` | `preserve` |
| `binaric.ui.poll_event/1` | `ui_poll_event` | `(cap window) i64` | `(cap window) i64 i64 i64 i64 str` | `ui` | `preserve` |
| `binaric.ui.image_stat/1` | `ui_image_stat` | `(cap window) bytes` | `(cap window) bool i64 i64 i64 i64 i64` | `ui` | `preserve` |
| `binaric.ui.image_load/1` | `ui_image_load` | `(cap window) bytes i64 i64` | `(cap window) i64 i64 i64 i64` | `ui` | `preserve` |
| `binaric.ui.image_create/1` | `ui_image_create` | `(cap window) i64 i64 i64` | `(cap window) i64 i64` | `ui` | `preserve` |
| `binaric.ui.image_encode_png/1` | `ui_image_encode_png` | `(cap window) i64` | `(cap window) bool bytes i64` | `ui` | `preserve` |
| `binaric.ui.image_free/1` | `ui_image_free` | `(cap window) i64` | `(cap window) bool i64` | `ui` | `preserve` |
| `binaric.ui.image_render/1` | `ui_image_render` | `(cap window) i64 bytes` | `(cap window) bool i64` | `ui` | `preserve` |
| `binaric.ui.clipboard_get/1` | `clipboard_get` | `(cap clipboard)` | `(cap clipboard) bool str i64` | `clipboard` | `preserve` |
| `binaric.ui.clipboard_set/1` | `clipboard_set` | `(cap clipboard) str` | `(cap clipboard) bool i64` | `clipboard` | `preserve` |
| `binaric.crypto.verify_mldsa87_ctx/1` | `verify_mldsa87_ctx` | `bytes bytes bytes bytes` | `bool` | `crypto` | `preserve` |
| `binaric.trust.count/1` | `trust_count` | `(cap trust)` | `(cap trust) i64` | `trust` | `preserve` |
| `binaric.trust.lookup/1` | `trust_lookup` | `(cap trust) bytes` | `(cap trust) bool i64 bytes str str i64` | `trust` | `preserve` |
| `binaric.trust.at/1` | `trust_at` | `(cap trust) i64` | `(cap trust) bool i64 bytes bytes str str i64` | `trust` | `preserve` |
| `binaric.compress.inflate_raw/1` | `inflate_raw` | `bytes i64` | `bool bytes i64` | `[]` | `preserve` |
| `binaric.ui.font_load/1` | `ui_font_load` | `(cap window) bytes i64` | `(cap window) i64 i64` | `ui` | `preserve` |
| `binaric.ui.font_free/1` | `ui_font_free` | `(cap window) i64` | `(cap window) bool i64` | `ui` | `preserve` |
| `binaric.ui.font_metrics/1` | `ui_font_metrics` | `(cap window) i64 i64` | `(cap window) bool i64 i64 i64 i64 i64 i64` | `ui` | `preserve` |
| `binaric.ui.set_fullscreen/1` | `ui_set_fullscreen` | `(cap window) bool` | `(cap window) bool i64` | `ui` | `preserve` |
| `binaric.compress.crc32/1` | `crc32` | `bytes` | `i64` | `[]` | `preserve` |
| `binaric.ui.measure_text_fx/1` | `ui_measure_text_fx` | `(cap window) i64 i64 i64 str` | `(cap window) i64 i64` | `ui` | `preserve` |
| `binaric.ui.text_advances/1` | `ui_text_advances` | `(cap window) i64 i64 str` | `(cap window) bool bytes i64` | `ui` | `preserve` |
| `binaric.ui.font_line_metrics/1` | `ui_font_line_metrics` | `(cap window) i64 i64` | `(cap window) bool i64 i64 i64 i64 i64` | `ui` | `preserve` |
| `binaric.conn.set_deadline/1` | `conn_set_deadline` | `(cap conn) i64` | `(cap conn) bool i64` | `net` | `preserve` |
| `binaric.net.connect_timeout/1` | `net_connect_timeout` | `(cap net) bytes i64 i64` | `(cap net) (sum ((cap conn)) (i64))` | `net` | `mint net -> (cap conn)` |
| `binaric.net.scoped_connect_timeout/1` | `net_scoped_connect_timeout` | `(cap net_scoped) bytes i64 i64` | `(cap net_scoped) (sum ((cap conn)) (i64))` | `net` | `mint net_scoped -> (cap conn)` |
| `binaric.chan.try_recv/1` | `chan_try_recv` | `(cap rx)` | `(cap rx) bool bytes i64` | `sched` | `preserve` |
| `binaric.exit.set/1` | `exit_set` | `(cap exit) i64` | `(cap exit) bool i64` | `io` | `preserve` |
| `binaric.hash.blake3/1` | `blake3` | `bytes` | `bytes` | `[]` | `preserve` |
| `binaric.crypto.sign_mldsa87_ctx/1` | `sign_mldsa87_ctx` | `(cap key:ml_dsa_87) bytes bytes` | `(cap key:ml_dsa_87) bool bytes i64` | `crypto` | `preserve` |
| `binaric.fs.lock/1` | `fs_lock` | `(cap file) i64` | `(cap file) bool i64` | `fs` | `preserve` |
| `binaric.fs.sync_dir/1` | `fs_sync_dir` | `(cap fs_root) bytes` | `(cap fs_root) bool i64` | `fs` | `preserve` |
| `binaric.net.conn_shutdown/1` | `conn_shutdown` | `(cap conn) i64` | `(cap conn) bool i64` | `net` | `preserve` |
| `binaric.chan.send_wait/1` | `chan_send_wait` | `(cap tx) bytes` | `(cap tx) bool i64` | `sched` | `preserve` |
| `binaric.net.ping/1` | `net_ping` | `(cap net) bytes i64` | `(cap net) bool i64 i64` | `net` | `preserve` |
| `binaric.net.scoped_ping/1` | `net_scoped_ping` | `(cap net_scoped) bytes i64` | `(cap net_scoped) bool i64 i64` | `net` | `preserve` |

Program arguments (`args_count`, `args_get` on `(cap args)`): read-only access to the invocation's 0-indexed program arguments (excluding `argv[0]`). `args_get` returns `(cap args, false, empty bytes)` when the index is negative or `>= count`. Default-granted on `binaric run` (pass `--` before program flags so the runner stops consuming options); `DevicePolicy` requires `"args"` in `caps`.

Native compiled ELFs accept host runtime flags before positional arguments (overriding `BINARIC_*` env vars): `--fs-root <dir>`, `--tls-cert <pem>`, `--tls-key <pem>`, `--tls-ca <pem>` (repeatable), `--max-tasks <n>`, `--chan-max-msgs <n>`, `--chan-max-bytes <n>`, `--clock-ms <ms>`, `--mono-ns <ns>`, `--secret <K=V>` (repeatable), `--trace-out <path>`, `--binaric-end` (stop host option parsing without forwarding), `--` (stop host option parsing; on `(cap args)` roots `--` itself is forwarded verbatim to `args_get`), and `--binaric-help`. Roots without `(cap args)` also treat `-h`/`--help` as help and reject unknown `--flags` or excess positionals; roots with `(cap args)` forward `-h`, `--help`, unknown `--flags`, `--`, and trailing arguments to `args_get`. Negative `i64` positionals (e.g. `-42`) work without `--`. Native binaries parse host options only as a leading prefix: parsing stops at the first non-host argument; pass `--binaric-end` before untrusted leading arguments.

Process exit status (`exit_set` on `(cap exit)`): `(cap exit, code i64) -> (cap exit, ok bool, err i64)`. Sets the status the process ends with once the program has returned normally; it does not stop anything, so results still print and every cap must still be closed. `code` is `0..=125`, else `(cap exit, false, 22)` and the status stays as it was. The last valid call wins; without one the status is `0`. A runtime error still exits `1` and a native trap `2`, whatever was set. `(cap exit)` is granted without a flag by `binaric run`, `store run`, native ELFs and `binaric-ui`. Return it from the entry; nothing closes it.

Filesystem (`fs_*`): `fs_open` takes an `i64` bitmask (`1`=read, `2`=write, `4`=create mode `0644`, `8`=trunc, `16`=append, `32`=exclusive create: errno `17` if the path exists, needs `4` and `2`; requires read or write bit and no bits above `63`, else errno `22`). Paths must be relative and symlink-free (absolute or escaping paths return errno `18`; missing paths return errno `2`). `fs_read` at EOF returns `(true, empty bytes, 0)`. `fs_write` returns `(cap file, true, bytes_written)` on success or `(cap file, false, errno)` on error. `fs_list` returns one `bytes` value holding every entry of the directory, back to back: each entry is a 4-byte little-endian `u32` length followed by that many bytes of the entry's bare name (no path, no terminator; raw OS bytes, UTF-8 in practice). Entries are sorted by plain byte comparison of their names; an empty directory gives empty `bytes`. Files, subdirectories and symlinks are all listed, unmarked (no trailing `/`, no type flag) and without `.`/`..`; probe a name with `fs_open` or `fs_list` to tell them apart. The empty path `""` lists the root itself. Listing a file returns errno `20`, a missing directory errno `2`. There is no entry-count limit; the whole listing comes back in one call. Decode by reading the 4-byte length at offset `o`, taking the next `len` bytes as a name, then continuing at `o + 4 + len` until the end.

Locks and durability: `fs_lock(cap file, mode i64) -> (cap file, ok bool, err i64)` locks the whole file for this open file: `0` unlock, `1` shared, `2` exclusive, `5` / `6` the same without waiting (errno `11` if held elsewhere), any other mode `22`. Closing the file unlocks it. Changing mode drops the old lock first. It is advisory (only other `fs_lock` users notice), except on Windows, so lock a separate `.lock` file. Waiting has no timeout; prefer `5` / `6` with `sleep_ms` between tries. `fs_sync_dir(cap fs_root, path bytes) -> (cap fs_root, ok bool, err i64)` flushes a directory's entries; an empty path or `.` is the root (`20` a file, `2` missing, `40` symlink, `18` outside the root). To replace a file so that it survives a crash: write a temporary file, `fs_sync`, `fs_close/2`, `fs_rename`, then `fs_sync_dir` on its directory.

Clock (`clock_now_ms`): returns Unix epoch milliseconds (time since `UNIX_EPOCH`), or the pinned value when the run was given `--clock-ms <ms>`. It is the same scale as the `mtime_ms` that `fs_stat/2` returns, so the two can be compared directly.

`fs_stat/2` (surface spelling `fs_stat/2`; bare `fs_stat` stays the `/1` contract): `(cap fs_root, path bytes) -> (cap fs_root, ok bool, size i64, kind i64, mtime_ms i64, err i64)`. `kind` is `1` file, `2` directory, `3` other. `mtime_ms` is the modification time in Unix epoch milliseconds (signed, `0` on error). Same containment rules as `fs_stat` (relative, symlink-free; errno `18` for absolute or escaping paths, `2` for a missing path).

`conn_peer_addr`: `(cap conn) -> (cap conn, ok bool, ip bytes, port i64, err i64)`. `ip` is the remote IP as text (`127.0.0.1`, `::1`) and `port` the remote port; it works on accepted and outbound connections. An invalid or closed connection gives `(conn, false, empty bytes, 0, 9)`.

`conn_set_timeouts`: `(cap conn, read_ms i64, write_ms i64) -> (cap conn, ok bool, err i64)`. Sets per-socket receive and send timeouts (`SO_RCVTIMEO` / `SO_SNDTIMEO`). Both values must be in `0..=86400000` (24 h, else errno `22` without modifying either timeout); `0` clears the timeout (restores blocking mode). Allowed while a TLS session is live on that `conn` (no `EBUSY`). Timeouts return errno `110` (`ETIMEDOUT`) on `conn_read`, `conn_write`, `tls_accept`, `tls_connect`, `tls_read`, and `tls_write`.

`conn_set_deadline`: `(cap conn, ms i64) -> (cap conn, ok bool, err i64)`. One time limit over everything done on the connection from now on: once `ms` milliseconds have passed, `conn_read`, `conn_write`, `tls_accept`, `tls_accept_with_key`, `tls_connect`, `tls_read` and `tls_write` fail with errno `110`, including a call already waiting. Servers should set it: `conn_set_timeouts` restarts on every socket call, so a client that trickles bytes can hold a connection for ever. `0` clears it, calling again replaces it (e.g. 10000 for the handshake and request, then more per response chunk); outside `0..=86400000` is errno `22` and changes nothing. Allowed while a TLS session is live. A write cut off by it may have sent part of its data, so close the connection.

`conn_shutdown`: `(cap conn, how i64) -> (cap conn, ok bool, err i64)`. `how` is `0` stop reading, `1` stop writing, `2` both, else errno `22`; `16` while a TLS session is live on the connection. The connection still has to be closed. Closing with unread request bytes resets the connection and the peer can lose the end of the response, so a server that answers early should write, `conn_shutdown` with `1`, `conn_read` until it returns empty bytes (under `conn_set_deadline`), then `conn_close/2`. Writing after `1` or `2` is errno `32`.

`net_connect_timeout(cap net, host bytes, port i64, timeout_ms i64)` and `net_scoped_connect_timeout(cap net_scoped, ...)` connect like `net_connect` / `net_scoped_connect` but give up after `timeout_ms` (`1..=60000`, over all of the host's addresses). Errors: `110` no answer, `111` refused (the host is up), `113` / `101` unreachable, `13` outside the policy, `22` bad argument. A name lookup counts toward the time but is not cut short, so pass an IP when the limit matters. `conn_set_deadline` limits what follows.

Ping (`net_ping`, `net_scoped_ping`) is `(cap, host bytes, timeout_ms i64) -> (cap, ok bool, rtt_us i64, err i64)`. It is an unprivileged echo only: no raw sockets. `timeout_ms` is `1..=60000`. An empty host, a NUL, or bad UTF-8 is errno `22`. `net_scoped_ping` and `--allow-net` use the same host rules as connect: `cidr:` and `lan` accept only IP literals. A refused socket is errno `13`, so a program can fall back to a TCP connect. The embedded VM checks the arguments and answers `ENOSYS` (`38`).

Network policies (`net_restrict`, `--allow-net`) are one target, then optionally `;port:<n>` or `;ports:<lo>-<hi>`. Targets: `host:<name_or_ip>` (that exact text), `cidr:<ip>/<prefix>` (IPv4 or IPv6), `lan` (loopback, private and link-local addresses, never public ones). `cidr:` and `lan` accept only IP literals, so a host name is errno `13`. `net_restrict` can only narrow what the host granted. Policies limit connecting and `udp_send`, not `net_listen` or `udp_recv`.

Concurrent connections: `(cap net)` is linear, so workers cannot share it. Mint one `(cap net_scoped)` per worker with `net_restrict` and hand it over with `spawn`, plus a `tx_dup_t` of a typed channel for the result. This worker reports `0` for open or the errno:

```sexpr
(program [net sched] ((%n (cap net_scoped)) (%tx (cap (tx_t i64))) (%host bytes) (%port i64) (%ms i64)) -> (bool)
  ((%n1 %sum) (bedrock net_scoped_connect_timeout %n %host %port %ms))
  (%res
    (match %sum
      (arm 0 (%c)
        ((%_ok %_err) (bedrock conn_close/2 %c))
        (results 0))
      (arm 1 (%e) (results %e))))
  ((%tx1 %sent %_serr) (typed chan_send_t i64 %tx %res))
  ((%_tok %_terr) (typed tx_close_t/2 i64 %tx1))
  ((%_nok %_nerr) (bedrock net_scoped_close/2 %n1))
  (results %sent))
```

Effects on different caps have no order of their own, so before a blocking `chan_recv_t` tie the receiver to the last `spawn`: `((%s2 %rx2) (seq %s1 %rx1))`. Otherwise the receive may run first and fail with `35` (deadlock). In a window, drain results with `chan_try_recv_t` between `ui_poll_event` calls that have a short timeout.

Receiving without waiting (`chan_try_recv`, `chan_try_recv_t`): the same results as `chan_recv` / `chan_recv_t`, but an empty channel answers at once. Errors: `11` empty while a sender (or a pending timer or watcher) is still open, so try again later; `32` empty and every sender closed, so no message will ever come; `9` bad handle. They never fail with `35`. Do not spin on `11`: do other work or wait (`ui_poll_event` with a timeout, `sleep_ms`) between tries. On the `no_std` device VM tasks switch only when one waits in `chan_recv`, so a loop that only tries never lets a sender task run there.

Sending never waits: `chan_send` and `chan_send_t` do NOT block when the queue is full. With 4096 messages or 64 MiB queued they fail with `105` (`ENOBUFS`) and the message is not queued. Raise the limits with `--chan-max-msgs` / `--chan-max-bytes` or `BINARIC_CHAN_MAX_MSGS` / `BINARIC_CHAN_MAX_BYTES`. A worker pool must check `ok` on every send or, better, bound the jobs in flight: send the first `K` jobs (`K` is a small multiple of the worker count), then send one more job only after receiving one result. Neither queue can then hold more than `K` messages.

Waiting to send (`chan_send_wait`, `chan_send_wait_t`) parks while the queue is full and sends when a receive frees room. `EPIPE` (`32`) if every receiver is already closed, `ENOBUFS` (`105`) if the message can never fit, `EDEADLK` (`35`) if nothing runnable remains. A linear `chan_send_wait_t` that fails returns the original message with its caps still live.

Native channels: typed channels (`chan_new_t`, `chan_send_t`, `chan_send_wait_t`, `chan_recv_t`, `chan_try_recv_t` and the typed dup and close ops) compile when the message type itself can. Channels that carry caps (`chan_send_conn` and the like), `chan_send_after` timers and the `*_watch_t` event sources run on the interpreter and BIRC only. `binaric check --native <file.sexpr>` tells you early: it fails and names the first op, and the subgraph it is in, that cannot be compiled.

Gzip (pure, no capability): `gzip_compress` is `(data bytes, level i64) -> (ok bool, gz bytes, err i64)`; `level` must be `0..=9` (else errno `22`) and the output is deterministic (header mtime 0, fixed OS byte), so equal inputs give equal bytes on every engine. `gzip_decompress` is `(gz bytes, max_out i64) -> (ok bool, data bytes, err i64)`; `max_out` is mandatory and must be `0..=67108864` (64 MiB), else errno `22`. Output larger than `max_out` returns `(false, empty bytes, 27)` (`EFBIG`), so a zip bomb is cut off at the cap. Corrupt, truncated or CRC-bad input, or any bytes after the first gzip member, return `(false, empty bytes, 22)` (`EINVAL`): only a single member is accepted. `inflate_raw` is `(data bytes, max_out i64) -> (ok bool, out bytes, err i64)` with the same `max_out` rule and errnos, for one raw DEFLATE stream with no header, as a ZIP method-8 member holds it; it has no checksum, so check the ZIP's size and CRC-32 yourself.

BLAKE3 (pure, no capability): `blake3` is `(data bytes) -> (digest bytes)`, the unkeyed 32-byte digest. It is fast and links no crypto library, so use it for content addresses and checksums; under cnsa-2.0 rules use `sha384` or `sha512`.

TLS (`tls_*`): `tls_accept` and `tls_connect` return both `(cap conn)` and `(cap tls)` as independent capability chains; closing `(cap conn)` while `(cap tls)` is live tears down the session (`EBUSY`), so use `seq` to order `conn_close/2` after `tls_close/2` (`((%ok1 %conn2) (seq %tls_ok %conn))`). For Binaric's own TLS client (`webpki`), `--tls-ca` must be a CA cert (`CA:TRUE`) that signed a separate leaf cert with matching SAN — a raw self-signed leaf passed as `--tls-ca` fails with `EPROTO`. `tls_accept_with_key(cap conn, cap key:ecdsa_p384, chain_pem bytes)` is a TLS 1.3 server whose P-384 private key never leaves the vault or TPM: it returns `(cap conn) (cap key) (sum ((cap tls)) (i64))`; `22` if the PEM is empty/invalid or the leaf public key is not the key's. The key is only used during the handshake. WebPKI interop only: cnsa-2.0 rejects it.

ECDSA P-384 (`keygen_ecdsa_p384`, `sign_ecdsa_p384`, `verify_ecdsa_p384`, `key_destroy_ecdsa_p384/2`; WebPKI interop only, rejected under cnsa-2.0): pubkey is 97 B uncompressed SEC1, signature is 96 B raw `r||s` over SHA-384 of the message (RFC 6979 deterministic, no low-S normalization), `file://` slot is a 48 B scalar in 1..n-1; `verify` returns false on any malformed input. A `tpm2://` ecdsa_p384 key is hw-native if the TPM has P-384 and SHA-384, else hw-sealed.

CNSA 2.0 (`sha384`, `sha512`, `keygen_hmac_sha384/512`, `hmac_sha384/512_sign|verify`, `keygen_ml_kem_1024`, `ml_kem_1024_encap|decap`, `hkdf_*`): keys never leave the vault as `Bytes`. `keygen_ml_kem_1024` returns the public encapsulation key (1568 B); `ml_kem_1024_encap(cap key_rng, ek)` returns `(ct, cap key:kdf_secret)` (ct 1568 B) and a malformed `ek` gives errno `22`; `ml_kem_1024_decap` with a wrong-length `ct` gives `22`, while a forged right-length `ct` succeeds with a different secret (FIPS 203 implicit rejection), so the mismatch only shows up when a derived key fails to open. Shared secrets are `(cap key:kdf_secret)`; the only way to use one is `hkdf_sha384_derive_aes256gcm`, `hkdf_sha384_derive_hmac_sha384`, `hkdf_sha512_derive_hmac_sha512` or `hkdf_sha384_derive_kdf_secret` with `(salt bytes, info bytes)`, each returning a new key cap. Release every key with its `key_destroy_<alg>/2` (`ml_kem_1024`, `kdf_secret`, `hmac_sha384`, `hmac_sha512`). The `no_std` VM answers `ENOSYS` for the keyed ops.

ML-DSA-87 contexts: `sign_mldsa87_ctx(cap key:ml_dsa_87, msg bytes, ctx bytes) -> (cap key:ml_dsa_87, ok bool, sig bytes, err i64)` signs under the FIPS 204 context `ctx`, for `verify_mldsa87_ctx(pk, msg, ctx, sig)`. Use a distinct context per kind of message (e.g. `binaric-msg-v1`) so a signature for one is never valid for another. A `ctx` over 255 bytes is errno `22`. `sign_mldsa87` / `verify_mldsa87` always use `binaric-crypto-v1`.

Key store (`(cap keystore)`, `key_open_<alg>`, `key_release_<alg>/2`; `<alg>` is `ml_dsa_87`, `ecdsa_p384`, `ed25519`, `aes_256_gcm`, `hmac_sha256`, `hmac_sha384`, `hmac_sha512`, `ml_kem_1024`, `kdf_secret`): `key_open_<alg>(cap keystore, slot str)` opens a host-configured named slot and returns `(cap keystore) (sum ((cap key:<alg>)) (i64))`; the asymmetric algs (`ml_dsa_87`, `ecdsa_p384`, `ed25519`, `ml_kem_1024`) also return the public key, `(sum ((cap key:<alg>) bytes) (i64))`. The slot name is `[A-Za-z0-9._-]{1,64}`. Errors in the `i64` arm: `2` slot not configured, `5` I/O failure reading the key file, `13` algorithm mismatch or tier below `--min-key-tier`, `22` bad slot name or malformed key material, `38` backend unavailable (`pkcs11://`, `enclave://`, `kms://` are reserved; `tpm2://` is real since v0.19c). The opened `(cap key:<alg>)` is the same linear key cap as a `keygen_*` result: sign, verify, derive and seal with it as usual. `(cap keystore)` has no destroy, so return it from the entry, or hand it to exactly one owner; give workers an opened key, never the store. Two ways to let go of a key: `key_release_<alg>/2` `(bool ok, i64 errno)` flushes the session handle and zeroizes the RAM copy and always returns `(true, 0)`; a persistent slot stays intact and can be opened again, an ephemeral key is simply freed. `key_destroy_<alg>/2` on an opened (persistent) key still flushes and zeroizes but refuses to erase the slot and returns `(false, 1)` (`EPERM`); on a `keygen_*` key it destroys as before. Prefer `key_release_*` for anything opened from a slot. Slots come from the host, default-deny: `--key-slot <name>=<uri>` (repeatable; `software://ephemeral/<label>` generates a key on first open and keeps it for the process, `file://<path>` reads raw or hex key bytes of the exact length: 32 B `ml_dsa_87` seed / `ed25519` / `aes_256_gcm` / `hmac_sha256`, 48 B `hmac_sha384`, 64 B `hmac_sha512` and `ml_kem_1024` `d||z` seed, 32..=64 B `kdf_secret`), `--key-policy <path.json>` (slots with expected `alg` and optional per-slot `tier`, plus optional `min_key_tier`), `--allow-keystore` (a store with no slots), and `--min-key-tier software|hw-sealed|hw-native` (default `software`; `file://` and `software://` are `software`). TPM 2.0 slots (v0.19c, pure-Rust client, no libtss2): `--key-slot <name>=tpm2:///dev/tpmrm0?blob=<slot.btpm>` or `tpm2+swtpm://<host>:<port>?blob=<slot.btpm>` (also `tpm2+swtpm:///<unix-socket>`; an emulator, `emulated: true`). A `.btpm` blob (JSON, no plaintext key bytes; its `slot` must equal the `--key-slot` name, else `13`) is made with `binaric key create --slot <name> --alg <alg> --backend <uri> --out <blob.btpm> [--pcr 0,7] [--import file://<path>] [--auth <src>]`, inspected with `binaric key info <blob.btpm>` (no TPM needed) and checked with `binaric key attest <blob.btpm> [--backend <uri>] [--auth <src>]` (JSON report, never prints secrets; `status` is `ok`, `fail`, `pcr-mismatch`, `srk-mismatch`, `auth-required`, `auth-fail` or `da-lockout`). `--auth <src>` (`env:VAR`, `file:PATH` or `-` for stdin; never a literal) protects the object with a passphrase: the TPM's dictionary-attack protection throttles guessing, the passphrase is never stored or sent in clear (blob `schema_version` 3, `auth_required`), and the slot then needs `--key-slot <name>=tpm2:///dev/tpmrm0?blob=<slot.btpm>&auth=env:VAR` (or `&auth=file:PATH`); without it, or with a wrong or locked-out TPM, `key_open_*` answers `13` (a missing passphrase never reaches the TPM). A `--key-policy` slot entry may set `"require_auth": true` to refuse any blob without an authValue (`13`). `hmac_sha256/384/512` keys are generated inside the TPM (`hw-native`: the key never enters RAM; sign and verify run in the TPM) when it implements the hash, else sealed (`hw-sealed`, e.g. a chip with no SHA-384 gives a sealed `hmac_sha384`, which `--min-key-tier hw-native` refuses with `13`); `ml_dsa_87`, `ml_kem_1024`, `aes_256_gcm` and `kdf_secret` seeds are always sealed (`hw-sealed`) and expanded in zeroized RAM at open, with the TPM handle already flushed. `--pcr` binds the object to the live PCRs (sha384 bank when allocated, else sha256): after a PCR changes the open fails with `13` without any authorization attempt. A native key holds one TPM object slot from open to `key_release`; a TPM without a resource manager (swtpm) has 3 slots, so keep at most 2 native keys open there. Sealed seeds cross the TPM interface only inside a salted AES-CFB parameter-encryption session (response HMACs verified, `EIO` on mismatch); `.btpm` schema 2 pins the SRK Name (`srk_name_hex`; a different SRK is `13`), `key info` and `key attest` report `srk_pinned` (schema 1 blobs open unpinned) and `attest` reports `param_encryption.cipher`. Any of the first three grants `(cap keystore)`; a program whose entry takes `(cap keystore)` is refused without one. `binaric run`, `cloud audit`, `bundle verify` and `project check` accept `--profile cnsa-2.0` (default `default`): it admits only CNSA 2.0 crypto contracts (SHA-384/512, HMAC-SHA-384/512, ML-DSA-87, ML-KEM-1024, `kdf_secret`/HKDF, AES-256-GCM, `random_bytes`) and rejects every other crypto contract, notably anything touching `sha256`, `hmac_sha256` or `ed25519` (including their `key_open_*`, `key_release_*` and `key_destroy_*`), through the whole call closure, and names the contract and the calling subgraph.

Window UI (`(cap window)`, effect `ui`, UI_BEDROCK_v0.21.md): the host shell opens one window and passes the cap to the entry; every op hands it back and nothing destroys it. `ui_size` gives logical `(w, h, scale_x1000)`. `ui_measure_text(cap window, font, size_px, max_w_px, text str)` gives `(w, h)`; `font` is `0` sans, `1` mono, `2` bold or a loaded font id, `size_px` `1..=512`, `max_w_px <= 0` does not wrap, a bad font or size gives `(0, 0)`. `ui_present(cap window, frame bytes)` draws one BUI1 display list or nothing: magic `BUI1`, then little-endian commands, at most 4096 commands and 256 KiB (errno `22` malformed, `27` oversize). Commands (`i32` coordinates, `u32` colors `0xRRGGBBAA`): `01` clear rgba; `02` fill x y w h, radius u16, rgba; `03` stroke x y w h, radius u16, width u16, rgba; `04` line x0 y0 x1 y1, width u16, rgba; `05` text x y max_w, font u16, size u16, rgba, len u16, utf8; `06` clip push x y w h; `07` clip pop; `08` blit x y, w u16, h u16, len u32 (`w*h*4`), rgba pixels; `09` draw image x y w h, image_id u32 (21 bytes; `w`/`h` >= 0, id != 0); `0A` fractional text x_64 y_64 max_w_64, font u16, size_64 u16 (`1..=32768`, 1/64 px), rgba, len u16, utf8. Retained images live on the window: `ui_image_stat` probes a PNG/JPEG/WebP header, `ui_image_load` decodes and may downscale, `ui_image_create` fills an RGBA8 image, `ui_image_render` draws a BUI1 list onto an image, `ui_image_encode_png` reads it back, `ui_image_free` releases it. At most 128 images and 64 MiB. `ui_font_load(cap window, font bytes, face_index)` gives `(id, err)`: ids from `3`, never reused, at most 8 MiB per file (`27`), 64 fonts (`12`) and 32 MiB (`105`), `22` for a bad file or face; load one static face per style (italic, bold italic, mono bold). `ui_font_free` releases it. A frame naming a font or image that is not live is `2` and draws nothing. `ui_font_metrics(cap window, font, size_px)` gives `(ok, ascent, descent, line_height, underline_y, underline_px, err)`, all times 1000 and measured down from the text `y`: draw each run at `y = baseline - ascent / 1000` to align mixed sizes and fonts. `ui_measure_text_fx(cap window, font, size_64, max_w_64, text)` gives unrounded `(w_x1000, h_x1000)`, `ui_text_advances(cap window, font, size_64, text)` gives packed LE `i32` per-scalar advances in thousandths of a px, and `ui_font_line_metrics(cap window, font, size_64)` gives the face's OpenType `(ok, ascent, descent, line_gap, upem, err)` (all x1000 except `upem`). `ui_set_fullscreen(cap window, bool)` gives `(ok, err)`; entering is `13` unless `binaric-ui` was started with `--fullscreen` or `--allow-fullscreen`; every change, including the user's exit chord (Alt+F11 or Super+Escape), arrives as event `11`. `ui_poll_event(cap window, timeout_ms)` (`<0` block, `0` poll, capped at 60000) gives `(kind, a, b, c, text)`: `0` none, `1` close requested, `2` resized (w, h, scale), `3` pointer move (x, y, button mask), `4`/`5` pointer down/up (x, y, button `1` left `2` right `3` middle), `6` scroll (dx_x10, dy_x10, mods), `7` key down (code, mods, repeat), `8` key up (code, mods), `9` text input (0, mods, 0, text), `10` redraw (w, h), `11` fullscreen changed (`1` fullscreen, `0` windowed). Mods: `1` shift, `2` ctrl, `4` alt, `8` super. Key `code` is the Unicode scalar of the character (`text` is the character) or `8` `Backspace`, `9` `Tab`, `13` `Enter`, `27` `Escape`, `1114112..=1114115` `ArrowUp`/`Down`/`Left`/`Right` (`text` is that name), `1114116..=1114121` `PageUp`/`PageDown`/`Home`/`End`/`Insert`/`Delete`, `1114122..=1114133` `F1` to `F12`; ignore codes you do not know. Always exit the loop on kind `1`. `binaric-ui` also grants `(cap mono)` with `--allow-mono` and `(cap args)` with `--allow-args` (the arguments after `--`; `pack` takes the same flags), and `(cap exit)` with no flag (`exit_set` gives the process status, with `--screenshot` too). For a networked window app, `--allow-net <policy|any>` grants `(cap net)` limited to a network policy (`lan`, `cidr:10.0.0.0/8;port:443`, `host:example.com`; quote the `;` in a shell), `--allow-dns` grants `(cap dns)`, and `--allow-sched` grants `(cap sched)` for `spawn`; all are refused by default, and the window title names them, for example `net(lan)`. Test headless with `binaric-ui run app --screenshot out.png --events events.json` (a JSON array of `{"kind": ...}` events, each with an optional `delay_ms` that advances the scripted `(cap mono)` clock), plus `--trace trace.json` (ordered polls, events, frames with BLAKE3 hashes, titles, fullscreen, image and font loads; identical between runs) and `--frames dir`. UI programs do not compile natively.

Clipboard (`(cap clipboard)`, effect `clipboard`, UI_BEDROCK_v0.21.md section 10): a linear capability separate from `(cap window)`, because reading the clipboard can expose secrets. `clipboard_get` returns `(cap clipboard) (bool ok) (str text) (i64 err)`; `clipboard_set` takes the cap and a `str` and returns the cap, `ok` and `err`. Text is UTF-8 plain text of at most 1048576 bytes: a longer `clipboard_set` is `27` before the host is called, and a host that returns more than that fails closed with `27`. An empty or non-text clipboard is `2`. A host with no clipboard answers `38`. `binaric-ui` grants the cap only with `--allow-clipboard`.

Trust (`(cap trust)`, effect `trust`): a read-only linear capability over the user's trusted public keys. `trust_count` returns the cap and an `i64` count (`0` when the ring is empty or the host has none). `trust_lookup(cap trust, pubkey_sha256 bytes)` returns `(cap trust) (bool found) (i64 alg) (bytes pubkey) (str label) (str roles) (i64 err)`; the digest must be 32 bytes (`22` otherwise), a missing key is `2`, and a host with no ring is `38`. `trust_at(cap trust, index)` walks entries sorted by `pubkey_sha256` and also returns the 32-byte digest; a bad index is `2`. `alg` is `1` (Ed25519) or `2` (ML-DSA-87). `roles` is a comma-separated sorted list. Nothing in the language adds or removes a key. `verify_mldsa87_ctx(pk, msg, ctx, sig)` verifies ML-DSA-87 under a caller context and returns `false` when `ctx` is longer than 255 bytes; `sign_mldsa87_ctx` makes such signatures.

## Peripheral

| contract | name | cap | in | out | effects | cap law |
| --- | --- | --- | --- | --- | --- | --- |
| `binaric.hw.gpio_set/1` | `gpio_set` | `(cap pin:<n>)` | `(cap pin:<n>) bool` | `(cap pin:<n>)` | `hw` | `preserve` |
| `binaric.hw.gpio_get/1` | `gpio_get` | `(cap pin:<n>)` | `(cap pin:<n>)` | `(cap pin:<n>) bool` | `hw` | `preserve` |
| `binaric.hw.pwm_set/1` | `pwm_set` | `(cap pwm:<n>)` | `(cap pwm:<n>) i64 i64` | `(cap pwm:<n>) bool i64` | `hw` | `preserve` |
| `binaric.hw.i2c_xfer/1` | `i2c_xfer` | `(cap i2c:<n>)` | `(cap i2c:<n>) i64 bytes i64` | `(cap i2c:<n>) bool bytes i64` | `hw` | `preserve` |
| `binaric.hw.spi_xfer/1` | `spi_xfer` | `(cap spi:<n>)` | `(cap spi:<n>) bytes` | `(cap spi:<n>) bool bytes i64` | `hw` | `preserve` |
| `binaric.hw.tone_play/1` | `tone_play` | `(cap audio:<n>)` | `(cap audio:<n>) i64 i64 i64` | `(cap audio:<n>) bool i64` | `hw` | `preserve` |
| `binaric.hw.led_write/1` | `led_write` | `(cap led:<n>)` | `(cap led:<n>) bytes` | `(cap led:<n>) bool i64` | `hw` | `preserve` |
| `binaric.hw.touch_read/1` | `touch_read` | `(cap touch:<n>)` | `(cap touch:<n>)` | `(cap touch:<n>) bool i64 i64 i64 i64` | `hw` | `preserve` |
| `binaric.hw.fill_rect/1` | `fill_rect` | `(cap display:<n>)` | `(cap display:<n>) i64 i64 i64 i64 i64` | `(cap display:<n>) bool i64` | `hw` | `preserve` |
| `binaric.hw.file_read/1` | `file_read` | `(cap dir:<n>)` | `(cap dir:<n>) str i64 i64` | `(cap dir:<n>) bool bytes i64` | `hw` | `preserve` |
| `binaric.hw.file_write/1` | `file_write` | `(cap dir:<n>)` | `(cap dir:<n>) str bytes` | `(cap dir:<n>) bool i64` | `hw` | `preserve` |
| `binaric.hw.draw_text/1` | `draw_text` | `(cap display:<n>)` | `(cap display:<n>) i64 i64 str i64 i64 i64` | `(cap display:<n>) bool i64` | `hw` | `preserve` |
| `binaric.hw.draw_text/2` | `draw_text/2` | `(cap display:<n>)` | `(cap display:<n>) i64 i64 str i64 i64 i64 i64` | `(cap display:<n>) bool i64` | `hw` | `preserve` |

## Typed Channels

Invoked with `(typed <op> <T> <args...>)`. Each contract ID is `<base>#<blake3(T)>`. The event sources (`chan_send_after_t`, `gpio_watch_t`, `touch_watch_t`, `stdin_watch_t`) take static data after `T`: `(typed <op> <T> <k> <args...>)`, or `(typed <op> <T> <k> <n> <args...>)` for the pin or panel watchers. `T` must be a sum whose variant `k` is exactly the source's payload, and the static data is part of the contract ID.

| contract | name | T | in | out | effects | cap law |
| --- | --- | --- | --- | --- | --- | --- |
| `binaric.chan.new_t/1#<T>` | `chan_new_t` | any | `(cap sched)` | `(cap sched) (sum ((cap (tx_t <T>)) (cap (rx_t <T>))) (i64))` | `sched` | `mint sched -> tx_t <T>, rx_t <T>` |
| `binaric.chan.tx_dup_t/1#<T>` | `tx_dup_t` | any | `(cap (tx_t <T>))` | `(cap (tx_t <T>)) (sum ((cap (tx_t <T>))) (i64))` | `sched` | `mint tx_t <T> -> (cap (tx_t <T>))` |
| `binaric.chan.rx_dup_t/1#<T>` | `rx_dup_t` | any | `(cap (rx_t <T>))` | `(cap (rx_t <T>)) (sum ((cap (rx_t <T>))) (i64))` | `sched` | `mint rx_t <T> -> (cap (rx_t <T>))` |
| `binaric.chan.send_t/1#<T>` | `chan_send_t` | copy | `(cap (tx_t <T>)) <T>` | `(cap (tx_t <T>)) bool i64` | `sched` | `preserve` |
| `binaric.chan.send_t/1#<T>` | `chan_send_t` | linear | `(cap (tx_t <T>)) <T>` | `(cap (tx_t <T>)) (sum () (<T> i64))` | `sched` | `hand keep tx_t <T> give <T>` |
| `binaric.chan.recv_t/1#<T>` | `chan_recv_t` | copy | `(cap (rx_t <T>))` | `(cap (rx_t <T>)) bool <T> i64` | `sched` | `preserve` |
| `binaric.chan.recv_t/1#<T>` | `chan_recv_t` | linear | `(cap (rx_t <T>))` | `(cap (rx_t <T>)) (sum (<T>) (i64))` | `sched` | `mint rx_t <T> -> <T>` |
| `binaric.chan.tx_close_t/1#<T>` | `tx_close_t` | any | `(cap (tx_t <T>))` | `(sum () ((cap (tx_t <T>)) i64))` | `sched` | `destroy tx_t <T>` |
| `binaric.chan.rx_close_t/1#<T>` | `rx_close_t` | any | `(cap (rx_t <T>))` | `(sum () ((cap (rx_t <T>)) i64))` | `sched` | `destroy rx_t <T>` |
| `binaric.chan.send_after_t/1#<T,k>` | `chan_send_after_t` | sum, arm k = `()` | `(cap mono) i64 (cap (tx_t <T>))` | `(cap mono) (sum () ((cap (tx_t <T>)) i64))` | `clock sched` | `hand keep mono give (cap (tx_t <T>))` |
| `binaric.hw.gpio_watch_t/1#<T,k,n>` | `gpio_watch_t` | sum, arm k = `bool i64` | `(cap pin:<n>) i64 (cap (tx_t <T>))` | `(cap pin:<n>) (sum () ((cap (tx_t <T>)) i64))` | `hw sched` | `hand keep pin:<n> give (cap (tx_t <T>))` |
| `binaric.hw.touch_watch_t/1#<T,k,n>` | `touch_watch_t` | sum, arm k = `i64 i64 i64` | `(cap touch:<n>) (cap (tx_t <T>))` | `(cap touch:<n>) (sum () ((cap (tx_t <T>)) i64))` | `hw sched` | `hand keep touch:<n> give (cap (tx_t <T>))` |
| `binaric.stream.stdin_watch_t/1#<T,k>` | `stdin_watch_t` | sum, arm k = `bytes` | `(cap stdin) (cap (tx_t <T>))` | `(cap stdin) (sum () ((cap (tx_t <T>)) i64))` | `io sched` | `hand keep stdin give (cap (tx_t <T>))` |
| `binaric.chan.tx_close_t/2#<T>` | `tx_close_t/2` | any | `(cap (tx_t <T>))` | `bool i64` | `sched` | `destroy total tx_t <T>` |
| `binaric.chan.rx_close_t/2#<T>` | `rx_close_t/2` | any | `(cap (rx_t <T>))` | `bool i64` | `sched` | `destroy total rx_t <T>` |
| `binaric.chan.try_recv_t/1#<T>` | `chan_try_recv_t` | copy | `(cap (rx_t <T>))` | `(cap (rx_t <T>)) bool <T> i64` | `sched` | `preserve` |
| `binaric.chan.try_recv_t/1#<T>` | `chan_try_recv_t` | linear | `(cap (rx_t <T>))` | `(cap (rx_t <T>)) (sum (<T>) (i64))` | `sched` | `mint rx_t <T> -> <T>` |
| `binaric.chan.send_wait_t/1#<T>` | `chan_send_wait_t` | copy | `(cap (tx_t <T>)) <T>` | `(cap (tx_t <T>)) bool i64` | `sched` | `preserve` |
| `binaric.chan.send_wait_t/1#<T>` | `chan_send_wait_t` | linear | `(cap (tx_t <T>)) <T>` | `(cap (tx_t <T>)) (sum () (<T> i64))` | `sched` | `hand keep tx_t <T> give <T>` |
<!-- /binaric:inventory -->

<!-- binaric:fixtures -->
These programs are the source the checker runs. A line `; teaches:` is the caption.

### hello_loop.sexpr

```sexpr
; teaches: theta and gamma thread a stdout cap. n=3 prints hello, world, hello. The false gamma branch runs first.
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

### if_flag.sexpr

```sexpr
; teaches: if is gamma with the else region first. Both arms thread the stdout cap. true prints hello, false prints world.
(program [io] ((%flag bool) (%out (cap stdout))) -> ((cap stdout))
  (%out2
    (if %flag
      (then
        (%hi (const str "hello"))
        (%w (bedrock stdout_write %out %hi))
        (results %w))
      (else
        (%wo (const str "world"))
        (%w (bedrock stdout_write %out %wo))
        (results %w))))
  (results %out2))
```

### par_pure.sexpr

```sexpr
; teaches: par branches take disjoint inputs. n=6 returns 7, 36, 5 in branch order.
(program [] ((%n i64)) -> (i64 i64 i64)
  (%one (const i64 1))
  ((%a %b %c)
    (par
      (branch
        (%s (prim add %n %one))
        (results %s))
      (branch
        (%d (prim mul %n %n))
        (%e (prim sub %n %one))
        (results %d %e))))
  (results %a %b %c))
```

### close_stdout.sexpr

```sexpr
; teaches: stream_close consumes the stdout cap and returns a linear sum. Tag 0 is empty success.
(program [io] ((%out (cap stdout))) -> ((sum () ((cap stdout) i64)))
  (%closed (bedrock stream_close %out))
  (results %closed))
```

### write_hi.sexpr

```sexpr
; teaches: callee. Takes the stdout cap, writes hi, and returns the cap.
(program [io] ((%out (cap stdout))) -> ((cap stdout))
  (%msg (const str "hi"))
  (%out2 (bedrock stdout_write %out %msg))
  (results %out2))
```

### call_write_hi.sexpr

```sexpr
; teaches: caller passes the stdout cap into @write_hi and gets it back. The callee body stays in the store.
(program [io] ((%out (cap stdout))) -> ((cap stdout))
  (%out2 (call @write_hi %out))
  (results %out2))
```

### pipeline.sexpr

```sexpr
; teaches: par, match, and inject. The producer sends 0x61 then 0x62 and closes Tx. The third recv is 32 (EPIPE). Both close sums are tag 0. The failure arm builds empty success with inject tag 0.
(program [sched] ((%s (cap sched))) -> ((cap sched) bytes bytes i64 (sum () ((cap tx) i64)) (sum () ((cap rx) i64)))
  ((%s1 %ch) (bedrock chan_new %s))
  ((%d0 %d1 %e2 %tc %rc)
    (match %ch
      (arm 0 (%tx %rx)
        ((%tc0 %a %b %e %rc0)
          (par
            (branch
              (%ma (const bytes #x"61"))
              ((%tx1 %ok1 %er1) (bedrock chan_send %tx %ma))
              (%mb (const bytes #x"62"))
              ((%tx2 %ok2 %er2) (bedrock chan_send %tx1 %mb))
              (%c (bedrock tx_close %tx2))
              (results %c))
            (branch
              ((%rx1 %k0 %g0 %x0) (bedrock chan_recv %rx))
              ((%rx2 %k1 %g1 %x1) (bedrock chan_recv %rx1))
              ((%rx3 %k2 %g2 %x2) (bedrock chan_recv %rx2))
              (%r (bedrock rx_close %rx3))
              (results %g0 %g1 %x2 %r))))
        (results %a %b %e %tc0 %rc0))
      (arm 1 (%err)
        (%nb (const bytes #x""))
        (%nt (inject (sum () ((cap tx) i64)) 0))
        (%nr (inject (sum () ((cap rx) i64)) 0))
        (results %nb %nb %err %nt %nr))))
  (results %s1 %d0 %d1 %e2 %tc %rc))
```

### close_file_total.sexpr

```sexpr
; teaches: close with fs_close/2. It returns (bool ok, i64 err) and no cap, and the host releases the file on every path, so this helper opens, reads and closes its own (cap file) and has no cap in its result types. An open failure is a value, not a stranded cap.
(program [fs] ((%root (cap fs_root)) (%path bytes)) -> ((cap fs_root) bool bytes i64)
  (%mode (const i64 1))
  ((%root1 %opened) (bedrock fs_open %root %path %mode))
  ((%ok %data %err)
    (match %opened
      (arm 0 (%f)
        (%n (const i64 4096))
        ((%f1 %rok %bytes %rerr) (bedrock fs_read %f %n))
        ((%cok %cerr) (bedrock fs_close/2 %f1))
        (%ok2 (prim and %rok %cok))
        (%err2 (select %rok %cerr %rerr))
        (results %ok2 %bytes %err2))
      (arm 1 (%oerr)
        (%no (const bool false))
        (%empty (const bytes #x""))
        (results %no %empty %oerr))))
  (results %root1 %ok %data %err))
```

### destroy_key_total.sexpr

```sexpr
; teaches: key_destroy_ed25519/2 zeroizes the key and frees its handle on every path. The helper mints a key, signs, destroys it, and returns the signature with no (cap key:ed25519) anywhere in its signature.
(program [crypto] ((%rng (cap key_rng)) (%msg bytes)) -> ((cap key_rng) bool bytes)
  ((%rng1 %made) (bedrock keygen_ed25519 %rng))
  ((%ok %sig)
    (match %made
      (arm 0 (%k %pk)
        ((%k1 %sok %s %serr) (bedrock sign_ed25519 %k %msg))
        ((%dok %derr) (bedrock key_destroy_ed25519/2 %k1))
        (results %sok %s))
      (arm 1 (%kerr)
        (%no (const bool false))
        (%empty (const bytes #x""))
        (results %no %empty))))
  (results %rng1 %ok %sig))
```
<!-- /binaric:fixtures -->
