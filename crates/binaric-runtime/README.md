# binaric-runtime

A standalone, portable runtime for executing verified Binaric `.bnr` bundles.

This crate is the **runtime half** of Binaric. It loads a pre-built portable
bundle, verifies its container + canonical hash + capability closure, and runs
it — either in place (interpreter or `BIRC` bytecode VM) or behind the stdlib
HTTP/1.1 cloud micro-runner. It intentionally pulls in **only** the `binaric`
library's public runtime API and has **no** dependency on `clang`/`llc`, the
editor, or the content-addressed store.

```text
binaric-runtime <command> [options]

commands:
  run <file.bnr> [options] [args...]
      Verify and execute a .bnr bundle in place with default-deny authority grants.

  serve <file.bnr> [options]
      Serve a .bnr bundle over the stdlib HTTP/1.1 micro-runner (cloud functions).

  version
      Print the runtime version.
```

## Quick start

```bash
cargo build --release -p binaric-runtime

# Run the canonical hello-world sample (prints hello/world/hello for n=3)
./target/release/binaric-runtime run tools/samples/hello_world.bnr 3

# Serve the multi-root cloud demo on 0.0.0.0:8080
./target/release/binaric-runtime serve tools/samples/cloud_api.bnr \
    --root api_handler --host 0.0.0.0 --port 8080 \
    --secret API_KEY=testsecret123

# then:
curl -s http://127.0.0.1:8080/health
curl -s -H 'X-Api-Key: testsecret123' 'http://127.0.0.1:8080/foo?key=mycounter'
```

## Default-deny grants

The runtime follows the same default-deny authority model as the full `binaric`
CLI. `stdout`/`stderr`/`stdin`/`log`/`clock`/`mono` are auto-granted; everything
else must be granted explicitly:

| Capability | `run` flag | `serve` flag |
| :--- | :--- | :--- |
| rooted filesystem | `--fs-root <dir>` | — |
| TCP/UDP networking | `--allow-net <policy\|any>` | — |
| DNS resolution | `--allow-dns` | — |
| secrets | `--secret KEY=VALUE` | `--secret KEY=VALUE` |
| KV store | `--kv <path\|:memory:>` | — |
| outbound HTTP | `--allow-http` | — |
| crypto families | `--allow-crypto` | — |
| GPIO pins | `--allow-pin <n>` | — |
| cloud effect allow/deny | — | `--allow` / `--deny` |

The `serve` command additionally applies a CBOM (cloud bill of materials)
policy: the bundle's combined effect mask must not intersect the deny list
(default `--deny pure`, i.e. a pure side-effect-free handler is rejected as a
safety valve for the HTTP entrypoint).

## Engines

| Name | Flag | Notes |
| :--- | :--- | :--- |
| `birc` | `--engine birc` (default) | `BIRC` v1 bytecode VM, hash-pinned fast-path on |
| `interp` | `--engine interp` | direct RVSDG interpreter |

## Portability

The runtime depends on the `binaric` library, whose `os_host.rs` host shim now
uses portable `std::fs`/`std::path` backends (a path-based sandbox via
`canonicalize` + a component-by-component `symlink_metadata` walk) plus
`std::os::unix`/`std::os::windows` name encoding, with **no** raw Linux
syscalls or `std::os::fd`. The runtime builds and runs on Linux, macOS and
Windows.

> Note: on macOS/Windows the path-based sandbox has a small TOCTOU window
> versus the race-free `openat2` it replaces on Linux — an accepted first-port
> tradeoff (see the comment in `src/os_host.rs`).

## Container image

See the repo-root [`Dockerfile`](../../Dockerfile) for the multi-arch
`linux/amd64` + `linux/arm64` cloud-serve image.
