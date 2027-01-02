# Binaric Bedrock Services: Contract Catalog (rev 2)

**Status:** Harmonized after review round 1 (Claude drafted, Grok and Gemma reviewed). Owner: Claude. The original draft with every reviewer block is preserved in `BEDROCK_CONTRACTS.review-r1.md`. Credits below are inline: *(G)* = Grok, *(Ge)* = Gemma.

**Baseline (shipped, v0.4, commit `8f65081`):**
- `ResourceId`: `Stdout`, `Kv`, `Secret`, `Clock`, `Http`.
- `BedrockId`: `StdoutWrite`, `KvGet`, `KvPut`, `SecretGet`, `ClockNowMs`, `HttpRespond`.
- `EffectMask`: `IO`, `KV`, `SECRET`, `CLOCK`, `HTTP`.
- `PrimOp`: `Add Sub Mul BitAnd Eq Lt StrEq StrConcat I64ToStr Not And Or`.
- Types: `I64`, `Bool`, `Str`, `Fn`, `Cap`.

**v0.5 shipped (commit `d767ea2`):** `Type::Bytes`, `#x"..."` hex literals, 14 byte/str/bitwise primops (`BytesLen`/`Eq`/`Concat`/`At`/`Slice`/`OfU8`, `StrAsBytes`/`FromBytes`, `BitOr`/`Xor`/`Not`, `Shl`/`ShrU`/`ShrS`), multi-output `PrimOp` + CSE port rewriting, `ResourceId::{Mono, Stdin, Stderr}`, and the 7 Tier-0 `Preserve` contracts (`KvLookup`, `SecretEq`, `MonoNowNs`, `SleepMs`, `StreamWrite`, `StderrWrite`, `StreamRead`) across all 4 backends (`interp`, `BIRC`, `#![no_std]` XIP, LLVM 18 ELF).

This catalog **amends that set**; it does not replace it. Notation: `name: (inputs) -> (outputs) ! EFFECTS`. `Cap<R>` is linear. "Triple" means the `(Bool ok, T value, I64 err)` convention (`value` is a typed zero and `err` an error code when `ok` is false; `err` is 0 when `ok`).

---

## 0. What Qualifies as Bedrock

Bedrock is **trusted host code**, so the catalog's size is the trusted computing base. The rule *(G, Ge)*: anything that can be a content-addressed `Call` stays out.

| Test | Examples | Result |
| :--- | :--- | :--- |
| **Needs the host** | files, sockets, clock, GPIO | Bedrock contract, behind a `Cap` |
| **Must be sealed** | AES-GCM, ML-KEM, signature verify | Sealed bedrock: opaque boundary, constant-time, no inlining |
| **Is a pure step a graph can't express** | byte length, byte at index, shifts | **PrimOp**, not a contract (§2) |
| **Everything else** | hashing, base64, JSON, regex, sorting, formatting, TLS | Ordinary white-box `Call`s; native speed via hash-pinned fast paths (§4) |

### Design rules

1. **No ambient authority.** Every host interaction consumes and returns a `Cap<R>`. No global stdout, `errno`, cwd or `getenv`. Root caps are minted only by `HostEnv` at entry.
2. **Bytes, not C strings.** Lengths are explicit; no NUL termination.
3. **Errors are values.** Failure is a normal result. `MAY_TRAP` is for programmer errors only.
4. **Cap-threading stays in the core IR** *(G, Ge)*. Every call moves the cap in and out. No borrow judgment; ergonomics are solved in the projection/editor (the v0.4 auto-capturing `if` sugar is the precedent: 0 IR/verify errors and 23-37% fewer output tokens).
5. **Pure services are `Call`s, identified by their reference graph.** A native fast path is the host substituting a hash, never a second contract.
6. **Granted caps are nominal; derived caps are family-typed** (see §3, §5, §6).
7. **A dummy cap is a forgery.** No signature may return a placeholder cap on failure (this is why sum types gate §3).

---

## 1. Capability Laws (extends `assert_conserves_caps`)

Today every bedrock contract must have identical input and output cap multisets *(G)*. That blocks anything that opens, closes, or restricts a resource. Replace the single assert with a per-contract **law**:

| Law | Rule | Examples |
| :--- | :--- | :--- |
| `Preserve` | input cap multiset == output cap multiset (today's rule) | `stdout_write`, `kv_get`, `clock_now_ms`, `stream_read`, `sign` |
| `MintDerived(P -> C)` | outputs gain a cap `C` derived from an input cap `P` that is also returned (fork) | `fs_open`, `fs_subdir`, `net_restrict`, `net_connect`, `keygen` |
| `Destroy(C)` | outputs lose cap `C`; only the destructor for that resource may do this | `stream_close`, `key_destroy` |
| `DestroyTotal(C)` *(v0.15)* | input is exactly `Cap<C>`; outputs are `(Bool ok, I64 err)` and hold no cap. The cap is gone on **every** path | `stream_close/2`, `key_destroy_*/2` (§1.1) |

Invariants: `HostEnv` at entry is the **only** minter of root caps; a contract may mint only from a cap it was given; derived caps stay linear; a cap is dead only when `Destroy` *succeeds*.

**Attenuation forks; it doesn't consume** *(decision, resolves G's "pick one")*: `net_restrict: (Cap<Net>, Policy) -> (Cap<Net>, Sum<Cap<NetScoped>, Err>)`. The parent is always returned, so a failed restriction cannot lose authority, and handing the child to a subgraph already removes it from the caller through linearity. Consuming variants are not offered. *(Ge's two signatures; this is the second.)*

**`MintDerived` and `Destroy` are gated on sum types (v0.6).** On failure the success arm has a cap and the failure arm does not; a triple would need a dummy cap. `Preserve` contracts, including every fallible read/write, can ship as triples now *(G, Ge)*.

### 1.1 Total destructors (v0.15)

**Problem.** Every `Destroy` contract returns `Sum[(), (Cap<C>, I64 err)]`: a failed close hands the cap back. Binaric has no `drop` and no `panic`, so a program that gets the cap back must close it again, and any finite retry loop still ends in an arm holding a live `Cap<C>`. A helper such as `std/fs::read_file_all` that opens and closes its own `Cap<File>` therefore cannot have a cap-free signature: the cap leaks into its error type. Retrying is also wrong at the OS level. After `close(2)` fails, POSIX leaves the descriptor unspecified (Linux has already released it), so a second `close` may close a descriptor someone else just opened.

**Decision: new `/2` contracts beside `/1` (option A).** Canonical bytes carry the contract-id string, so a contract id is a permanent meaning. Changing `binaric.fs.close/1` in place (option B) would give an existing hash a different type, or force a `HASH_FORMAT_VERSION` bump that rehashes every store, package catalog, signed bundle and OTA image. A `/2` id is a new contract: every v0.6–v0.14 graph keeps its hash and its meaning, and the Stage 0 oracle (`tools/bootstrap/`) only sees the contract table grow, which its bless rules allow append-only.

**Law `DestroyTotal(C)`.** Input exactly `[Cap<C>]`; outputs exactly `[Bool ok, I64 err]`. Both outputs are copies, so a program may ignore them. The host releases the resource on every path: it closes the descriptor, zeroizes key material, drops the channel end, and then reports what went wrong (`ok = false`, `err` = errno). There is no retry, because there is nothing left to retry on.

| `/2` contract | Replaces | Host action on error |
| :--- | :--- | :--- |
| `stream_close/2`, `stdin_close/2`, `stderr_close/2` | `/1` | descriptor released; `err` from `close` |
| `fs_close/2`, `fs_root_close/2` | `/1` | descriptor released; `err` from `close` (a deferred write error surfaces here; data is not retried) |
| `conn_close/2`, `listener_close/2`, `net_scoped_close/2` | `/1` | socket shut down and released. `conn_close/2` on a `Conn` with a live `Tls` tears the session down without `close_notify` and returns `EBUSY` (16); later `tls_*` on that `Tls` fail with `EPIPE` (32), and `tls_close/2` still consumes it |
| `tls_close/2` | `/1` | `close_notify` attempted, session released; the `Conn` stays and must still be closed |
| `tx_close/2`, `rx_close/2`, `tx_close_F/2`, `rx_close_F/2`, `tx_close_t/2`, `rx_close_t/2` | `/1` | channel end released exactly as a reclaimed end (§6) |
| `key_destroy_mldsa87/2`, `key_destroy_ed25519/2`, `key_destroy_aes256gcm/2`, `key_destroy_hmac_sha256/2` | `/1` | key zeroized and its handle freed |

Effects are the same as the `/1` contract's. Typed-channel ids keep their message-type suffix: `binaric.chan.tx_close_t/2#<hash>`.

**Not total, on purpose.** Two families keep handing the cap back, because on their failure paths the caller really does still own a live resource:
- `CapLaw::Hand` (`chan_send_*`, `chan_send_after*`, the `*_watch_t` watchers): a send or watch that did not commit leaves the cap with the sender.
- `child_wait` (`Destroy`, success arm carries the exit status): if `waitpid` fails the child may still be running, and the cap is the only handle that can kill and reap it.

`/1` stays fully supported: it decodes, checks, runs on every engine, and exports to S-expressions. New code, the skill guide and its fixtures use `/2`.

**Surface.** The S-expression name is the `/1` name with the version appended: `(bedrock fs_close/2 %f)`. The bare name stays `/1`, so no existing source changes meaning. `/1` is legacy: the skill guide teaches only `/2`.

**Engines.** The checker verifies the law; the interpreter, `OsHost`, BIRC (new bedrock op numbers appended after the current last op), `binaric-embed` (`tx_close*/2`, `rx_close*/2`), and LLVM plus `llvm_shim.c` all implement it. Each host path releases the handle before it returns the error.

---

## 2. Types and Primops: the v0.5 "Byte Foundation"

### New type

**`Bytes`**: immutable, length-carrying copy value of raw octets *(G)*. **Not a supertype of `Str`**: `Str` keeps its UTF-8 invariant, and exact type equality (the checker already written) stays the only rule. Hosts may represent slices as views; the semantics are values.

### Byte primops (all pure, total, no `MAY_TRAP`)

| PrimOp | Signature | Semantics |
| :--- | :--- | :--- |
| `bytes_len` | `(Bytes) -> (I64)` | length |
| `bytes_eq` | `(Bytes, Bytes) -> (Bool)` | **public** equality (not constant-time; see §5) |
| `bytes_concat` | `(Bytes, Bytes) -> (Bytes)` | |
| `bytes_at` | `(Bytes, I64) -> (Bool, I64)` | `(true, 0..255)` or `(false, 0)` out of range |
| `bytes_slice` | `(Bytes, I64 start, I64 len) -> (Bool, Bytes)` | `(false, empty)` unless wholly inside |
| `bytes_of_u8` | `(I64) -> (Bytes)` | length-1 bytes of `v & 0xff` *(Ge: closes the "can't build a computed byte" hole for base64/hex/CBOR/padding)* |
| `str_as_bytes` | `(Str) -> (Bytes)` | total |
| `str_from_bytes` | `(Bytes) -> (Bool, Str)` | validating constructor: `(false, "")` if not UTF-8. A primop, so no subgraph can mint a non-UTF-8 `Str` *(G)* |

Plus a literal: `(const bytes #x"deadbeef")`. Out-of-range is a **value**, so CSE stays sound and nothing traps. Hash payloads with the same length-prefix rule `Str` uses.

### Total bit/shift primops *(Ge, adopted)*

`bitor`, `bitxor`, `bitnot`, `shl`, `shr_u`, `shr_s`. Shift counts are masked (`count & 63`), which keeps them total and UB-free.

**Why primops and not subgraphs:** each of these is a single machine instruction on mainstream targets, so a primop lowers 1:1 and a subgraph emulation can't compete. The one subtlety is LLVM: an unmasked `shl`/`lshr` by >= 64 is *poison*, so lowering must emit the explicit `and 63`. x86 and ARM mask in hardware and LLVM folds the redundant `and` away, so the guarantee costs nothing. Rotates are left to idiom recognition for now (`(shl x k) | (shr_u x (64-k))` is matched to a rotate by LLVM); add `rotl`/`rotr` only if benchmarks say so.

### Fixed-width ints, `Never`, `Buf`

- **`U8`/`U32`: not now.** Byte values and indices fit `I64`; 32-bit mixers (BLAKE3, CRC32C) mask with `bitand 0xffffffff`. Revisit when public graphs do wrapping 32-bit math at scale. Sealed crypto takes `Bytes` and keeps width inside the host *(G, Ge)*.
- **`Never`: dropped.** The root result is an `I64` and the host exits *(G)*. Since v0.27 a program can also set its exit status with `exit_set`, which does not diverge.
- **`Buf` (shipped v0.8a).** The only mutable memory: a **linear** byte buffer, used exactly once like a cap, so each write can happen in place with no one able to observe the old contents. It is **linear data, not authority**: no effect bit, no cap family, invisible to CBOM and device policy *(Ge)*, and its operations are pure primops, not host contracts. Every operation threads the buffer through; failures are values and leave it unchanged.

  | Primop | Signature | Notes |
  |---|---|---|
  | `buf_new` | `(len, fill) -> (ok, Buf)` | `ok` false (empty buffer) unless `0 <= len <= 65535`; every byte is `fill & 0xff` |
  | `buf_of_bytes` | `(Bytes) -> Buf` | copies |
  | `buf_len` | `(Buf) -> (Buf, len)` | |
  | `buf_get` | `(Buf, i) -> (Buf, ok, byte)` | `byte` is 0 when `i` is out of range |
  | `buf_set` | `(Buf, i, byte) -> (Buf, ok)` | `ok` false unless `i` is in range and `0 <= byte <= 255` |
  | `buf_write` | `(Buf, off, Bytes) -> (Buf, ok)` | copies all of `Bytes` at `off`, or nothing if it does not fit |
  | `buf_read` | `(Buf, off, len) -> (Buf, ok, Bytes)` | a **copy** (a view would change under a later write); empty when out of range |
  | `buf_freeze` | `(Buf) -> Bytes` | consumes the buffer; free (the bytes stay where they are) |

  A `Buf` must be consumed: frozen, or threaded on. **Program arguments and results cannot be `Buf`** (freeze at the boundary, `buf_of_bytes` on the way in); calls between subgraphs may pass one; every engine refuses a `Buf` at the entry boundary. A `Buf` cannot be a sum field (v0.8a; the checker and the `no_std` loader both refuse it). Canonicalization never merges two `Buf`-producing nodes (CSE skips primops with linear outputs), so two `buf_new(8, 0)` stay two buffers, ordered by where their outputs go (SPEC §3, consumer tie-break). Engines: interp and BIRC hold a `Vec<u8>`; the `no_std` VM keeps the bytes in its arena and mutates them in place; LLVM mutates arena bytes in place (`binaric_buf_*` in `src/llvm_shim.c`; `Buf` never crosses the program boundary, and `compile` refuses a root `Buf` arg/result).

### IR work this implies *(Ge)*

- `PrimOp::output_type(&self) -> Type` must become `output_types(&self) -> &'static [Type]` (bedrock nodes already return `Vec<Type>`).
- CSE must rewrite **every output port** (`SrcPort::NodeOut(nid, port)`) when deduplicating multi-output pure nodes. Add a test with two identical `bytes_at` nodes feeding different consumers.
- **Append new `PrimOp` variants at the end** until contract IDs are versioned (§9), or existing hashes shift.

**Evidence the approach pays:** adding just `Not`/`And`/`Or` in v0.4 cut fast-tier LLM output tokens 23-37% and drove IR/verify errors to 0 *(Ge)*. A crisp, total primop basis helps white-box libraries and AI synthesis alike.

---

## 3. Host Contracts

Status: **shipped** / v0.5 / v0.6 / v0.7 / later.

### Tier 0: process and world

| Contract | Signature | Effects | Law | Status |
| :--- | :--- | :--- | :--- | :--- |
| `stdout_write` | `(Cap<Stdout>, Str) -> (Cap<Stdout>)` | `IO` | Preserve | shipped |
| `stream_write` | `(Cap<S>, Bytes) -> (Cap<S>, Bool ok, I64 n_or_err)` | `IO` | Preserve | v0.5 |
| `stream_read` | `(Cap<Stdin>, I64 max) -> (Cap<Stdin>, Bool ok, Bytes data, I64 err)` | `IO` | Preserve | v0.5 |
| `stream_close` | `(Cap<S>) -> Sum<(), (Cap<S>, Err)>` | `IO` | Destroy | v0.6 |
| `clock_now_ms` | `(Cap<Clock>) -> (Cap<Clock>, I64)` | `CLOCK` | Preserve | shipped |
| `mono_now_ns` | `(Cap<Mono>) -> (Cap<Mono>, I64)` | `CLOCK` | Preserve | v0.5 |
| `sleep_ms` | `(Cap<Mono>, I64) -> (Cap<Mono>)` | `CLOCK` | Preserve | v0.5 |
| `trace_emit` | `(Cap<Log>, I64 level, Bytes) -> (Cap<Log>)` | `IO` | Preserve | v0.6 |
| `random_bytes` | `(Cap<PublicRng>, I64 n) -> (Cap<PublicRng>, Bytes)` | `CRYPTO` | Preserve | v0.7 |

Notes:
- `S` is a nominal stream family (`Stdout`, `Stderr`, `Stdin`, later files and sockets), granted by `HostEnv`. Short writes are legal.
- `stream_read` returns EOF as `ok` with empty `data`.
- **Dropped:** `exit` *(G)*: nothing aborts a program. The process status is set with `exit_set` on `(Cap<Exit>)` (added in v0.27; see below). Program arguments are exposed as read-only `(Cap<Args>)` via `args_count` and `args_get` (added in v0.18; see below). Framing for vectors (`fs_list`, DNS answers) is length-prefixed `Bytes`, **defined by the contract**; "encoded blob" is not a framing.
- `sleep_ms` is on the monotonic cap; wall-clock sleep is a footgun *(G)*.
- `trace_emit` attaches `(subgraph_hash, region, node_id)` from `CrashProvenance`/LLVM provenance to every record at no extra cost *(Ge)*.
- `random_bytes` is **non-secret** randomness only (request IDs, jitter, UUIDv4), and takes a cap distinct from the one `keygen` takes, so key entropy can never be read out *(Ge)*. `entropy_fill` into a buffer is removed because it would put secret bytes in a copyable value *(G)*. Non-crypto randomness otherwise is a white-box PRNG seeded with explicit `Bytes`.
- `env_get`: optional and read-only, behind `Cap<Env>` and a host allowlist; see **Environment and processes (v0.10)** below.

### Amendments to shipped contracts *(G, Ge)*

| Contract | Problem | Amendment |
| :--- | :--- | :--- |
| `kv_get` | returns `0` for "missing" and for "stored 0" | new `kv_lookup: (Cap<Kv>, Str) -> (Cap<Kv>, Bool hit, I64 val)` |
| `secret_get` | returns a copyable `Str`, the opposite of the key-handle model | keep as a **temporary config read**; key material must never follow this shape |
| `secret_eq` *(Ge, new)* | | `(Cap<Secret>, Bytes name, Bytes provided) -> (Cap<Secret>, Bool) ! SECRET`. Compare inside `HostEnv` (constant-time) so a token never enters a graph value |
| `http_respond` | | stays a response port `(Cap<Http>, I64 status, Str body)`; **not** a client. No client stack until `net_*` exists |

**Don't mutate shipped contracts in place.** `kv_get` programs are baked into the Lambda LLM benchmark corpus, and changing the signature would invalidate those baselines (and their hashes). Add `kv_lookup` beside it, deprecate `kv_get`, and migrate benchmarks deliberately. This is the first user of versioned contract IDs (§9).

### Tier 1: files, network, processes (v0.6, needs sum types)

| Contract | Signature | Effects | Law |
| :--- | :--- | :--- | :--- |
| `fs_open` | `(Cap<FsRoot>, Bytes path, I64 flags) -> (Cap<FsRoot>, Sum<Cap<File>, Err>)` | `FS` | MintDerived |
| `fs_subdir` | `(Cap<FsRoot>, Bytes path) -> (Cap<FsRoot>, Sum<Cap<FsRoot>, Err>)` | `FS` | MintDerived |
| `fs_stat` / `fs_list` / `fs_remove` / `fs_rename` / `fs_mkdir` | rooted; results are triples (copy values) | `FS` | Preserve |
| `fs_sync` | `(Cap<File>) -> (Cap<File>, Bool, I64)` | `FS` | Preserve |
| `fs_lock` (v0.30) | `(Cap<File>, I64 mode) -> (Cap<File>, Bool, I64)` | `FS` | Preserve |
| `fs_sync_dir` (v0.30) | `(Cap<FsRoot>, Bytes path) -> (Cap<FsRoot>, Bool, I64)` | `FS` | Preserve |
| `net_resolve` | `(Cap<Dns>, Bytes name) -> (Cap<Dns>, Bool, Bytes addrs, I64)` | `NET` | Preserve |
| `net_connect` | `(Cap<Net>, Bytes host, I64 port) -> (Cap<Net>, Sum<Cap<Conn>, Err>)` | `NET` | MintDerived |
| `net_listen` / `net_accept` | listener is a derived cap | `NET` | MintDerived |
| `net_restrict` | `(Cap<Net>, Policy) -> (Cap<Net>, Sum<Cap<NetScoped>, Err>)` | `NET` | MintDerived |
| `udp_send` / `udp_recv` | datagram variants | `NET` | Preserve |

**Containment is part of the contract** *(G, Ge)*. A path on `Cap<FsRoot>` that uses `..`, is absolute, or reaches a symlink that leaves the root is an **error result**, never silently clamped; otherwise the root cap is documentary. Linux: `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`; other OSes need canonical containment. Lexical `..` filtering alone is not enough: it races and loses to symlinks.

**Removed:** `tls_wrap` (see §5, sealed library). `proc_spawn` ships in v0.10, below, behind its own cap.

### Environment and processes (v0.10)

> **Status: shipped v0.10.** Front end, wire and the `RecordingHost` fake (`tests/phase21_v10_env_proc_front.rs`); `OsHost` with real processes on interp and BIRC, including env isolation, a 1 MB-before-reading child that does not deadlock, kill/reap, both symlink rules, and the `binaric run --allow-env/--allow-exec/--exec-cwd` flags (`tests/phase21b_v10_env_proc_host.rs`). The `no_std` VM validates the ops (`ENOSYS`); LLVM refuses.

Both are the classic ambient leaks (`getenv` reads whatever the parent set; `system()` runs a shell with the parent's full authority). Each gets its own root cap, its own effect bit, and a host allowlist that a graph cannot widen. Neither exists on the ESP32: the `no_std` VM validates the ops and its default host returns `ENOSYS`; LLVM refuses the caps.

**Environment.** `Cap<Env>` (simple cap code 24, effect bit `ENV` = `1 << 12`).

| Contract | Signature | Law | Effect |
| :--- | :--- | :--- | :--- |
| `env_get` | `(Cap<Env>, Bytes name) -> (Cap<Env>, Bool found, Bytes value)` | `Preserve` | `ENV` |

- **Allowlisted names only.** The host is started with the names a program may see (`binaric run --allow-env HOME --allow-env LANG ...`). A name outside the list reads as `found = false`, exactly like an unset one, so a program cannot probe the policy. There is no wildcard: listing the environment is not a capability we hand out.
- **Snapshot.** Values are captured when the host starts and never change during a run. There is no `env_set`; mutating the environment is out *(review r1)*.
- Arguments are still entry values (`Bytes`), not an `Env` read.

**Processes.** `Cap<Proc>` (simple cap code 25, effect bit `PROC` = `1 << 11`) is the authority to start programs; `Cap<Child>` (code 26) is one running child.

| Contract | Signature | Law | Effect |
| :--- | :--- | :--- | :--- |
| `proc_spawn` | `(Cap<Proc>, Bytes exe, Bytes argv, Bytes env) -> (Cap<Proc>, Sum[(Cap<Child>), (I64 err)])` | `MintDerived{Proc -> Child}` | `PROC` |
| `child_write` | `(Cap<Child>, Bytes) -> (Cap<Child>, Bool ok, I64 n_or_err)` | `Preserve` | `PROC` |
| `child_close_stdin` | `(Cap<Child>) -> (Cap<Child>, Bool ok, I64 err)` | `Preserve` | `PROC` |
| `child_read` | `(Cap<Child>, I64 max) -> (Cap<Child>, Bool ok, Bytes, I64 err)` | `Preserve` | `PROC` |
| `child_kill` | `(Cap<Child>) -> (Cap<Child>, Bool ok, I64 err)` | `Preserve` | `PROC` |
| `child_wait` | `(Cap<Child>) -> Sum[(I64 status), (Cap<Child>, I64 err)]` | `Destroy{Child}` | `PROC` |

- **The allowlist is fixed at host start.** Each entry is canonicalized when the host is built: a listed symlink authorizes the target it pointed to then (repointing it later gives `EACCES`), and an entry that does not exist yet never authorizes anything. A missing exe is `ENOENT` only if it is listed literally; otherwise `EACCES`, so a graph cannot probe the filesystem.
- **No shell, no `PATH`.** `exe` is an absolute path, and it must be on the host's exec allowlist (`binaric run --allow-exec /usr/bin/git ...`; compared after canonicalizing both, so a symlink cannot alias its way onto the list). Anything else is `EACCES` (13); a relative path is `EINVAL` (22).
- **Framing.** `argv` is the arguments after `argv[0]`, each followed by one `0x00` byte (the host sets `argv[0]` to `exe`). `env` is the child's **entire** environment, `KEY=VALUE` entries framed the same way. The child inherits nothing from the host's environment, so an empty `env` is an empty environment. An entry containing `0x00` cannot be expressed (POSIX forbids it), which is why NUL termination is lossless here; it is built with `bytes_concat` and a `#x"00"` literal, no length arithmetic. More than 1 MiB of `argv` + `env` is `E2BIG` (7); an `env` entry without `=` is `EINVAL`.
- **Pipes.** The child's stdin and stdout are pipes owned by the `Cap<Child>`: `child_write` feeds stdin, `child_close_stdin` sends EOF, `child_read` reads stdout (`ok` with empty bytes at EOF, as `stream_read`). The child's **stderr goes to the host's stderr** (diagnostics, never program data), so there is only one pipe to drain and no stdout/stderr interleaving deadlock. The host drains the child's stdout into its own buffer as the child produces it (up to 64 MiB, then the child blocks on a full pipe), so the natural program (write everything, `child_close_stdin`, then read until EOF) cannot deadlock however much the child prints before it has read its input. `child_read` takes from that buffer and blocks only while it is empty and the child's stdout is still open.
- **Exit.** `child_wait` closes stdin, discards any stdout the program has not read (so a child still printing can neither block the wait nor die of `SIGPIPE`), blocks until the child exits, reaps it and destroys the cap: `status` is the exit code, or `128 + signal` if it was killed (shell convention). `child_kill` sends `SIGKILL`; the program still waits. A `Cap<Child>` that is reclaimed (a task returned it) or left in a dropped host is killed and reaped by the host, so no zombie outlives a run.
- **Working directory.** The host's choice (`binaric run --exec-cwd <dir>`, default the host's own cwd); a graph cannot set it.
- **Forking.** `Child` tokens move to `par` branches and tasks like any per-token state.
- **Errors:** `EACCES` 13, `EINVAL` 22, `E2BIG` 7, `ENOENT` 2 (allowlisted but missing), `EBADF` 9 (unknown token), `ENOSYS` 38 (no process support), otherwise the OS errno from `spawn`/`read`/`write`.

**Wire.** BIRC bedrock ops 59 `env_get`, 60 `proc_spawn`, 61 `child_write`, 62 `child_close_stdin`, 63 `child_read`, 64 `child_kill`, 65 `child_wait`.

### Tier 3: hardware (v0.7b)

Two rules keep hardware support from turning into Rust's "everything is `unsafe`":

1. **Grow the cap parameter, not the contract list.** A small fixed set of generic contracts; the cap's `(family, param)` says *which* pin, bus or region. Thirty pins and a dozen I2C buses are data, not code.
2. **Two danger tiers, as effect bits.** Policy, `IMPORTS` and the viewer all key off the effect, so a device can say "blinking lights expected, raw memory never".

| Tier | Effect | What it can break | Examples | Default |
| :--- | :--- | :--- | :--- | :--- |
| Bounded peripherals | `HW` | The physical world (a motor, an LED) but **not** Binaric's guarantees | GPIO, PWM, ADC, I2C, SPI, UART, timers, NVS | Grantable per instance |
| Raw hardware | `RAW` | **The model itself**: can write arbitrary memory, forge caps, overwrite the VM (DMA is a bus master; most MCUs have no IOMMU) | MMIO, port I/O, DMA, PCIe config space | **Never granted by default**; explicit per-device opt-in |

> **Status (v0.7b):** shipped `HW`/`RAW` bits, `PeriphCall`, `Cap<Pin(n)>`, `gpio_set`/`gpio_get` (Interp, BIRC, `no_std` VM; LLVM refuses hardware caps), `IMPORTS` coverage, `run --allow-pin <n>`, **device policy + board files** (`src/device.rs`, `devices/`), `binaric device check`, `run --policy` / `--ota-stage`, **`ota_apply`** (`Cap<Ota>`, contract `binaric.ota.apply/1`, error codes 1 malformed / 2 effect denied / 3 cap or pin denied / 4 signature / 5 no policy), and the `no_std` pin gate (`PinSet` + `OtaSlotManager::with_pins`, `EmbedError::PinDenied`). **PWM / I2C / SPI** shipped on the same rails: `Cap<Pwm(ch)>` / `Cap<I2c(bus)>` / `Cap<Spi(dev)>` (families 3/4/5), `pwm_set(cap, freq_hz, duty_bp) -> (cap, ok, err)`, `i2c_xfer(cap, addr, write, read_len) -> (cap, ok, read, err)` (write then repeated-start read), `spi_xfer(cap, tx) -> (cap, ok, rx, err)` (full duplex); errors are values (`EINVAL` 22, `ENXIO` 6, `ENOSYS` 38). Granting an I2C bus grants every address on it; an SPI `dev` is a slot the host maps to bus + chip-select. Policies list them in `caps` (`"pwm:0"`), board files declare `pwm_channels` / `i2c_buses` / `spi_devices`, `run --allow-hw <cap>` grants them ad hoc, and the `no_std` gate is `HwGrants` / `OtaSlotManager::with_hw` (`EmbedError::HwDenied`). The `no_std` VM stores pins as `u8` (RV32 stack), so images naming pin >= 256 are rejected at load. Not yet: other peripherals, any `RAW` contract. Signature checks inside the `no_std` OTA path shipped in v0.7c as signed device images (`BOTA`, below). ESP32-S3: `firmware/esp32s3` runs on silicon (Freenove FNK0104): `gpio_set`/`gpio_get` on esp-hal `Flex` pins, then `pwm_set` on LEDC (breathing backlight, `pwm:0`), then **audio**: `Cap<Audio(out)>` (family 6) and `tone_play(cap, freq_hz, duration_ms, volume_bp) -> (cap, ok, err)` (sine; `freq_hz == 0` is a rest; returns once queued; `EINVAL` outside 0..=20000 Hz / 0..=10000 ms / 0..=10000 bp). On the FNK0104 the host brings up the ES8311 codec over I2C and streams 16 kHz 16-bit I2S from a DMA ring; the Binaric app sequences a 32-step song from a bytes table and is hot-swapped an octave up. Board files declare `audio_outputs`, policies grant `"audio:0"`, `run --allow-hw audio:0`. Then **addressable LEDs**: `Cap<Led(strip)>` (family 7) and `led_write(cap, rgb) -> (cap, ok, err)` (R, G, B per pixel; `EINVAL` unless whole pixels that fit the strip; board files declare `led_strips`). On the FNK0104 the host drives the WS2812 on GPIO42 with RMT and latches each colour when the queued audio is down to ~25 ms, so a `disco_tick` app holding both `audio:0` and `led:0` lights each note in time with the sound. Then the first **input**: `Cap<Touch(panel)>` (family 8) and `touch_read(cap) -> (cap, ok, count, x, y, err)` (`count` 0 = untouched, an `I64` so apps can mask with it; `x`/`y` in panel pixels, 0 when untouched; board files declare `touch_panels`; the std sim replays `PeriphSim::touch_script`). On the FNK0104 the host reads the FT6336G at I2C 0x38 on the bus it shares with the codec, and a `piano_tick` app holding `touch:0` + `audio:0` + `led:0` turns the screen into five keys (touch -> colour -> 40 ms of the note, per tick). Then the first **display**: `Cap<Display(panel)>` (family 9) and `fill_rect(cap, x, y, w, h, rgb565) -> (cap, ok, err)` (clipped to the panel; empty or fully off-panel draws nothing and succeeds; negative `w`/`h` or a colour outside 0..=0xFFFF is `EINVAL`; board files declare `displays`; the std sim paints a 240x320 framebuffer). Panel coordinates are the host's to line up with the touch panel's. On the FNK0104 the host drives the ILI9341 over SPI2, and `keys_tick` draws the five keys and lights the pressed one. It carries the pressed key as state: the app returns it and the host passes it back next tick (state in, state out; no store effect needed), so it redraws only on change. Then **storage**: `Cap<Dir(n)>` (family 10) grants one directory the host chooses (on the FNK0104, the `BINARIC` folder of the microSD card). `file_read(cap, name, offset, len) -> (cap, ok, data, err)` (short at end of file; `ENOENT` 2 if missing) and `file_write(cap, name, data) -> (cap, ok, err)` (create or replace the whole file). Names are FAT 8.3 short names with no separators (`binaric_embed::is_short_name`), checked by every engine before the host sees them, so a grant can never reach outside its directory; apps get files, never raw blocks. Board files declare `dirs`; the std sim keeps an in-memory directory (`PeriphSim::files`). A `jukebox_tick` app plays `SONG.BIN` from the card and writes its built-in tune there when the file is missing. Then **text**: `draw_text(cap, x, y, text, scale, fg565, bg565) -> (cap, ok, err)` on `Cap<Display(n)>`, in a built-in 5x7 font (X11 misc-fixed, public domain; `crates/binaric-embed/src/font5x7.rs`, generated by `tools/gen_font.py`). Each character is a 6x8 cell times `scale` (1..=8), clipped; `bg = -1` is transparent; non-ASCII draws as `?`; `EINVAL` for a bad style or more than 255 bytes. One `no_std` rasterizer (`binaric_embed::text_runs`) turns text into runs for every host, so the simulator's framebuffer and the panel agree pixel for pixel. A silent `sketch_tick` (touch + display) draws a title, dots under the finger and a live `x= y=` readout (`i64_to_str` + `str_concat`). `echo_tick`, a four-pad memory game, uses all four caps at once and keeps its whole game as two `i64`s of state in, state out. `canvas_tick` keeps a 139-byte bitmap as state, reads it from `dir:0` on boot (a `theta` loop redraws it) and writes it when the finger lifts. Each firmware revision gives only granted instances a driver, rejects apps naming anything else, and hot-swaps over OTA. I2C/SPI are not yet exposed to apps on hardware (the firmware uses the I2C bus itself for the codec). Raw PCM output (`audio_write(cap, bytes)`) is the obvious next audio contract.

#### Caps

Each peripheral is a **nominal, host-minted** cap, one per instance actually granted *(G)*. Not `Named(String)` (an open string in the type is the hole v0.1 closed on purpose), and not an `I64` index on a shared bank (a runtime index lets two nodes own pin 5). Caps are parameterized (`CapWire::Parameterized { family, param }`, `FLAG_PARAM_CAPS`), so `Cap<Pin(5)>` and `Cap<Pin(6)>` are different types and linearity keeps each pin single-owner.

| Cap | Tier | `param` |
| :--- | :--- | :--- |
| `Cap<Pin(n)>` | HW | GPIO number |
| `Cap<Pwm(ch)>`, `Cap<Adc(ch)>` | HW | channel |
| `Cap<Audio(out)>` | HW | audio output (codec, sample rate and DMA are the host's) |
| `Cap<Led(strip)>` | HW | addressable-LED strip (colour order and timing are the host's) |
| `Cap<Touch(panel)>` | HW | touch controller (input; geometry and orientation are the host's) |
| `Cap<Display(panel)>` | HW | display panel (resolution, orientation and colour order are the host's) |
| `Cap<Dir(n)>` | HW | one storage directory (which folder, on which medium, is the host's); files by 8.3 name |
| `Cap<I2c(bus)>`, `Cap<Spi(bus)>`, `Cap<Uart(port)>` | HW | bus / port |
| `Cap<Nvs>`, `Cap<Ota>` | HW | none |
| `Cap<Mmio(region)>` | RAW | index into the board file's region table (never a raw address in the type) |
| `Cap<Port(range)>` | RAW | index into the board file's port-range table |
| `Cap<Dma(ch)>` | RAW | channel |

#### Contracts

Contracts are generic over the instance: the node carries the `param`, so its types stay static (`NodeKind::PeriphCall { op, param }`; input and output cap are both `Cap<Family(param)>`).

| Contract | Signature | Effect | Law |
| :--- | :--- | :--- | :--- |
| `gpio_set` / `gpio_get` | `(Cap<Pin(n)>, Bool) -> (Cap<Pin(n)>)` / `(Cap<Pin(n)>) -> (Cap<Pin(n)>, Bool)` | HW | Preserve |
| `pwm_set`, `adc_read` | per-channel cap, `I64` duty / sample | HW | Preserve |
| `tone_play` | `(Cap<Audio(n)>, I64 freq_hz, I64 duration_ms, I64 volume_bp) -> (Cap, Bool, I64)` | HW | Preserve |
| `led_write` | `(Cap<Led(n)>, Bytes rgb) -> (Cap, Bool, I64)` | HW | Preserve |
| `touch_read` | `(Cap<Touch(n)>) -> (Cap, Bool ok, I64 count, I64 x, I64 y, I64 err)` | HW | Preserve |
| `fill_rect` | `(Cap<Display(n)>, I64 x, I64 y, I64 w, I64 h, I64 rgb565) -> (Cap, Bool, I64)` | HW | Preserve |
| `draw_text` | `(Cap<Display(n)>, I64 x, I64 y, Str text, I64 scale, I64 fg565, I64 bg565) -> (Cap, Bool, I64)` | HW | Preserve |
| `draw_text/2` | `(Cap<Display(n)>, I64 x, I64 y, Str text, I64 font, I64 size_px, I64 fg565, I64 bg565) -> (Cap, Bool, I64)` | HW | Preserve |
| `file_read` | `(Cap<Dir(n)>, Str name, I64 offset, I64 len) -> (Cap, Bool ok, Bytes data, I64 err)` | HW | Preserve |
| `file_write` | `(Cap<Dir(n)>, Str name, Bytes data) -> (Cap, Bool ok, I64 err)` | HW | Preserve |
| `i2c_xfer` / `spi_xfer` / `uart_*` | `(Cap<Bus>, Bytes) -> (Cap<Bus>, Bool, Bytes, I64)` | HW | Preserve |
| `timer_wait`, `watchdog_feed` | monotonic, hardware-backed | HW | Preserve |
| `nvs_get` / `nvs_set` | `Cap<Nvs>`, triples | HW | Preserve |
| `ota_apply` | `(Cap<Ota>, Bytes bundle) -> (Cap<Ota>, Bool, I64)` (see below) | HW | Preserve |
| `mmio_read32` / `mmio_write32` | `(Cap<Mmio(r)>, I64 offset[, I64 v])`, offset bounds-checked against the region | RAW | Preserve |
| `port_in` / `port_out` | `(Cap<Port(r)>, I64 port[, I64 v])`, port checked against the range | RAW | Preserve |
| `dma_submit` | `Cap<Dma(ch)>` + descriptors | RAW | Preserve |
| `wifi_*`, `ble_*` | yields `Cap<Net>` | NET | MintDerived |
| `deep_sleep`, `reset` | | HW | Preserve |

#### Ordering across devices

Each cap is its own linear chain, so effects on **one** device are totally ordered, and effects on
**different** devices are not ordered at all: the graph says nothing about whether the LED write
or the tone comes first, and the engines are free to pick (the BIRC scheduler ran a whole LED
chain before the audio chain). When real-time order matters across devices, say it as data
flow, with **`seq`**: `((%l2 %a0) (seq %l1 %a))` is the identity on its inputs, but none of
its outputs exists until all of its inputs do. Pass the next device's cap through a `seq` with
the previous step's result, and the next call runs after the previous one, on every engine:

```
((%l1 %lok %le) (periph led_write 0 %l %rgb))
((%l2 %a0) (seq %l1 %a))                 ; the audio cap, only once the LED is latched
((%a1 %aok %ae) (periph tone_play 0 %a0 %freq %len %vol))
```

`seq` is a node (`NodeKind::Seq { types }`, canonical tag 10), so the order is part of the
program's hash and shows in its graph. It is pure, keeps linear values linear (one in, one out
each), and is free at run time: BIRC aliases registers (no opcode, so the `no_std` VM is
unchanged) and LLVM aliases SSA values. Within one device, the cap chain already orders calls;
`seq` is only needed at hand-offs between devices. (The disco and piano apps predate it and
thread `err & 0` into the next step's argument instead; `keys_tick` uses `seq`: 1,327 B against
1,495 B.)

#### Device policy and OTA

Each device keeps a **policy**: allowed effect bits plus allowed cap instances, e.g. "`HW` only; `Pin(2)`, `Pin(4)`, `Pin(5)`; `I2c(0)`". A `.bnr`/BIRC image already exposes everything the code *might* do: its `IMPORTS` and effect mask are derived from the graph, not claimed by the author. So `ota_apply` (and any loader) checks, in order and **before executing anything**:

1. Header, hygiene, object hashes, canonical fixed points (as `bundle verify`).
2. **Policy:** effect mask is a subset of the policy's bits, and every entry cap in `IMPORTS` is an allowed instance. A build that asks for `RAW` or `Pin(9)` is rejected here.
3. Signatures against the device's trust roots, if the policy requires them.

**A valid signature never overrides policy.** `RAW::Dma` in a refrigerator update is refused even when the vendor's key signed it: signing proves *who* built it, policy decides *what* this device permits.

#### Signed device images (`BOTA`, v0.7c)

A device stores BIRC, not bundles, so `.bnr` signatures do not reach it. A **`BOTA`** file is a
BIRC image wrapped with one signature, for one board, with a sequence number. It is checked by
the `no_std` slot manager on the device itself.

```
offset  size  field
0       4     magic "BOTA"
4       1     format = 1
5       1     alg: 1 Ed25519, 2 ML-DSA-87 (the BUNDLE_v0.1 ids)
6       2     sig_len (LE): 64 or 4627
8       8     key_id: the first 8 bytes of the signer's public key (selects a key; proves nothing)
16      4     seq (LE): image sequence number, for rollback protection
20      4     birc_len (LE)
24      8     target: board id, ASCII, zero-padded (e.g. "fnk0104")
32      ...   the BIRC image (birc_len bytes), then the signature (sig_len bytes)
```

- **What is signed:** every byte before the signature, i.e. the 32-byte header and the BIRC
  image, verified in place. ML-DSA-87 signs with the FIPS 204 context string `binaric-ota/1`.
  Ed25519 has no context string; bundle signatures sign exactly 32 bytes (`BUNDLE_ID`), and a
  `BOTA` message is longer and starts with `BOTA`, so neither can stand in for the other. The
  header (target, sequence, lengths) cannot be edited without breaking the signature.
- **Trust roots are compiled in.** The firmware lists the public keys it trusts
  (`OtaSlotManager::with_trust`). A key's secret never ships in the repository; only `.bpub`
  files and signed images do.
- **Rollback:** the device accepts only `seq` greater than the last one it accepted. The host
  persists that number (on the FNK0104, on the card) and gives it back at boot.
- **Unsigned updates are refused** once trust is configured. Images compiled into the firmware
  (`install_initial`) are covered by the firmware's own integrity and stay unsigned.
- **Check order,** cheapest first, nothing executed before the end: format, target, known key,
  sequence, then the BIRC through the existing load-time validation and **policy**, then the
  signature. A valid signature still never overrides policy.
- **Errors:** `EmbedError::Unsigned`, `BadEnvelope`, `TargetMismatch`, `UnknownKey`,
  `Rollback { seq, last }`, `SigAlgUnsupported(alg)`, `BadSignature`. Each counts as a
  rejection; the active image keeps running.
- **Crypto is optional.** `binaric-embed` features `ota-mldsa87` (`fips204`, no_std, no alloc)
  and `ota-ed25519` (`ed25519-dalek`, no_std). Without them the crate stays dependency-free
  (the RV32 bench builds it that way) and a signed update with that algorithm is
  `SigAlgUnsupported`.
- **Tooling:** `binaric ota sign <app.birc> --key <k.bkey.json> --target <id> --seq <n> -o
  <app.bota>` and `binaric ota verify <app.bota> --trust <k.bpub.json> [--target <id>]`, using
  the same key files as `bundle keygen` / `bundle sign`.
- **Key ids only narrow the search.** Every trusted key with the envelope's algorithm and key id
  is tried, so a key that shares those 8 bytes cannot shadow the real one, whatever the list
  order (found by the adversarial suite, `phase16b`).
- **Host side:** a device policy may name a `target` (board id). `ota_apply` and `binaric device
  check` recognise a `BOTA` by its magic and check the image inside against the policy
  (effects, entry caps, pins), then target and signature against the policy's `trust` keys,
  whatever `require_signed` says. A policy without `target` accepts no `BOTA`. The host keeps no
  sequence numbers; the device does. `devices/policies/fnk0104-signed.policy.json` is the
  FNK0104 with its two dev keys.

#### Board file

A small data file per board maps instances to silicon and marks what may never be minted: e.g. on ESP32-S3 the pins wired to SPI flash/PSRAM, strapping pins, and the USB pins. The host refuses to mint caps for reserved instances, so a policy typo cannot brick the board. MMIO regions and port ranges are declared here, which is why `RAW` caps carry a table index and not an address.

**BIRC wire impact:** shipped in v0.7a as `(family: u8, param: u16)` under `FLAG_PARAM_CAPS`; programs without parameterized caps keep their old encoding and hashes.

### § v0.16 additive bedrocks

Four strictly additive contracts for HTTP-server style programs. No existing contract signature, contract id, canonical hash or wire opcode (0..=136) changes; `HASH_FORMAT_VERSION` stays 3. New wire ops are 137..=140, and the contract table grows append-only (the Stage 0 oracle sees only new rows).

| Surface name | Contract id | Op | Effect | Law | Signature |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `fs_stat/2` | `binaric.fs.stat/2` | 137 | `FS` | `Preserve` | `(Cap<FsRoot>, Bytes path) -> (Cap<FsRoot>, Bool ok, I64 size, I64 kind, I64 mtime_ms, I64 err)` |
| `conn_peer_addr` | `binaric.conn.peer_addr/1` | 138 | `NET` | `Preserve` | `(Cap<Conn>) -> (Cap<Conn>, Bool ok, Bytes ip, I64 port, I64 err)` |
| `gzip_compress` | `binaric.compress.gzip_compress/1` | 139 | pure | `Preserve` (no cap) | `(Bytes data, I64 level) -> (Bool ok, Bytes gz, I64 err)` |
| `gzip_decompress` | `binaric.compress.gzip_decompress/1` | 140 | pure | `Preserve` (no cap) | `(Bytes gz, I64 max_out) -> (Bool ok, Bytes data, I64 err)` |

**`fs_stat/2`.** Everything `fs_stat` does, plus `mtime_ms`: the modification time as **signed Unix epoch milliseconds** (`tv_sec * 1000 + tv_nsec / 1_000_000`; `0` on error). `kind` is `1` file, `2` directory, `3` other. Same rooted, symlink-free, relative-path containment as `fs_stat`: an absolute path, a `..` escape or a symlink component is `errno 18` (`EXDEV`), a missing entry is `2`. The surface spelling is `fs_stat/2` (as `fs_close/2`); bare `fs_stat` stays `/1` and is untouched. `RecordingHost` has no clock, so its virtual files report `mtime_ms = 0`.

**`conn_peer_addr`.** The remote address of a connection, accepted or outbound: `ip` is `SocketAddr::ip().to_string()` as UTF-8 (`127.0.0.1`, `::1`; native: `getpeername` + `inet_ntop`), `port` the remote port. A closed or unknown token is `(conn, false, b"", 0, 9)` (`EBADF`). The cap is returned unchanged. `RecordingHost` reports `127.0.0.1` port `0` for every live virtual connection.

**`gzip_compress`.** `level` must be in `0..=9`, else `(false, b"", 22)`. The output is deterministic: header mtime 0, OS byte 255, no name or comment (`GzBuilder::new().mtime(0).operating_system(255)`), so the same input and level give the same bytes on every engine.

**`gzip_decompress`.** `max_out` is mandatory and must be in `0..=64 MiB`, else `(false, b"", 22)`. The decoder reads at most `max_out + 1` bytes into a buffer that grows with the data (never pre-sized from `max_out` or from the stream); more than `max_out` bytes is `(false, b"", 27)` (`EFBIG`), so a zip bomb costs at most `max_out + 1` bytes and is rejected early. A corrupt, truncated or CRC/length-mismatched stream is `22`. **Single member only:** if bytes remain after the first gzip member decodes, the result is `(false, b"", 22)`; concatenated members are rejected, not concatenated.

**One implementation.** Both gzip contracts are `pub fn gzip_compress` / `gzip_decompress` in `crates/binaric-crypto-rt` (`flate2` with the pure-Rust `rust_backend`, no C zlib). The interpreter, the BIRC VM and `binaric-embed` (with its `gzip` feature, i.e. std host builds) call that code, and the LLVM shim reaches it through two `extern "C"` shims, so every engine produces identical bytes. Native code that uses gzip links `libbinaric_crypto_rt` exactly as the crypto contracts do. The `no_std` MCU build of `binaric-embed` (no `gzip` feature) decodes ops 137..=140 and answers the two gzip ops with `(false, b"", 38)` (`ENOSYS`); `fs_stat/2` and `conn_peer_addr` reach the host trait, whose default answers `ENOSYS`.

### § v0.17 additive bedrock: `conn_set_timeouts`

Strictly additive. No existing contract signature, contract id, canonical hash or wire opcode (`0..=140`) changes; `HASH_FORMAT_VERSION` stays `3`.

| Surface name | Contract id | Op | Effect | Law | Signature |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `conn_set_timeouts` | `binaric.conn.set_timeouts/1` | 141 | `NET` | `Preserve` | `(Cap<Conn>, I64 read_ms, I64 write_ms) -> (Cap<Conn>, Bool ok, I64 err)` |

- **Semantics & bounds:** Sets `SO_RCVTIMEO` (`read_ms`) and `SO_SNDTIMEO` (`write_ms`) on the underlying TCP socket. Both arguments are validated atomically before modifying socket options: valid values are `0..=86_400_000` (24 h); `0` clears the timeout (restores blocking mode); out-of-range values return `(conn, false, 22)` (`EINVAL`) without changing either timeout. A closed or unknown token returns `(conn, false, 9)` (`EBADF`).
- **Live TLS sessions:** Allowed while a `Tls` session is live on the connection (no `EBUSY`, matching `conn_peer_addr`), so HTTPS servers can adjust idle/request timeouts mid-session. Applies to `conn_read`, `conn_write`, `tls_accept`, `tls_connect`, `tls_read`, `tls_write`, and `tls_close/2`'s `close_notify` flush on that socket.
- **Uniform timeout errno:** Blocking TCP reads/writes (`OsHost` and `src/llvm_shim.c`) and TLS (`crates/binaric-crypto-rt/src/tls.rs`) normalize both `WouldBlock` (`EAGAIN`/`EWOULDBLOCK`) and `TimedOut` (`ETIMEDOUT`) to `110` (`ETIMEDOUT`).
- **Post-timeout TLS cleanup:** When `tls_accept` or `tls_connect` times out, the socket is shut down and `(cap conn)` is returned in `arm 1` so `conn_close/2` cleans up immediately. When `tls_read` or `tls_write` times out, callers should treat the session as finished and close (`tls_close/2`, then `conn_close/2`). Keep `write_ms` bounded so `tls_close/2`'s `close_notify` flush cannot block indefinitely on a stalled peer.
- **Parity:** `RecordingHost` bounds-checks both arguments and checks virtual connection liveness deterministically. `binaric-embed` decodes wire op `141` and delegates to `EmbedHost::conn_set_timeouts` (defaulting to `(false, 38)` `ENOSYS`).

---

## 4. Pure Services: Not Bedrock

Hashing, text, parsing and search are **ordinary `Call`s**. What was "Tier 2 native-fast bedrock" in rev 1 is now a **hash-pinned fast-path table**, not a contract list.

- **Identity is the reference graph's `SubgraphHash`** *(G)*. BLAKE3, CRC32C, UTF-8 handling, base64, JSON, regex are white-box graphs built from the §2 primops. There is no second signature next to them to collide.
- **A native fast path is the host substituting by exact hash** *(Ge)*. Any single-node edit to the reference changes the hash, misses the table, and falls back to executing the new graph. The graph *is* the specification.
- **CI keeps fast paths honest** *(Ge)*: the existing differential harness (`RVSDG interp == BIRC VM == LLVM ELF`) can fuzz each native fast path against its reference graph. Note this is differential testing, not proof, and every entry in the table is still trusted code. The table is part of the TCB, so keep it short and justified by benchmarks.
- **Specifics:** `utf8_validate` *is* `str_from_bytes`. Unicode tables (case-fold, NFC) are const blobs, not authority, and can wait. **Compression decoders** are the exception worth sealing, on CVE grounds, but they still get test vectors pinned to a reference graph and are not primops. Regex stays linear-time only (RE2 semantics); backtracking engines are a DoS class.

---

## 5. Sealed Cryptography (v0.7)

> **Status: v0.7a shipped** (`crates/binaric-crypto-rt`). Implemented: SHA-256, `random_bytes`, ML-DSA-87 and Ed25519 (`keygen_*` / `sign_*` / `verify_*` / `key_destroy_*`), AES-256-GCM (`aead_seal` / `aead_open`), HMAC-SHA256. Not yet: SHA-384/512, SHA3, KDFs, ChaCha20-Poly1305, ECDSA P-256, SLH-DSA, ML-KEM, X25519.
> Every sealed contract, including pure-looking `sha256` and `verify_*`, carries the `CRYPTO` effect, so a program must declare `[crypto]` and `run` needs `--allow-crypto`. Cap types: `Cap<PublicRng>`, `Cap<KeyRng>`, `Cap<NonceCounter>`, `Cap<Key<alg>>` (S-expr `(cap key:ml_dsa_87)`); using a key of one algorithm with another algorithm's contract is a type error. `keygen_*` is `MintDerived`, `key_destroy_*` is `Destroy`. BIRC encodes caps as `(family: u8, param: u16)` under `FLAG_PARAM_CAPS`.

Tied to the manifesto's FIPS/CBOM section. Sealed contracts carry `CRYPTO` and `OPAQUE_BOUNDARY` (no inlining, no LLVM rewriting, constant-time preserved). **No reference-graph substitution.** Identity is a versioned name + test-vector hash + CMVP certificate id where one exists (§9).

| Group | Algorithms (FIPS-leaning set) |
| :--- | :--- |
| **Hash** | SHA-256, SHA-384/512, SHA3-256/512, SHAKE (compliance contexts; BLAKE3 stays a white-box `Call`) |
| **MAC / KDF** | HMAC-SHA2, KMAC, HKDF, PBKDF2, Argon2id |
| **AEAD** | AES-256-GCM, ChaCha20-Poly1305 |
| **Signatures** | Ed25519, ECDSA P-256, **ML-DSA (FIPS 204)**, SLH-DSA (FIPS 205) |
| **KEM / key agreement** | **ML-KEM (FIPS 203)**, X25519, ECDH P-256 (hybrid X25519+ML-KEM for TLS) |

Design points, all agreed *(G, Ge)*:

- **Keys are linear opaque handles that stay in the host.** `keygen: (Cap<KeyRng>) -> (Cap<KeyRng>, Sum<Cap<Key<alg>>, Err>)` (MintDerived), `sign: (Cap<Key<alg>>, Bytes) -> (Cap<Key<alg>>, Bytes)` (Preserve), `key_destroy` (Destroy, zeroizes). Key material never exists as graph `Bytes`. Export/import is separately gated (`key_export` needs `Cap<KeyExport>`). Because keys are minted at runtime, `Key<alg>` is **family-typed** (algorithm in the type, instance a runtime handle). That differs from granted caps like pins, which are nominal per instance; the type system needs both.
- **Constant-time comparison lives inside the sealed contract.** A standalone `ct_eq -> Bool` is removed: branching on its result in a `Gamma` reintroduces a control-flow side channel. Tag comparison belongs inside `*_verify`, `aead_open` and `secret_eq`. Public equality is `bytes_eq`.
- **Nonces are not caller-supplied.** AES-GCM takes a linear `Cap<NonceCounter>` (or the host generates the nonce). A caller-supplied nonce makes repeated-nonce failure an ordinary program.
- **Randomness is split by cap:** `Cap<KeyRng>` is consumed only by key generation; `Cap<PublicRng>` backs `random_bytes` (§3). Secrets cannot leak out of key generation.
- **TLS is a sealed library**, not a bedrock contract *(unanimous)*: a subgraph over `Cap<Stream>`/`Cap<Conn>` plus the crypto contracts above. Its error path must either return or deterministically close the underlying stream cap (never drop it). Not before v0.7.

### TLS, sealed (v0.8b)

> **Status: shipped v0.8b.** interp and BIRC over `OsHost` (graph-to-graph handshake on loopback: `tests/phase18b_tls_e2e.rs`; `X25519MLKEM768` negotiation asserted in `binaric-crypto-rt`'s `tls` tests); the `no_std` VM validates the ops (`ENOSYS` from its default host); LLVM refuses. `binaric run <bundle>` takes `--tls-ca`, `--tls-cert`, `--tls-key`.

TLS ships as **sealed contracts implemented in `binaric-crypto-rt`** (rustls, aws-lc-rs provider: TLS 1.3 + 1.2, hybrid `X25519MLKEM768` key exchange offered first), not as a graph. The record layer needs per-record nonces (`iv ^ seq`), which our rule against caller-supplied nonces forbids in graph form, and nobody should hand-roll a handshake in a graph *(review r1)*. It is still a library in the sense that matters: it sits *on top of* `Cap<Conn>` and adds no new authority.

| Contract | Signature | Law | Effect |
| :--- | :--- | :--- | :--- |
| `tls_connect` | `(Cap<Conn>, Bytes server_name) -> (Cap<Conn>, Sum[(Cap<Tls>), (I64 err)])` | `MintDerived{Conn -> Tls}` | `NET \| CRYPTO` |
| `tls_accept` | `(Cap<Conn>) -> (Cap<Conn>, Sum[(Cap<Tls>), (I64 err)])` | `MintDerived{Conn -> Tls}` | `NET \| CRYPTO` |
| `tls_read` | `(Cap<Tls>, I64 max) -> (Cap<Tls>, Bool, Bytes, I64 err)` | `Preserve` | `NET \| CRYPTO` |
| `tls_write` | `(Cap<Tls>, Bytes) -> (Cap<Tls>, Bool, I64)` (bytes written, or errno; as `conn_write`) | `Preserve` | `NET \| CRYPTO` |
| `tls_close` | `(Cap<Tls>) -> Sum[(), (Cap<Tls>, I64 err)]` | `Destroy{Tls}` | `NET \| CRYPTO` |

- **No dropped streams.** The handshake is `MintDerived`: the `Cap<Conn>` always comes back, so a failed handshake hands the program its connection to `conn_close` (the host has already shut its socket down; further `conn_*` fail). A linear `Conn` can never be silently dropped *(the unanimous requirement)*.
- **The `Conn` is busy while a `Tls` is live.** `conn_read`/`conn_write`/`conn_close` on it fail with `EBUSY` (16) until `tls_close`, so plaintext can't be interleaved into the TLS stream. After `tls_close` (which sends `close_notify`) the `Conn` must still be closed.
- **Trust and identity are host policy, never graph data.** Client roots are Mozilla's (`webpki-roots`) plus any CA the host adds (`--tls-ca <pem>`); a server's chain and key come from `--tls-cert`/`--tls-key`. Keys never appear as `Bytes`. A host with no server identity fails `tls_accept` with `ENOENT` (2). Certificate and name checks are rustls' and cannot be turned off from a graph.
- **Errors** (`I64 err`): `EBUSY` 16 as above, `ENOSYS` 38 when the host has no TLS, `EPROTO` 71 handshake/protocol failure (bad cert, wrong name, alert), `ECONNRESET` 104 peer closed without `close_notify`, otherwise the socket errno.
- **Engines:** interp and BIRC call the host; the `no_std` VM validates the ops and its default host returns `ENOSYS`; LLVM refuses `Cap<Tls>` until the crypto-rt staticlib carries rustls.
- **Wire:** `Cap<Tls>` is simple cap code 20; BIRC bedrock ops 48-52 (`tls_connect`, `tls_accept`, `tls_read`, `tls_write`, `tls_close`).

### CNSA 2.0 & Hardware-Backed Sealed Keys (v0.19 — Spec)

> **Status: 19a, 19b and 19c shipped** — see [`SEALED_KEYS_v0.19.md`](SEALED_KEYS_v0.19.md) for the normative contract tables, assurance tiers, CBOM policy profile, and pure-Rust TPM 2.0 backend design.

Adds CNSA 2.0 / FIPS 180-4 / FIPS 203 primitives and hardware-agnostic named key slots while keeping all additions strictly additive after `v0.18`:

- **New root capability:** `ResourceId::KeyStore` (`CapWire::Simple(28)`, S-expr `(cap keystore)`, effect `CRYPTO`).
- **New `KeyAlg` variants (`CAP_FAMILY_KEY = 1`):** `HmacSha384` (`4`), `HmacSha512` (`5`), `MlKem1024` (`6`, FIPS 203 Level 5), `KdfSecret` (`7`, sealed IKM/PRK handle — ML-KEM shared secrets never leave the vault as `Bytes`).
- **New wire ops `144..=178` (35 contracts, all `CRYPTO`, all new destructors `/2` `DestroyTotal`):**
  - **Phase 19a (`144..=162`, `V019A_BEDROCKS`):** `sha384`, `sha512`, `hmac_sha384_*`, `hmac_sha512_*`, `ml_kem_1024_*`, `key_destroy_ml_kem_1024/2`, `key_destroy_kdf_secret/2`, and sealed `hkdf_sha384_derive_*` / `hkdf_sha512_derive_*`.
  - **Phase 19b (`163..=178`, `V019B_BEDROCKS`):** `BedrockId::KeyOpen(KeyAlg)` (`key_open_<alg_name>`) and separate non-destructive `BedrockId::KeyRelease(KeyAlg)` (`key_release_<alg_name>/2`), `KeyProvider` trait + `KeyAssuranceTier`, `software://` and `file://` slots, `--key-slot` / `--key-policy` / `--min-key-tier`, and `--profile cnsa-2.0`.
  - **Phase 19c:** Pure-Rust TCG TPM 2.0 wire client (`tpm2://` and `tpm2+swtpm://`, zero `libtss2` FFI), `.btpm` sealed blobs (native hardware HMAC + SRK/PCR-sealed PQC/AES/KDF seeds), and `binaric key create|info|attest`.


#### v0.19a as implemented (ops `144..=162`, `V019A_BEDROCKS`)

Strictly additive: no existing contract id, signature, hash, `KeyAlg` wire parameter (`0..=3`) or wire op (`0..=143`) changed; `HASH_FORMAT_VERSION` is unchanged. All 19 are `CRYPTO`. Destroys are direct `BedrockId::KeyDestroy*` variants (`DestroyTotal`, `/2`, output `(Bool ok, I64 err)`), with no `/1` sibling.

| Contract | Op | Signature | Law |
| :--- | :-: | :--- | :--- |
| `binaric.crypto.sha384/1`, `sha512/1` | 144, 145 | `(Bytes) -> (Bytes digest)` | `Preserve` |
| `binaric.crypto.keygen_hmac_sha384/1` | 146 | `(Cap<KeyRng>) -> (Cap<KeyRng>, Sum[(Cap<Key<HmacSha384>>),(I64)])` | `MintDerived` |
| `binaric.crypto.hmac_sha384_sign/1`, `hmac_sha384_verify/1` | 147, 148 | sign `(Cap<Key>, Bytes) -> (Cap<Key>, Bool, Bytes tag, I64)`; verify `(Cap<Key>, Bytes msg, Bytes tag) -> (Cap<Key>, Bool)` (constant-time) | `Preserve` |
| `binaric.crypto.key_destroy_hmac_sha384/2` | 149 | `(Cap<Key<HmacSha384>>) -> (Bool, I64)` | `DestroyTotal` |
| `keygen_hmac_sha512/1`, `hmac_sha512_sign/1`, `hmac_sha512_verify/1`, `key_destroy_hmac_sha512/2` | 150-153 | same shapes for `HmacSha512` | as above |
| `binaric.crypto.keygen_ml_kem_1024/1` | 154 | `(Cap<KeyRng>) -> (Cap<KeyRng>, Sum[(Cap<Key<MlKem1024>>, Bytes ek),(I64)])` | `MintDerived` |
| `binaric.crypto.ml_kem_1024_encap/1` | 155 | `(Cap<KeyRng>, Bytes ek) -> (Cap<KeyRng>, Sum[(Bytes ct, Cap<Key<KdfSecret>>),(I64)])`; bad `ek` gives `22` | `MintDerived` |
| `binaric.crypto.ml_kem_1024_decap/1` | 156 | `(Cap<Key<MlKem1024>>, Bytes ct) -> (Cap<Key<MlKem1024>>, Sum[(Cap<Key<KdfSecret>>),(I64)])`; wrong-length `ct` gives `22`; a forged right-length `ct` is FIPS 203 implicit rejection (success, different secret) | `MintDerived` |
| `key_destroy_ml_kem_1024/2`, `key_destroy_kdf_secret/2` | 157, 158 | `(Cap<Key<alg>>) -> (Bool, I64)` | `DestroyTotal` |
| `hkdf_sha384_derive_aes256gcm/1` (32 B), `hkdf_sha384_derive_hmac_sha384/1` (48 B), `hkdf_sha512_derive_hmac_sha512/1` (64 B), `hkdf_sha384_derive_kdf_secret/1` (48 B) | 159-162 | `(Cap<Key<KdfSecret>>, Bytes salt, Bytes info) -> (Cap<Key<KdfSecret>>, Sum[(Cap<Key<alg>>),(I64)])` | `MintDerived` |

Resource names: `key:hmac_sha384`, `key:hmac_sha512`, `key:ml_kem_1024`, `key:kdf_secret` (hyphen and run-together aliases accepted on input). Raw secret keys and shared secrets never become `Bytes`; only digests, MAC tags, the ML-KEM `ek` and `ct` do. Engines: interp and BIRC share `interp::eval_v019a_bedrock`; LLVM links `libbinaric_crypto_rt.a` (pure-Rust `fips203`, `hkdf`, `sha2`, `hmac`); the `no_std` VM validates every op, serves `sha384`/`sha512` through `EmbedHost`, and answers `ENOSYS` for the keyed ops. The `hkdf` crate does not zeroize its internal PRK.

#### v0.19b as implemented (ops `163..=178`, `V019B_BEDROCKS`)

Strictly additive (nothing in `0..=162` changes; `HASH_FORMAT_VERSION` unchanged). All 16 are `CRYPTO`. `ResourceId::KeyStore` is `CapWire::Simple(28)`, S-expr `(cap keystore)`, linear, default-deny (granted only by `--key-slot`, `--key-policy` or `--allow-keystore`; `--min-key-tier` alone grants nothing).

| Contract | Ops | Signature | Law |
| :--- | :-: | :--- | :--- |
| `binaric.crypto.key_open_<alg>/1` | 163-170 (`ml_dsa_87`, `ed25519`, `aes_256_gcm`, `hmac_sha256`, `hmac_sha384`, `hmac_sha512`, `ml_kem_1024`, `kdf_secret`) | `(Cap<KeyStore>, Str slot) -> (Cap<KeyStore>, Sum[(Cap<Key<alg>>[, Bytes pk]),(I64 errno)])`; `pk` only for `ml_dsa_87`, `ed25519`, `ml_kem_1024` | `MintDerived` |
| `binaric.crypto.key_release_<alg>/2` | 171-178 | `(Cap<Key<alg>>) -> (Bool, I64)`; always `(true, 0)` | `DestroyTotal` |

Open errors: `13` (EACCES) keystore not granted, alg mismatch with the slot's bound alg, or provider tier below `max(global floor, slot floor)`; `22` (EINVAL) slot name outside `[A-Za-z0-9._-]{1,64}` or bad key material; `2` (ENOENT) slot name not configured; `5` (EIO) any `file://` I/O error; `38` (ENOSYS) provider unavailable (`tpm2://`, `tpm2+swtpm://`, `pkcs11://`, `enclave://`, `kms://` until Phase 19c and later). Configuration errors: unknown scheme `22`, duplicate slot name `17` (EEXIST).

Providers: `file://<path>` and `software://ephemeral/<label>` (tier `software`). `software://ephemeral/<label>` yields a stable key per label within a process; the first open binds the alg and a different alg later gives `13`.

`file://` key material: ASCII whitespace (space, tab, CR, LF) is trimmed from both ends; if what remains is non-empty, even-length and all hex digits it is hex-decoded, otherwise the file bytes are used raw and untrimmed (so a raw seed that happens to consist only of hex digit bytes is read as hex). Required decoded length: 32 B for `ml_dsa_87` (xi), `ed25519`, `aes_256_gcm`, `hmac_sha256`; 48 B `hmac_sha384`; 64 B `hmac_sha512` and `ml_kem_1024` (`d||z`); 32..=64 B `kdf_secret`. Files over 1024 B, directories and special files are `22`; symlinks are followed.

Handle origin: a handle minted by `key_open_*` is persistent. Legacy `key_destroy_<alg>/1` on it returns `EPERM` (1) and hands the cap back unchanged; `key_destroy_<alg>/2` and `key_release_<alg>/2` both consume and zeroize the session handle and keep the slot (`destroy/2` returns `(false, 1)`, `release/2` returns `(true, 0)`). Persistent handles move with their keys across `par` / `spawn` workers.

`--key-policy <path.json>` (at most 1 MiB, unknown fields rejected):

```json
{
  "min_key_tier": "software | hw-sealed | hw-native",   // optional global floor (raise-only)
  "slots": [
    { "name": "k", "uri": "file:///etc/keys/k.key",     // name rule above; scheme must be registered
      "alg": "hmac_sha384",                              // required; KeyAlg names as in key_open_<alg>
      "tier": "software" }                               // optional per-slot floor
  ]
}
```

The effective floor for an open is the maximum of `--min-key-tier`, the policy's `min_key_tier` and the slot's `tier`. Validation is up front, so a rejected manifest leaves the store untouched; duplicate slot names are rejected. `--key-slot <name>=<uri>` (repeatable) binds a slot with no declared alg.

`--profile cnsa-2.0` (`run`, `bundle verify`, `cloud audit`, `project check`) audits the whole call closure and admits a `binaric.crypto.*` contract only if it belongs to a CNSA 2.0 family (SHA-384/512, HMAC-SHA-384/512, ML-DSA-87, ML-KEM-1024, `kdf_secret` / HKDF-SHA-384/512, AES-256-GCM, `random_bytes`) and names no legacy primitive; every other crypto contract is rejected (an allowlist, so a future non-CNSA algorithm fails closed). Today that rejects 15 contracts: `sha256`, and for each of `ed25519` and `hmac_sha256` keygen, sign, verify, legacy destroy, `destroy/2`, `key_open`, `key_release`. Non-crypto contracts (including `tls_*`, governed by host rustls policy) are out of scope. The diagnostic names each contract and the calling subgraph. The `no_std` VM decodes ops `163..=178` and answers `ENOSYS` (`key_release_*` still consumes the cap). Engines: interp and BIRC share `interp::eval_v019b_bedrock`; LLVM links `libbinaric_crypto_rt.a` and its shim parses the same key flags.

#### v0.19c as implemented (pure-Rust TPM 2.0 provider, no new ops)

No new bedrock ops, caps or wire bytes: 19c plugs `Tpm2KeyProvider` (`crates/binaric-crypto-rt/src/tpm2.rs`) into the 19b registry for `tpm2://` and `tpm2+swtpm://`; the corpus and `HASH_FORMAT_VERSION` do not move. The client speaks TCG TPM 2.0 frames by hand over `/dev/tpmrm0` (raw frames, one descriptor per process-wide connection) or an `swtpm` TCP / Unix socket (reconnect per command); the staticlib and `binaric` link no `libtss2` (`ldd target/release/binaric` shows libc and libgcc_s only). Slot URIs: `tpm2:///dev/tpmrm0?blob=<slot.btpm>`, `tpm2+swtpm://<host>:<port>?blob=<slot.btpm>`, `tpm2+swtpm:///<unix-socket>?blob=<slot.btpm>` (emulated; `?blob=` is mandatory and no other query key is accepted).

Commands used: `GetCapability` (algorithms, ECC curves, fixed properties, PCR banks, handle lists), `CreatePrimary` (transient SRK, owner hierarchy, empty auth), `Create`, `Load`, `Unseal`, `FlushContext`, `HMAC_Start` / `SequenceUpdate` / `SequenceComplete`, `PCR_Read`, `StartAuthSession` (policy and trial), `PolicyPCR`, `PolicyGetDigest`, and `Startup(CLEAR)` on emulators only. Never issued: PCR extend, NV, `EvictControl`, Clear, hierarchy or lockout commands, authorization changes, or any deliberately failing authorization (a PCR policy is compared with the TPM's own `PolicyGetDigest` before use, so a moved PCR is `EACCES` without an authorization attempt).

Behaviour:

- **SRK profile**, recorded as `srk_profile` and recreated deterministically at every open (`CreatePrimary` of the same template gives the same key): `ecc-p384-sha384-aes256` (spec preferred), `ecc-p384-sha256-aes256` (extension: P-384 and AES-256 but no SHA-384, e.g. the AMD fTPM), `rsa2048-sha256-aes128` (spec fallback). Chosen at create by `GetCapability` then by what `CreatePrimary` accepts; open uses only the blob's profile and fails closed (`EIO`) when the TPM cannot make it.
- **HMAC** (`hmac_sha256/384/512`): a keyed-hash HMAC object with `sensitiveDataOrigin` (plus `sign`, `noDA`): `hw-native`, the key is born in the TPM and never in RAM; sign and verify run in the TPM (`verify` recomputes the tag in the TPM and compares in constant time on the host). The loaded object lives from `key_open` to `key_release` (or destroy / vault drop). When the TPM lacks the hash, create seals a random key instead (`hw-sealed`, recorded in the blob), which a `--min-key-tier hw-native` floor refuses with `13`. Messages stream through `SequenceUpdate` in chunks of `TPM_PT_INPUT_BUFFER - 33` bytes (991 B at the usual 1024), `33` being the frame overhead of the largest sequence command.
- **Sealed seeds** (`ml_dsa_87` 32 B, `ml_kem_1024` 64 B `d||z`, `aes_256_gcm` 32 B, `kdf_secret` 48 B generated, 32..=64 B accepted): a keyed-hash sealed-data object (`fixedTPM|fixedParent|noDA`, SHA-256 name). `key_open` runs `Load` + `Unseal` into `Zeroizing` RAM, flushes every TPM handle at once, then expands the seed (`mldsa87_keygen_from_seed`, `mlkem1024_keygen_from_seed`) and checks it reproduces the blob's `pubkey_hex`. `ed25519` is not served by the TPM backend (`ENOSYS` on open, rejected by `key create`).
- **PCR binding** (`--pcr 0,7`): `PolicyPCR` over the listed PCRs in the SHA-384 bank when the TPM has allocated it for all of them, else SHA-256 (the session hash is always SHA-256); the authPolicy comes from a TPM trial session, never from host arithmetic. Applies to sealed and native objects; `userWithAuth` is cleared so only the policy can authorize. Open fails with `13` when the live PCRs no longer match.

`.btpm` (JSON, `schema_version` 2 (1 read-only legacy), unknown fields rejected, at most 64 KiB): `schema_version`, `slot`, `alg`, `tier` (`hw-native`|`hw-sealed`), `srk_profile`, `srk_name_hex` (schema 2), `pcr_selection` (strictly increasing, `0..=23`), `pcr_bank` (`sha256`|`sha384`, present exactly when `pcr_selection` is non-empty; a 19c addition to the spec schema), `emulated`, `pubkey_hex` (asymmetric algs only, exact length), `tpm2b_public_hex`, `tpm2b_private_hex` (size-prefixed TPM structures; the object must be a SHA-256-named keyed-hash with `fixedTPM|fixedParent` and an authPolicy iff PCR-bound). No plaintext key or seed bytes are ever written. Binding checks at open: `alg` equals the algorithm asked for, `slot` equals the `--key-slot` name, `emulated` equals the backend kind (mismatch is `13`).

Errno map (`TpmError::errno`): `13` authorization / policy / PCR / lockout / hierarchy / disabled (`AUTH_FAIL`, `BAD_AUTH`, `POLICY_FAIL`, `POLICY_CC`, `POLICY`, `PCR`, `PCR_CHANGED`, `LOCKOUT`, ...) and a PCR policy mismatch; `22` any other format-1 error (bad value, size, scheme, integrity, curve, ...) and every malformed or inconsistent blob (bad JSON, schema, hex, size prefix, pubkey mismatch); `38` `COMMAND_CODE` and an algorithm the backend does not serve; `5` transport failure, truncated / oversize / inconsistent response, resource exhaustion, unavailable SRK profile, unreadable blob; `13` alg / slot / backend-kind mismatch between request and blob.

`binaric key create --slot <name> --alg <alg> --backend <uri> --out <blob.btpm> [--pcr 0,7] [--import file://<path>] [--auth <src>]`, `binaric key info <blob.btpm>` (no TPM), `binaric key attest <blob.btpm> [--backend <uri>] [--auth <src>]` (JSON; loads the object, compares the PCR policy, self-tests; exit status non-zero unless `status` is `ok`; `pcr-mismatch` when a PCR moved). `--backend file://<path>` writes a fresh hex key (mode 0600, never overwritten) for a 19b software slot. `--import` seals existing `file://` key material (always `hw-sealed`) and is the way to make a known-answer slot.

**Parameter encryption (v0.19d).** Secrets no longer cross the TPM interface in the clear. `Create` of a sealed object (`inSensitive`: a generated or `--import`ed seed, a sealed HMAC key) and `Unseal` (`outData`) run with an extra salted, unbound HMAC session (`StartAuthSession(tpmKey = SRK, bind = TPM_RH_NULL, TPM_SE_HMAC, symmetric = AES-CFB, authHash = SHA-256)`) carrying `decrypt` / `encrypt`, beside the existing password / policy authorization (TCG Part 1 sections 19.6 and 21). Cipher: AES-256-CFB when the TPM accepts it, else AES-128-CFB (`binaric key attest` reports `param_encryption.cipher`; the SRK profile's own AES strength is unrelated). Salt: ECC SRK (both P-384 profiles) = ephemeral ECDH on the SRK curve, `salt = KDFe(SRK nameAlg, Z, "SECRET", ephemeral.x, SRK.x, nameAlg bits)`; RSA SRK = RSA-OAEP of a random `nameAlg`-sized salt (OAEP hash and MGF1 = SRK nameAlg, label `"SECRET\0"`). `sessionKey = KDFa(SHA-256, salt, "ATH", nonceTPM, nonceCaller, 256)`; parameter key and IV = `KDFa(SHA-256, sessionKey, "CFB", nonceNewer, nonceOlder, keyBits + 128)` (authValue empty: the session is unbound and the extra session has no entity). Every command HMAC and every response HMAC (`rpHash` over the response code, command code and the parameters as received) is computed per Part 1 section 19.6; the response HMAC is verified before anything is decrypted and a mismatch (or a response with no session area) is `EIO` with the session and every other handle flushed. Nonces roll per use (the session is `continueSession = 1` and flushed by the handle guard on every path, so sessions count in the leak checks). The session fails closed: a TPM that cannot start it makes create / open fail, never a clear fallback. Native HMAC keys carry no secret on the wire (born in the TPM) and use no session; their `Create` has an empty `inSensitive`.

**SRK pinning and schema 2.** An interposer could substitute its own storage key and receive the salt, so `.btpm` `schema_version` 2 adds the required `srk_name_hex` (the SRK Name `nameAlg || H(public area)`, computed locally from the `CreatePrimary` public area at create time). Every open and attest recreates the SRK and compares its Name before the public key is used for the salt; a mismatch is `EACCES` (`13`; attest reports `status: "srk-mismatch"` and exits non-zero) and no `StartAuthSession` is sent. Schema 1 blobs still open (no pin; `key info` / `key attest` report `"srk_pinned": false`); `key create` always writes schema 2; the strict validator forbids `srk_name_hex` in schema 1, requires it in schema 2 with the right `nameAlg` prefix and length. The pin is trust-on-first-use: an interposer present at `key create` can pin its own SRK (create on a trusted host).

Not covered: unless the object was made with `--auth` (v0.19e below) its `authValue` is empty (authorization is the PCR policy, or nothing for an unbound object); HMAC sequence data (`SequenceUpdate` messages) and tags are not secret and travel in the clear; `PolicyPCR` / PCR values and handles are visible; a hostile resource manager can still deny service or drop commands; the host-side RAM copy after unseal is outside the TPM. Commands that carry secret first parameters: `Create` (`inSensitive`) and `Unseal` (`outData`) only; `CreatePrimary` carries an empty `inSensitive`, `Load` carries the already wrapped `inPrivate`, and there is no Import / Duplicate / ECDH_ZGen / `HMAC` (non-sequence) path in the client. The wire protocol has no published KDFa / KDFe vectors in the tree: correctness is established by interop (swtpm derives the same keys and checks every command HMAC; the client checks every response HMAC). The wire-tap and tamper tests use the `test-hooks` cargo feature of `binaric-crypto-rt`, enabled only through the root crate's `[dev-dependencies]`, so the CLI and `libbinaric_crypto_rt.a` never contain the hooks.

Known gaps: (1) a TPM without a resource manager (swtpm) has three object slots, so at most two native HMAC keys can be open at once (a third open fails `EIO`); a kernel RM virtualises this; (2) the blob is not cryptographically bound to its `slot` / `alg` labels beyond the checks above (an attacker who can swap blobs between same-slot-name files changes which key opens, and a seed of the right length under a wrong `alg` yields a wrong key; asymmetric algs detect it through `pubkey_hex`); (3) a native key still open when the process is killed leaks its object on an emulator (a real device frees it when the descriptor closes); (4) `GetCapability(HANDLES)` does not see objects held by a kernel RM, so leak checks on hardware count client-side (`tpm2::live_handle_count`).

**authValue-protected keys (v0.19e).** Closes the gap that anyone holding a `.btpm` and TPM access could use an unbound key. `binaric key create ... --auth <src>` protects the object with a passphrase; the blob stores only `auth_required: true`.

- **Sources, never literals.** `<src>` is `env:VAR`, `file:PATH` or `-` (stdin, CLI only). A literal passphrase is rejected. File and stdin lose one trailing `\n` / `\r\n`; an env value is verbatim; at most 1024 bytes; empty is refused. Slot URIs take `&auth=env:VAR` or `&auth=file:PATH` (`-` is not valid there): `tpm2:///dev/tpmrm0?blob=<slot.btpm>&auth=env:VAULT_PASS`. Native ELFs and `binaric-runtime` get this for free through the existing `--key-slot` forwarding (the same provider reads the variable / file of the running process; the suite runs an ELF with `env:`). Keep the file mode 0600; the variable is visible to anything that can read the process environment.
- **authValue.** `H_nameAlg(passphrase)` = SHA-256 (the objects are SHA-256-named, so exactly the 32-byte digest size the TPM allows), held in `Zeroizing`; the passphrase buffer is zeroized. No slow KDF on purpose: the value is never stored, so an attacker cannot test guesses offline; every guess is a TPM authorization, and the object does NOT carry `noDA`, so the TPM's dictionary-attack protection counts failures and locks out (`maxTries` / `recoveryTime` belong to the TPM, never changed by this client). An object without `--auth` keeps empty auth and `noDA` as before.
- **Attributes.** With auth: `fixedTPM|fixedParent` (+`sign` for HMAC, +`sensitiveDataOrigin` for generated HMAC keys), `userWithAuth` unless PCR-bound, no `noDA`. PCR-bound with auth: no `userWithAuth` (policy only) and the authPolicy is the trial digest of `PolicyPCR` THEN `PolicyAuthValue` (`H(H(PolicyPCR digest) || TPM_CC_PolicyAuthValue 0x16B)`), computed by the TPM.
- **At create** the authValue rides in `inSensitive.userAuth`, which the existing decrypt session (`AES-CFB`, salted, v0.19d) already encrypts together with the seed: that session is now started for every `Create` with an authValue (including native HMAC keys with an empty seed), and with the test-only encryption switch off an authValue create is refused rather than sent in clear.
- **Never a password session.** An authValue-protected object is authorized by ONE salted session that also carries the `encrypt` attribute for `Unseal.outData`: `TPM_SE_HMAC` for an unbound object, `TPM_SE_POLICY` (after `PolicyPCR`, `PolicyAuthValue`) for a PCR-bound one. Unbound sessionKey `= KDFa(SHA-256, salt, "ATH", nonceTPM, nonceCaller, 256)` (Part 1 section 19.6.8, bind = `TPM_RH_NULL`). Command HMAC `= HMAC_SHA256(sessionKey || authValue, cpHash || nonceCaller || nonceTPM || sessionAttributes)`, `cpHash = H(commandCode || Name(handle) || parameters)` (the Name of the object, section 19.6), response HMAC `= HMAC_SHA256(sessionKey || authValue, rpHash || nonceTPM || nonceCaller || attributes)`; the CFB key and IV for parameter encryption are `KDFa(SHA-256, sessionKey || authValue, "CFB", nonceNewer, nonceOlder, keyBits + 128)` because the session also authorizes the entity (section 21.3). The authValue appended to the HMAC key and the CFB key has its trailing zero octets removed, as the TPM does (`sess::keyed`, `MemoryRemoveTrailingZeros`). Interop with swtpm is the oracle (no published vectors): the TPM verifies every command HMAC and the client every response HMAC. The authValue itself is on no wire at any time (create: encrypted; use: only an HMAC key); the suite asserts neither the passphrase, nor the authValue, nor their hex appear in any frame at create, open or attest, and that no `TPM_RS_PW` entry is used on `Unseal` / `HMAC_Start`.
- **Native keys.** `HMAC_Start` is authorized by the salted session started at open (it needs the SRK for the salt, so it cannot be started per tag). The session is kept for the life of the key and flushed with it. A PCR-bound key's policy digest is spent by each authorization, so before every later use `PolicyPCR` + `PolicyAuthValue` are replayed and compared with the object's authPolicy: a PCR change after open is `PolicyMismatch` (`EACCES`) before any authorization is attempted. The open itself performs one authorized empty-message tag, so a wrong passphrase fails `key_open` (counted once) just as it does for a sealed key. `SequenceUpdate` / `SequenceComplete` keep the sequence object's own empty auth (not secret; documented gap).
- **No-attempt rules.** A blob with `auth_required` and no auth source configured is `EACCES` before the TPM is even connected (no frame, nothing for the DA counter). An unset variable is `EACCES`, an unreadable file `EIO`, an empty or oversize passphrase `EINVAL`. While `TPM_PT_PERMANENT.inLockout` is set the open returns `TPM_RC_LOCKOUT` locally without sending an authorization. A mismatched PCR policy is found by comparing digests, again without authorization.
- **Errno / status table** (open path; messages go to stderr as `binaric: key slot '<name>': ...`):

| condition | errno | message / `attest` status |
| --- | --- | --- |
| blob needs auth, slot has no `&auth=` | `13` | "needs a passphrase but the slot has no auth source"; `auth-required` |
| auth source env var unset | `13` | "environment variable is not set" |
| auth file unreadable / not a regular file <= 1024 B | `5` / `22` | message names the source |
| wrong passphrase (`TPM_RC_AUTH_FAIL` / `TPM_RC_BAD_AUTH`) | `13` | "the TPM rejected the passphrase ... counts toward the dictionary-attack lockout"; `auth-fail` |
| dictionary-attack lockout (`TPM_RC_LOCKOUT`, or `inLockout` seen first) | `13` | "the TPM is in dictionary-attack lockout"; `da-lockout` |
| PCR policy no longer matches | `13` | `pcr-mismatch` |
| `require_auth` slot with a blob that has no auth | `13` | "policy requires an authValue-protected blob" |
| literal / malformed `auth=` in a slot URI or CLI | `22` (URI) / CLI error | |

- **Schema 3.** `.btpm` `schema_version` 3 adds the required `auth_required` (bool); schemas 1 and 2 are still read and mean `auth_required = false` (the field is forbidden in them). `key create` always writes schema 3. The strict validator also checks the object against the flag: `auth_required: true` needs a clear `noDA` bit and (`userWithAuth` or a policy); `auth_required: false` needs `noDA` (so a flipped flag can never make the client send an authorization the TPM would count as a failed try). `key info` shows `auth_required` (never anything secret).
- **Policy floor.** A `--key-policy` slot entry may carry `"require_auth": true` (default `false`): opening a blob whose `auth_required` is false (including every v1 / v2 blob) is `EACCES` before the TPM is touched, so a no-auth blob cannot be swapped in for a protected one. Valid only for `tpm2` / `tpm2+swtpm` slots (any other scheme is rejected when the manifest loads). Example: `{"slots":[{"name":"vault","uri":"tpm2:///dev/tpmrm0?blob=/etc/binaric/vault.btpm&auth=file:/run/secrets/vault.pass","alg":"ml_dsa_87","tier":"hw-sealed","require_auth":true}]}`.
- **Handles.** The authorization session is an `EncSession` owned by the open path (or, for a native key, by the key), flushed by the RAII guard on every error path including a failed authorization; the suite runs 20 open/release cycles per key type and asserts no TPM handle remains. `TPM_RC_RETRY` (the TPM could not start the command, which swtpm answers the first time a DA-protected object is authorized) is retried with the identical frame, at most 8 times.
- **Remaining gaps.** (1) Failing guesses against a real TPM are bounded only by the TPM's DA parameters (and by a deliberate lockout, anyone with TPM access can deny the key until recovery: availability, not confidentiality). (2) A low-entropy passphrase is only as strong as the TPM's `maxTries` / `recoveryTime`; there is no host-side stretching. (3) The passphrase lives in the process (an environment variable stays in `/proc/<pid>/environ`; `Zeroizing` covers only our copy). (4) Sequence objects of native HMAC keys carry an empty authValue. (5) A wrong or missing passphrase is never retried and never prompted; there is no `change auth` command (nothing in the client may change an authorization value). (6) `require_auth` does not bind a blob to a particular TPM object: it only demands that SOME auth is set.


---

## 6. Concurrency and Accelerators

### `par`: structured fork-join (v0.9a)

> **Status: shipped v0.9a.** Front end (`tests/phase19_v09a_par_front.rs`), `OsHost` forking (`tests/phase19b_v09a_par_host.rs`), interp and BIRC on both schedules (`tests/phase19c_v09a_par_exec.rs`, including a server branch and a client branch on loopback in one program), the `no_std` VM (`tests/phase19d_v09a_par_embed.rs`), and a TLS server and client as two branches of one program (`tests/phase18b_tls_e2e.rs`). LLVM refuses. Hash node tag 11; BIRC opcode 33.

RVSDG already leaves independent nodes unordered, so pure data parallelism needs no new syntax. What it cannot say is "run these effect chains *at the same time*": an engine picks one topological order and a blocking `conn_read` holds up everything behind it. `par` is a structural node that says it.

```
((%r1 %r2 %r3)
  (par
    (branch ... (results %r1))          ; branch 0
    (branch ... (results %r2 %r3))))    ; branch 1
```

- **IR.** `NodeKind::Par { branches: Vec<RegionId>, branch_inputs: Vec<Vec<Type>>, branch_outputs: Vec<Vec<Type>> }`. The node's inputs are the concatenation of `branch_inputs` (branch 0's first), its outputs the concatenation of `branch_outputs`. Branch *i*'s region has `branch_inputs[i]` as arguments and `branch_outputs[i]` as results. At least one branch, at most 64. Hashing: branch count, each branch's input and output type lists, then the branch region hashes **in order** (branch order fixes output order; it is not sorted).
- **Linearity is the race checker.** Every input port belongs to exactly one branch. A copy value used by two branches is simply wired to two input ports (copies fan out); a linear value (`Cap`, `Buf`, a linear `Sum`) has one use, so it reaches **one** branch. Two branches can therefore never touch the same capability: there are no data races and no shared mutable state to lock, by construction, with no new typing rule. Each region is checked for exact linearity like any other.
- **Surface.** `branch` bodies auto-capture, as `if`/`match` arms do: an outer value a branch mentions becomes one of its inputs. Mentioning the same linear value in two branches is the ordinary "used twice" error. A branch declares no parameters.
- **Effects** of a `par` are the union of its branches'. Branches may nest `par`, `match`, `theta` and calls.
- **Semantics: branches are unordered, and may run at the same time.** The result is the concatenation of the branch results; `par` returns once every branch has. An engine may run the branches concurrently or one after another in index order; both are valid schedules because no two branches share a capability. What differs is **progress**: a program whose branches talk to each other through the world (a server branch and a client branch on loopback) needs a concurrent engine, and on a sequential one the first branch to block on the other blocks forever. Concurrent: interp and BIRC on `OsHost`. Sequential: the `no_std` VM, and any host that does not fork (below).
- **Errors.** On the std engines, every branch runs to completion (a running thread is not cancelled) on both schedules, so side effects match; every child host is joined back, failed branches included (their sockets return to the parent host, though the caps naming them are lost exactly as on any trap); then the error of the lowest-index failing branch is returned. A Rust panic on a branch thread is re-raised after all threads have been joined. The `no_std` VM is a permanent exception: it stops at the first failing branch, so later branches do not run and a failing `par` does no more work than the fuel given. The error it returns is still that lowest-index failure. Success results, effects, and fuel match BIRC.
- **Device fuel is one counter per run** (v0.14). Every `par` branch and every task on the `no_std` VM draws from the same counter. A std task starts with a copy of the spawner's remaining fuel and is not charged back; a device task is charged. The device rule is permanent, for the same reason as stop-at-first-failure: a device run never does more work than the fuel it was given. Time spent sleeping in `idle_until` charges no fuel, because fuel bounds instructions, not wall time.
- **Fuel.** Each branch starts with the fuel remaining at the `par`; afterwards the sum of what the branches used is charged, and `OutOfFuel` if it exceeds what was left. The same program uses the same fuel on every schedule.
- **Hosts fork.** Concurrent branches need host state they can use without a global lock. `HostEnv` gains `par_fork(&mut self, caps) -> Option<child>` and `par_join(&mut self, child)`: at the fork the engine hands each branch that holds caps a child host owning the host state behind exactly those caps (moved out of the parent: an open socket, a TLS session, the KV map behind `Cap<Kv>`, the line buffer behind `Cap<Stdout>`); at the join each child's state, including caps it minted, goes back in branch order. Because caps are partitioned, so is the host state; children never contend. Whole-family state that cannot be split per token (`kv`, stdin, the peripheral simulator) moves to the one branch holding a cap of that family; if a second branch asks for a family already lent, `par_fork` returns `None`. Append-only output (`lines`, traces) starts empty in each child and is appended in branch order at the join, so a `par` prints deterministically. The default returns `None`, and the engine then joins back any children already forked and runs the branches **sequentially on the parent host**: every existing host (tests' mocks, the device hosts) keeps working unchanged. A branch with no caps is pure and needs no host.
- **Tokens.** Cap token ids are opaque. Each branch's live set is the caps it was given; at the join the parent's live set gains each branch's surviving and minted caps. Ids are allocated from one shared counter, so their values may differ between runs; programs cannot observe them.
- **Engines.** Both std engines share one scheduler (`interp::run_par`). interp: one scoped thread per branch (8 MiB stack). BIRC: each branch compiles to its own frame after the root `Return`, with its own register file; `Par` (opcode 33: `u16` count, then per branch `u32 entry_pc`, `u16 nregs`, `u16`-counted arg and dst register lists) runs the frames the same way. `no_std` VM: validates and runs the frames in index order as sub-frames on its register window (one level of `MAX_CALL_DEPTH` each; no allocation; about 1.8 KB of flash), sharing one fuel counter, which charges the same as the rule above. It stops at the first failing branch (there is no child host to rejoin), so later branches' effects do not happen; results, effects and fuel on success match BIRC. LLVM: refuses `par` for now.
- **Not in v0.9a.** No channels and no detached tasks: `par` is fork-join, so a server cannot yet hand each accepted connection to a task that outlives the accept loop (content-addressed calls cannot recurse, so a recursive `par` is not available either).

### Channels and tasks (v0.9b)

> **Status: shipped v0.9b.** Front end and wire (`tests/phase20_v09b_chan_front.rs`), `OsHost`/`RecordingHost` channels and the deadlock registry (`tests/phase20b_v09b_chan_host.rs`), `spawn` on interp and BIRC on both schedules, including a per-connection echo server whose handlers provably overlap (`tests/phase20c_v09b_spawn_exec.rs`), the `no_std` VM running tasks inline (`tests/phase20d_v09b_spawn_embed.rs`, about 4.3 KB of flash), and a producer/consumer pipeline and a crossed-receive `EDEADLK` between `par` branches (`tests/phase20e_v09b_chan_par.rs`). LLVM refuses. Hash node tag 12.

`par` is fork-join: it cannot hand each accepted connection to a handler that outlives the accept loop, and its branches cannot talk to each other except through the world. v0.9b adds both, behind one new root capability.

**`Cap<Sched>`** (simple cap code 21, effect bit `SCHED` = `1 << 10`, granted at entry like `Cap<Net>`; `cloud audit --deny sched`) is the authority to create channels and spawn tasks. Host policy bounds both: a host may refuse with `EAGAIN` (11).

#### Channels

A channel is a FIFO of `Bytes` (copy values; caps do not travel in v0.9b). Its ends are derived caps: `Cap<Tx>` (code 22) and `Cap<Rx>` (code 23). Many senders, one receiver.

| Contract | Signature | Law | Effect |
| :--- | :--- | :--- | :--- |
| `chan_new` | `(Cap<Sched>) -> (Cap<Sched>, Sum[(Cap<Tx>, Cap<Rx>), (I64 err)])` | `MintDerived{Sched -> Tx, Rx}` (two children) | `SCHED` |
| `tx_dup` | `(Cap<Tx>) -> (Cap<Tx>, Sum[(Cap<Tx>), (I64 err)])` | `MintDerived{Tx -> Tx}` | `SCHED` |
| `chan_send` | `(Cap<Tx>, Bytes) -> (Cap<Tx>, Bool ok, I64 err)` | `Preserve` | `SCHED` |
| `chan_recv` | `(Cap<Rx>) -> (Cap<Rx>, Bool ok, Bytes, I64 err)` | `Preserve` | `SCHED` |
| `tx_close` | `(Cap<Tx>) -> Sum[(), (Cap<Tx>, I64 err)]` | `Destroy{Tx}` | `SCHED` |
| `rx_close` | `(Cap<Rx>) -> Sum[(), (Cap<Rx>, I64 err)]` | `Destroy{Rx}` | `SCHED` |

- **`chan_send` never blocks.** The queue is unbounded up to a host limit (`OsHost`: 4096 messages or 64 MiB queued); past it, `ENOBUFS` (105). After `rx_close`, `EPIPE` (32). A worker pool must check `ok` or bound its jobs in flight; see [v0.27](#v027a-additive-bedrocks-non-blocking-receive-process-exit-status).
- **`chan_recv` blocks** until a message arrives (`ok`, the message, `err` 0). Once every `Tx` of the channel is closed and the queue is drained it returns `ok = false`, `err = EPIPE`: end of stream. Messages from one `Tx` arrive in send order; messages from different `Tx`s interleave in arrival order.
- **Deadlock is an error, not a hang** (`EDEADLK`, 35). The host counts the program's **runnable** threads: the root, every concurrent `par` branch and every task holding a host. A thread blocked in `chan_recv` is not runnable; a parent waiting at a `par` join is not runnable until its last forked branch finishes, which hands its count straight back to the parent (no instant where both are zero). A thread blocked in any other host call (`conn_read`, `sleep_ms`) stays runnable: the world can wake it. When the runnable count reaches zero while a receiver is blocked, nothing can ever send, so every blocked `chan_recv` returns `ok = false`, `err = EDEADLK`. A receiver released this way returns `EDEADLK` even if another released thread sends to it before it wakes, so the outcome does not depend on timing. A single-threaded host (sequential schedule) has one runnable thread, so `chan_recv` on an empty queue whose channel still has a live `Tx` returns `EDEADLK` at once. Engines report the thread lifecycle to the host with two `HostEnv` hooks (default no-ops): `sched_wait(forked)` when a thread starts waiting on `forked` concurrent branches at a `par`, and `sched_done()` when a branch, task or the root's graph code finishes.
- **Forking.** `Tx`/`Rx` tokens move to child hosts like any cap; the queue itself is shared between all hosts that hold an end of it (`Arc`), so a `par` branch can feed another. This is the only host state that children share, and it is a queue whose ends are linear.

#### Tasks

`NodeKind::Spawn { target: SubgraphHash, arg_types: Vec<Type>, effects: EffectMask }` (hash node tag 12) starts a **detached task** running the subgraph `target` on its arguments:

```
((%s1 %r) (spawn @handle %s %conn %tx))
;; inputs:  Cap<Sched>, then arg_types
;; outputs: Cap<Sched>, Sum[(), (arg_types..., I64 err)]
```

- **A task's results go to the host**, as the root's do. `target` takes `arg_types` and may return anything; nobody receives the values. When the task finishes the host **reclaims** every cap among its results (`HostEnv::reclaim(caps)`, default no-op; `OsHost` drops the state, closing sockets and channel ends, so a reclaimed `Tx` counts as closed) and discards the rest. This is what makes tasks writable at all: a fallible close (`conn_close`, `tx_close`) hands its cap back on failure, and exact linearity needs somewhere to put it. A task reports through a channel; whoever holds `Stdout` prints.
- **Spawn never loses authority.** If the host refuses (`EAGAIN` at its task limit, `ENOSYS` with no scheduler) the failure arm hands every argument back with the errno, as `MintDerived` contracts return their parent.
- **Lifetime is the program's.** A task runs until its graph returns; the run (`exec`) returns only after the root and every task have finished. Each task's child host is joined back into the root host after the root finishes, in spawn order. A task's error does not change the program's results: it is reported through `HostEnv::task_failed(seq, message)` (default no-op; `OsHost` prints it to stderr and records it), where `seq` is the task's spawn number.
- **Fuel.** A task starts with the spawner's remaining fuel at the spawn and is not charged back (it is detached); `spawn` itself costs 1. A task's target is resolved inside the task, so an unresolvable target is a task failure, not the spawner's error. On the `no_std` VM a failed task's remaining caps are reclaimed (its ledger stays exact); the std engines lose them, as on any trap.
- **Schedules.** A host that forks runs each task on its own thread. A host that cannot fork runs the task to completion inside `spawn`, before `spawn` returns (the sequential schedule: a per-connection server still works, one connection at a time). The `no_std` VM always does the latter; its default host answers the channel contracts with `ENOSYS`. **Native LLVM ELF** lowers sealed TLS (`tls_connect`, `tls_accept`, `tls_read`, `tls_write`, `tls_close`, `tls_close/2`), bytes channels (`chan_new`, `tx_dup`, `rx_dup`, `chan_send`, `chan_recv`, `tx_close`, `tx_close/2`, `rx_close`, `rx_close/2`), and detached `spawn` tasks using pthreads with per-thread arenas, a mutex-protected capability table, `SIGPIPE` ignored, result-cap reclamation (closing `Tls` handles before underlying `Conn` handles), and `EDEADLK` deadlock detection (`tests/phase31_native_tls_chan_spawn.rs`). Native runtime configuration env vars: `BINARIC_TLS_CERT`, `BINARIC_TLS_KEY`, `BINARIC_TLS_CA` (`:`-separated PEM paths), `BINARIC_MAX_TASKS` (default `1024`), `BINARIC_CHAN_MAX_MSGS` (default `4096`), `BINARIC_CHAN_MAX_BYTES` (default `67108864`). `par`, carrying channels (`TxOf`/`RxOf`, `chan_send_after`), typed channels (`ChanTyped`), `env`/`proc`/`child`, hardware caps, and `ota_apply` remain refused by native LLVM.
- **Recursion stays impossible** (content addressing), but a task handed `Cap<Sched>` can spawn and make channels; authority moves with the linear cap, so the spawner gives it up.

**Wire.** BIRC bedrock ops 53-58 (`chan_new`, `tx_dup`, `chan_send`, `chan_recv`, `tx_close`, `rx_close`); BIRC opcode 34 `Spawn`.

### Caps over channels, timers, and select (v0.11)

> **Status: shipped v0.11.** Front end, wire and hash stability (`tests/phase22_v011_carry_front.rs`), interp and BIRC on `RecordingHost` (`tests/phase22c_v011_carry_exec.rs`), and `OsHost` (`tests/phase22b_v011_carry_host.rs`: real sockets, a worker pool whose handlers overlap, request/reply, a `Child` moved and waited on, queued children reaped, timers and the deadlock rule). The `no_std` VM answers `ENOSYS`; LLVM refuses. No IR shape change: no new `NodeKind`, hash tag or BIRC opcode, so existing hashes and images are unchanged (pinned in the front-end test).

v0.9b channels carry only `Bytes`, so a task can be *given* a connection only when it is spawned. That rules out handing connections to long-lived workers, and a request that carries its own reply channel. v0.11 lets a message carry one capability, which moves from sender to receiver.

A **worker pool** is a dispatcher plus one carrying channel per worker: the accept loop holds every worker's `Tx:conn` and picks one per connection (round robin, or by a `Bytes` "I'm free" channel back). Workers cannot share one queue, because `Rx:F` is linear and there is no `rx_dup`; one receiver per channel is what keeps the deadlock rule simple. A shared multi-receiver queue is `rx_dup`, designed in the next subsection.

#### Carrying channels

A **carrying channel** has a carry kind `F`, fixed when it is made. Each message is `(Bytes, Cap<F>)`: some bytes and exactly one cap of family `F`. Its ends are `Cap<Tx:F>` and `Cap<Rx:F>`, written `(cap tx:conn)`, `(cap rx:conn)`: parameterized cap families 11 (`Tx:F`) and 12 (`Rx:F`), with `param` the carried cap's simple wire code. The existing `Cap<Tx>`/`Cap<Rx>` stay the `Bytes` channel, unchanged.

**Carry kinds**, chosen because their host state is per token and already moves at `par_fork`: `conn` (14), `listener` (15), `file` (10), `child` (26), `tx` (22), `rx` (23). `tx`/`rx` mean `Bytes`-channel ends, so a request can carry its reply `Tx`. Not carried, for now: `tls` (a session is tied to its `Conn`), keys and pins (already parameterized), root caps such as `Kv` and `Stdin` (their state is family-wide, not per token), and carrying ends (no nesting, so no cycles).

Each kind gets the six channel contracts, named with the kind as a suffix the way key contracts carry the algorithm (`sign_ed25519`). Shown for `F`:

| Contract | Signature | Law |
| :--- | :--- | :--- |
| `chan_new_F` | `(Cap<Sched>) -> (Cap<Sched>, Sum[(Cap<Tx:F>, Cap<Rx:F>), (I64 err)])` | `MintDerived2{Sched -> Tx:F, Rx:F}` |
| `tx_dup_F` | `(Cap<Tx:F>) -> (Cap<Tx:F>, Sum[(Cap<Tx:F>), (I64 err)])` | `MintDerived{Tx:F -> Tx:F}` |
| `chan_send_F` | `(Cap<Tx:F>, Bytes, Cap<F>) -> (Cap<Tx:F>, Sum[(), (Cap<F>, I64 err)])` | `Hand{keep: Tx:F, give: F}` (new) |
| `chan_recv_F` | `(Cap<Rx:F>) -> (Cap<Rx:F>, Sum[(Bytes, Cap<F>), (I64 err)])` | `MintDerived{Rx:F -> F}` (success arm may hold copy values) |
| `tx_close_F` | `(Cap<Tx:F>) -> Sum[(), (Cap<Tx:F>, I64 err)]` | `Destroy{Tx:F}` |
| `rx_close_F` | `(Cap<Rx:F>) -> Sum[(), (Cap<Rx:F>, I64 err)]` | `Destroy{Rx:F}` |

All are effect `SCHED`. Canonical names follow the pattern `binaric.chan.send_conn/1`. That is 36 contracts, generated from one table of 6 operations by 6 kinds. They are not written out by hand.

- **The `Hand` law** is new: the first cap is kept, and the last input cap is given away. On success the given cap is gone and the arm is empty. On failure the arm hands it back with the errno, so a failed send never loses authority. Its general form: `(Cap<K>, copies..., Cap<G>) -> (Cap<K>, Sum[(), (Cap<G>, I64 err)])`.
- **`chan_recv_F` mints.** The received cap is a fresh token in the receiver's host, allocated by the engine like any `MintDerived` child. The `MintDerived` law is widened the same way `Destroy` was in v0.10: the success arm may hold copy values (the `Bytes`) before the child.
- **Moving state.** On send, the sender's host removes the state behind the cap's token, using the same per-token move as `par_fork`, and queues it with the bytes. On receive, the receiver's host installs it under the new token. The cap is in exactly one place at a time: the sender's host, the queue, or the receiver's host.
- **Errors.** These follow the `Bytes` channel: `ENOBUFS` at the host limit (a queued cap counts as one message), `EPIPE` after `rx_close` on send and at end of stream on receive, `EDEADLK` from the deadlock rule, and `ENOSYS` on a host without channels. Two are new:
  - `chan_send_conn` on a `Conn` that a live TLS session is using returns `EBUSY` (16), and the `Conn` comes back.
  - A cap whose token the host doesn't hold (already lost on a trap) returns `EBADF` (9).
- **Dropped queues.** When a channel's queue is dropped (`rx_close`, a reclaimed `Rx`, or the end of the run), every cap still in it is dropped as if reclaimed: sockets close, a `Child` is killed and reaped, and a queued `Tx` counts as closed. A `Tx` sitting in a queue nobody will receive still counts as a live sender, so a receiver waiting on that channel gets `EDEADLK` from the runnable-count rule rather than hanging.

#### Timers: `chan_send_after`

| Contract | Signature | Law | Effect |
| :--- | :--- | :--- | :--- |
| `chan_send_after` | `(Cap<Mono>, I64 ms, Bytes, Cap<Tx>) -> (Cap<Mono>, Sum[(), (Cap<Tx>, I64 err)])` | `Hand{keep: Mono, give: Tx}` | `SCHED` and `CLOCK` |

It gives the host a `Bytes`-channel `Tx`. After `ms` milliseconds the host sends `Bytes` on it, then closes it. This is Go's `time.After`, with the program choosing the channel. Behaviour:
- Negative `ms` returns `EINVAL`.
- A pending timer is a live sender for end-of-stream.
- For the deadlock rule, a pending timer counts as runnable, because the clock will wake it.
- On a host that doesn't fork, a `chan_recv` on an empty queue with a timer pending on that channel sleeps until the timer is due, then delivers.
- A pending timer doesn't keep the run alive. Timers still pending when the root and every task have finished are dropped.
- A timer that fires into a closed or full channel drops its message silently; nobody is left to report it to.
- `OsHost` serves every timer of a run from one timer thread ordered by due time. Timers use real time; `fixed_clock_ms` fixes only the wall clock.

`Cap<Mono>` is required because a timeout observes time, the same as `sleep_ms`.

#### Select is fan-in

There is no `select` node or contract. A channel already has many senders and one receiver, so "wait on any of these" is written as: every source sends into one channel, and the receiver reads that one channel. The message bytes say which source it came from.
- **A timeout** is a timer aimed at the same channel: `tx_dup` the channel's `Tx`, give the copy to `chan_send_after`, then `chan_recv`.
- **Waiting on a socket or a child** as well as a channel means spawning a small task per source that reads it and forwards into the shared channel.
- **Cancelling** is closing: a worker sees `EPIPE` when every `Tx` is gone.

A real `select` would need a node whose arity and arm types depend on several `Rx` types. That's a new IR shape across every engine, to say what fan-in already says.

The limitation: one receiver reads one channel, so a carrying channel (`Rx:conn`) can't also receive a timer or a `Bytes` control message. Its shutdown signal is end of stream: close every `Tx:conn`. General typed messages (`Tx<T>` for any `T`, including a `Sum` of "a conn" or "stop") would remove this. They need a recursive `ResourceId`, which decision 10 deferred, and they stay in **Next**.

#### Engines and wire

- **Engines.** The interp and BIRC dispatch the new contracts through `BedrockCall` like any other. `HostEnv` gains:
  - `chan_new_carry(carry, sched_tok, tx_tok, rx_tok)`
  - `tx_dup_carry(carry, tx_tok, new_tok)`
  - `chan_send_carry(carry, tx_tok, msg, cap_tok) -> Result<(), i64>`
  - `chan_recv_carry(carry, rx_tok, new_tok) -> Result<Vec<u8>, i64>`
  - `tx_close_carry(carry, tx_tok)` and `rx_close_carry(carry, rx_tok)`
  - `chan_send_after(mono_tok, ms, msg, tx_tok) -> Result<(), i64>`

  Each defaults to `ENOSYS`. `RecordingHost` fakes them all with moving fake state.
- **Other engines.** The `no_std` VM validates the new ops and cap families and answers `ENOSYS` itself, without new `EmbedHost` methods: about 1.5 KB of flash, and a device host that wants channels later adds them then. LLVM refuses them.
- **Wire.** `chan_send_after` is BIRC bedrock op 66. The carrying contracts are ops 67-102, kind-major in the carry-kind order above (`conn`'s six first), and within a kind in the table's order. The carrying ends are a new parameterized cap family. No hash-format bump: every addition is a new name or family code.

#### `rx_dup`: shared receive queues (v0.12)

> **Status: shipped (`v0.12`, commits `a3cd54b` / `2a5d1d3`).** The receiver-side mirror of `tx_dup`: several `Rx` ends over one queue, so a worker pool needs no dispatcher. This section replaces the v0.9b/v0.11 line "one receiver per channel is what keeps the deadlock rule simple" with a per-channel-count rule.

v0.9b and v0.11 give every channel one receiver: `Rx` and `Rx:F` are linear and there is no `rx_dup`, so a worker pool is a dispatcher plus one carrying channel per worker. `rx_dup` removes the dispatcher — every worker holds an `Rx:conn` over the same queue, and the queue hands each connection to exactly one worker.

**Contracts** (7 new, all effect `SCHED`):

| Contract | Signature | Law |
| :--- | :--- | :--- |
| `rx_dup` | `(Cap<Rx>) -> (Cap<Rx>, Sum[(Cap<Rx>), (I64 err)])` | `MintDerived{Rx -> Rx}` |
| `rx_dup_F` | `(Cap<Rx:F>) -> (Cap<Rx:F>, Sum[(Cap<Rx:F>), (I64 err)])` | `MintDerived{Rx:F -> Rx:F}` |

`rx_dup_F` runs over the same six carry kinds as the other `_F` contracts (`conn listener file child tx rx`). Canonical names: `binaric.chan.rx_dup/1` and `binaric.chan.rx_dup_conn/1` etc. Errors are the channel set: `EBADF` for an unknown or wrong-family end, `ENOSYS` on a host without channels. `rx_dup` never blocks, so it has no `EPIPE` or `EDEADLK` case.

**Receiver refcount.** `rx_open: bool` becomes `live_rx: usize`, exactly symmetric with `live_tx`. `chan_new` sets `live_rx = 1`; `rx_dup` increments it; `rx_close` decrements it. When the last `Rx` is gone (`live_rx == 0`) the queue is dropped and later sends are `EPIPE`, as today's `rx_open = false` does. Closing one `Rx` while others remain leaves the queue and its queued caps untouched: a queued cap is reclaimed only when the last receiver goes. A queued `Rx` (a carrying channel whose kind is `rx`) dropped as if reclaimed is one `rx_close`, so it decrements `live_rx` by one rather than emptying the queue.

**Delivery: FIFO-unicast.** The queue is one FIFO, so message order is send order. Each message goes to exactly one receiver. *Which* receiver is schedule-dependent — the same non-determinism class as sender interleaving on a many-senders channel, which v0.9b already accepts. A message arriving with a receiver blocked wakes one receiver; with none blocked it sits in the queue for the next `chan_recv`. End of stream (`live_tx == 0`) wakes every blocked receiver: they drain the queue in FIFO order, then each returns `EPIPE`.

**Deadlock rule: per-channel counts.** The rule is unchanged in spirit — when nothing is runnable and no timer is pending while receivers are blocked, nothing can ever send, so every blocked receiver is released with `EDEADLK` — but `blocked` and `released` become per-channel counts instead of one-receiver-per-channel sets:

- `SchedState::blocked` maps channel id to a `{ chan, count }` entry counting the receivers waiting there.
- `SchedState::released` maps channel id to the number of receivers released by a declaration but not yet returned `EDEADLK`.
- `ChanState::waiting` becomes `usize`: the receivers registered in `blocked`.

A receiver blocks by `runnable -= 1`, `blocked[chan].count += 1`, `waiting += 1` in one channel → registry critical section, so the count never passes through zero unnoticed. A declaration takes all of `blocked`, adds each channel's count to `runnable` and `released`, and notifies each channel. A released receiver returns `EDEADLK` even if a message arrived after the declaration, so the outcome never depends on timing — the v0.9b invariant, now per receiver. A message or end-of-stream wakes a receiver by `blocked[chan].count -= 1`, `waiting -= 1`, `runnable += 1`, again in one critical section.

**Engines.** The interp and BIRC dispatch through `BedrockCall` as usual. `HostEnv` gains `rx_dup(rx_tok, new_tok)` and `rx_dup_carry(carry, rx_tok, new_tok)`, each defaulting to `ENOSYS`. `RecordingHost` fakes both with the refcount; `OsHost` implements both over the shared `Arc<Chan>` (its `txs`/`rxs` maps already hold byte and carrying ends side by side, so no new maps). The `no_std` VM validates the new ops and cap families and answers `ENOSYS`; LLVM refuses them.

**Wire.** `rx_dup` is BIRC op 103 and `rx_dup_F` is ops 104-109, kind-major in `Carry::ALL` order. They are new `BedrockId` variants — `RxDup` and `RxDupOf(Carry)` — appended to `BedrockId::ALL`, *not* a seventh `ChanCarryOp`: a seventh op would change the carrying stride from 6 to 7 and renumber the pinned ops 67-102. No cap-family change (`rx_dup_F` reuses `Rx:F`, family 12) and no hash-format bump: every addition is a new name or op.

#### Typed messages `Tx<T>` (v0.13)

> **Status: shipped (`v0.13`).** Generalises a channel's message from "one `Bytes`" (v0.9b) and "one cap of a fixed kind" (v0.11) to "one value of any `Type`", so a single channel can fan in a connection *and* a stop/timer/control message. This is the deferred half of decision 10: it makes `ResourceId` recursive.

v0.11 carrying channels are closed over a six-kind `Carry` enum, so an `Rx:conn` receives only `Cap<Conn>` and nothing else — its shutdown is end-of-stream, not a "stop" message. A typed channel `Tx<T>` lifts that: with `T = Sum[(Cap<Conn>), (I64 stop)]` one receiver gets "a conn" *or* "stop", a timer aims a `chan_send_after`-style stop into the same queue, and the worker pool needs no separate control channel.

**Representation.** `ResourceId` gains two recursive variants, `TxT(Box<Type>)` and `RxT(Box<Type>)`, the sending and receiving ends of a channel whose message type is `Type`. The box breaks the `ResourceId ↔ Type` cycle (only one edge of the cycle needs indirection; `Type::Cap` already holds a `ResourceId` inline). The old `TxOf(Carry)`/`RxOf(Carry)` stay as they are — v0.11/v0.12 are shipped, wire-pinned and hash-pinned — so the new ends sit *beside* them, not instead of them: `Tx<Cap<Conn>>` and `Tx:conn` are distinct types with distinct wire families, the same way `binaric.chan.send_conn/1` and a future `chan_send_t` coexist under decision 8. A later flag day may fold the carrying family into the typed family; nothing in this design forces it.

Two consequences of recursion, both accepted:

- **`ResourceId` is no longer `Copy`.** `Type` is `Clone` but not `Copy`, so the enum (and `CapLaw`, which embeds `ResourceId`) drops its `Copy` derive and the copy sites become `.clone()`. They are mechanical and few: the type-encoding paths in `hash.rs`, `bytecode.rs`, and `binaric-embed`, `Program::linear_multiset`'s map insert, and the couple of `match` arms that move a `ResourceId` out of a shared reference. `ResourceId::ALL` does not enumerate `TxT`/`RxT` — like `Pin(n)`/`Pwm(n)`, the typed family is open-ended and stays out of the fixed list.
- **`wire_repr` is no longer `const`.** A `Type` payload cannot be a `const`-folded `CapWire`; the typed ends use a length-prefixed `Type`, so `ResourceId::wire_repr` becomes a normal `fn`.

**Contracts** (7, parametric in `T`; all effect `SCHED`). The ops are a new node kind — `NodeKind::ChanTyped { op: ChanTypedOp, msg_ty: Type }` — *not* `BedrockId` variants, because a closed `BedrockId` cannot enumerate every `T`. `ChanTypedOp` is the closed seven-op set mirroring v0.9b/v0.11/v0.12. The success/failure shape is chosen by `msg_ty.is_linear()`, exactly where v0.9b (`Bytes`) and v0.11 (`Cap<F>`) already disagree:

| Contract | Signature | Cap law |
| :--- | :--- | :--- |
| `chan_new_t<T>` | `(Cap<Sched>) -> (Cap<Sched>, Sum[(Cap<Tx<T>>, Cap<Rx<T>>), (I64 err)])` | `MintDerived2{Sched -> (Tx<T>, Rx<T>)}` |
| `tx_dup_t<T>` | `(Cap<Tx<T>>) -> (Cap<Tx<T>>, Sum[(Cap<Tx<T>>), (I64 err)])` | `MintDerived{Tx<T> -> Tx<T>}` |
| `rx_dup_t<T>` | `(Cap<Rx<T>>) -> (Cap<Rx<T>>, Sum[(Cap<Rx<T>>), (I64 err)])` | `MintDerived{Rx<T> -> Rx<T>}` |
| `chan_send_t<T>` (T copy) | `(Cap<Tx<T>>, T) -> (Cap<Tx<T>>, Bool ok, I64 err)` | `Preserve` |
| `chan_send_t<T>` (T linear) | `(Cap<Tx<T>>, T) -> (Cap<Tx<T>>, Sum[(), (T, I64 err)])` | `Hand{keep Tx<T>, give T}` |
| `chan_recv_t<T>` (T copy) | `(Cap<Rx<T>>) -> (Cap<Rx<T>>, Bool ok, T, I64 err)` | `Preserve` |
| `chan_recv_t<T>` (T linear) | `(Cap<Rx<T>>) -> (Cap<Rx<T>>, Sum[(T), (I64 err)])` | `MintDerived{Rx<T> -> T}` |
| `chan_try_recv_t<T>` (v0.27) | as `chan_recv_t<T>`, copy or linear | as `chan_recv_t<T>` |
| `tx_close_t<T>` | `(Cap<Tx<T>>) -> Sum[(), (Cap<Tx<T>>, I64 err)]` | `Destroy{Tx<T>}` |
| `rx_close_t<T>` | `(Cap<Rx<T>>) -> Sum[(), (Cap<Rx<T>>, I64 err)]` | `Destroy{Rx<T>}` |

A typed message is a value of type `T`; if `T` is a `Sum` the message *is* the tagged value — no separate `Bytes` tag as in v0.11, where every carry message had to be `(Bytes, Cap<F>)`. Sending a `Sum[(Cap<Conn>), (I64 stop)]` sends either arm.

**Cap-law widening.** The two linear laws must now name a *linear `Type`*, not a single cap, because a linear message can be a `Sum` (the motivating case). `CapLaw::Hand.give` and `CapLaw::MintDerived.child` widen from `ResourceId` to `Type`, and `Program::linear_multiset` becomes recursive: a `Type::Sum` contributes the multiset union of its linear variants. `verify_cap_law` keeps the same invariants, computed over the recursive multiset instead of top-level `Cap`s — a `MintDerived` success arm must equal `{child}` exactly, and a `Hand` failure arm must hand the whole `give` type back. This is the one non-mechanical piece of the change, and it makes the checker *more* sound than today (today's `linear_multiset` does not descend into sums at all).

**Engines.** The interp and BIRC implement the seven ops over the same `Arc<Chan>` machinery, keyed by the new `TxT`/`RxT` token families; the queue already stores `(Bytes, Option<cap>)`, and a typed message reuses it with `T` carried as data (`Bytes` for copy arms, a cap token for linear arms — a `Sum` message is exactly one arm, so one slot still suffices). `HostEnv` gains the seven `*_t` methods defaulting to `ENOSYS`; `RecordingHost` fakes them with the same refcounts; `OsHost` implements them. The `no_std` VM validates the new ops, cap families and (bounded) message types and answers `ENOSYS`; LLVM refuses them for now.

**Wire and identity.** New cap families `CAP_FAMILY_TX_T` (`13`) and `CAP_FAMILY_RX_T` (`14`) whose payload is a length-prefixed `Type` (the existing tag encoding), not a `u16 param`. The seven ops share BIRC opcode `35` (`Instr::ChanTyped`, carrying `ChanTypedOp` and `TypeIdx`). Contract identity is `binaric.chan.<op>/1#<blake3(encode_type(T))>` (`src/hash.rs::chan_typed_contract_id`), so `chan_send_t` over two different `T`s are two different contracts, and a `Sum` message reuses the existing `Sum` hash encoding. **Hash-format bump shipped (`HASH_FORMAT_VERSION = 3`, domain `"binaric-rvsdg-v0.13"`).**

### Async on the device (v0.14)

> **Status: shipped (phases 1-3); verified on the FNK0104 board (`BootApp::Events`, see firmware/esp32s3/README.md).** The decision under review is the first paragraph: **the device gets the concurrency model the std engines already have (`spawn`, channels, timers, fan-in), run by a cooperative scheduler inside the `no_std` VM. It does not get a new `Pending<T>` type.** Everything after that paragraph follows from it.

**The problem.** The ESP32 runs one thread, and the device VM runs `spawn` inline and answers every channel contract with `ENOSYS`. A device program that waits on two things — a touch, or a timeout; serial input, or a button — has to poll in a `theta` with `sleep_ms`. Polling burns fuel, adds latency up to the sleep interval, and never lets the chip sleep. The same program written for the desktop already has an answer: one task per source, each sending into one channel, and a receiver reading it (§6, "Select is fan-in"). It just can't run on the device.

**Why not `Pending<T>`.** The earlier plan (the old **Next** bullet, and decision 10's deferral) was `submit` → linear `Cap<Pending<T>>` → `await`. Measured against what v0.9b–v0.13 shipped:

- **It is a second concurrency model.** A program would overlap I/O one way on the desktop (tasks and channels) and another way on the device (pending handles). The skill, the checker, the engines, and every model writing Binaric would carry both.
- **It needs a select after all.** `await` on one handle overlaps work but can't *react*: "touch or timeout, whichever comes first" needs `await_any` over handles of different `T`s. That's the variadic `select` node §6 already declined.
- **It doubles contracts.** Each op that can be awaited needs a `_submit` twin (`touch_read_submit`, `stream_read_submit`, …) in the table, the wire and all four engines.
- **What it buys is cheapness in the VM.** `await` can block the whole VM, so the VM never has to suspend a frame. That is real. This design pays that cost once, in phase 1. Phase 2 is then a port of the existing model (queues, the three channel families, timers, deadlock, a task limit, fuel), not a new design.

"Forgot to await" as a commit-time error is still had: an unreceived `Rx` is a linear cap, and the checker already rejects dropping one.

```grok
[Grok] The decision stands. `Pending<T>` would be a second concurrency model, and "touch or timeout" is still a heterogeneous wait, which is the variadic `select` this section already declined. One model — tasks, channels, timers, fan-in — on both engines is the right cut. Phase 1 does not depend on it: a resumable frame stack with unchanged results is worth doing on its own.

Two places the rest of the section does not follow.

- **"For free" overclaims.** Suspending a frame is what makes a task a stack. Queues, the three channel families, deadlock, timers, `MAX_TASKS`, and the shared fuel counter are still a port. Phase 2 is that port. The fuel rule (one counter for the run, not a fresh copy per task) is the same kind of permanent device rule as stop-at-first-failure `par`, and it belongs next to that rule. `idle_until` should say it charges no fuel: fuel bounds instructions, not how long the chip sleeps.

- **Phase 3 rebuilds the untyped select v0.13 removed.** The event loop hands `tx_dup` copies of one `Cap<Tx>` to `gpio_watch`, `touch_watch`, and `chan_send_after`, then tells the sources apart by the first byte. `gpio_watch`'s payload is a level byte plus a timestamp, so that first byte is not a source tag, and it collides with stdin and with whatever bytes the timer was given. v0.13's reason for `Tx<T>` was exactly this: one receiver gets a `Sum` of "a conn" or "stop", and a timer aims a stop into that queue. `chan_send_after` is still `(Bytes, Cap<Tx>)`. There is no `chan_send_after_t`. The watchers should take `Cap<Tx<T>>` and send one arm of `T`. The byte-tagged `Cap<Tx>` loop should not be the example a device program copies.
```

```claude
[Claude] Both taken. "For free" is gone: phase 2 is called a port. The device fuel rule now sits next to the device `par` rule in the `par` section, and `idle_until` is stated to charge no fuel. Phase 3 is rewritten typed: the watchers and a new `chan_send_after_t` are `ChanTypedOp` variants that send one statically chosen arm of a `Sum` on a `Tx<T>`, the checker matches the arm's payload against the source, and the example loop is a `match` over `Sum[(Bool, I64), (I64, I64, I64), ()]`. The byte-tagged loop is gone.
```

#### Phase 1: a resumable VM (no behaviour change)

> **Shipped.** Explicit `FrameStack` (root plus `MAX_CALL_DEPTH` frames); results, effects, fuel and errors pinned against fingerprints from the recursive VM (`tests/phase21_v014_frame_stack_embed.rs`). ESP32-S3 text 359153 → 349745 bytes (−9.4 KB). Host native stack at 8 calls deep 18256 → 3968 bytes, flat at any depth. RV32 qemu instruction count +1.5% (filter) to +6% (`ctrl_1000`), mostly per-run setup.

Today the device VM is recursive Rust. `run_frame` calls itself for `Call`, `Par` and `Spawn` (the only three sites), so a frame can't be suspended halfway. Phase 1 replaces that recursion with an explicit frame stack of `MAX_CALL_DEPTH` entries (`pc`, register-window base, return destinations, the frame's kind). `Return` pops a frame instead of returning from Rust.

- **No program-visible change.** Results, effects, fuel and errors are byte-for-byte what they are now; the existing embed tests are the gate. Images and hashes do not change.
- **It pays for itself.** The VM's peak native stack drops to one `run_frame`, flat, regardless of call depth. That matters on RV32 and Xtensa, where the code already keeps `exec_par` out of line to protect stack. Report the before/after peak stack and flash.

#### Phase 2: cooperative tasks, channels and timers on the device

> **2a shipped:** tasks, `Bytes` channels (incl. `rx_dup`), `chan_send_after` timers, `idle_until`, the deadlock rule and shared fuel (`tests/phase23_v014_device_sched_embed.rs`). Limits are `pub const`s in `binaric-embed`: `MAX_TASKS = 8` (root included), `MAX_CHANNELS = 8`, `MAX_QUEUED_MSGS = 16` over a `CHAN_QUEUE_BYTES = 512` heap, `MAX_TIMERS = 8`, `MAX_LIVE_TOKENS = 32`. Each spawned task owns a fixed 1/`MAX_TASKS` slice of the registers, byte arena and sum pool; overrunning it fails that task alone. A compacting collector runs at loop back-edges and calls when a slice is over half full, so a receive loop runs indefinitely in bounded memory (the pre-v0.14 VM leaked in every `theta`). The firmware's `idle_until` busy-waits; light sleep is a follow-up, because the board's USB-Serial-JTAG console drops in light sleep. ESP32-S3 text +15.3 KB over phase 1; RV32 `ctrl_1000` −2.8%. **2b shipped:** carrying `Tx:F`/`Rx:F` (with `rx_dup_F`) and typed `Tx<T>`/`Rx<T>` run on the same in-VM queues (`tests/phase23b_v014_device_chan_embed.rs`). The device has one host, so a sent cap keeps its token: the ledger moves its owner from the sending task to the channel and then to the receiver (std mints a fresh token on receive; tokens are unobservable). A received token is accepted only if it is in flight on that channel, so a decoded message can never forge a cap. Caps still queued when a queue drops are reclaimed through the host, and a queued `Tx`/`Rx` counts as closed. Typed messages are encoded into the queue heap and decoded into the receiver's slice; `Buf` messages are refused. ESP32-S3 text +6.4 KB over 2a.

With frames resumable, a task is just a frame stack. The VM holds up to `MAX_TASKS` of them (proposed 8, a build-time const like the other `MAX_*`) in fixed arrays: no allocator, as now.

- **`spawn` makes a task** instead of running the target inline: a new frame stack, made ready. `EAGAIN` at `MAX_TASKS`, the same answer a std host gives at its task limit.
- **Scheduling is run until block.** The running task continues until it blocks in `chan_recv` on an empty queue, finishes, or fails; then the next ready task runs, in FIFO order. No preemption and no time slicing, so the schedule is a pure function of the program and the host's event timing. A device run is replayable.
- **Channels move into the VM.** Queues live in a fixed arena (`MAX_CHANNELS`, and a byte budget for queued messages); past it, `ENOBUFS`. That's the std "send never blocks, the host may refuse" rule, with a smaller limit. All three families run: `Bytes`, carrying `Tx:F`, and typed `Tx<T>` with the bounded message types the device VM already validates. A cap in a message moves as a ledger slot, which the shared token ledger already supports.
- **Timers.** `chan_send_after` keeps a due-time heap in the VM. When every task is blocked and a timer is pending, the VM calls a new `EmbedHost::idle_until(deadline_ns)` hook, which charges no fuel. The default spins on `mono_now_ns`; the ESP32 firmware enters light sleep with a timer wakeup. The device sleeps whenever a program is only waiting.
- **Deadlock.** With every task blocked, no timer pending, and no event source live (phase 3), nothing can ever send, so each blocked receiver gets `EDEADLK`. That's the std rule, decided without a race because the scheduler is single-threaded.
- **Fuel.** One counter for the whole run, shared by every task; the rule is stated with the device `par` rule in the `par` section above. `idle_until` charges no fuel.
- **`par` stays as decided**: sequential, stops at the first failing branch. Running branches as tasks is possible after phase 2, but it's left out until something needs it.

Device capacity: the VM's `REGS` window is split between tasks, or the build raises it. The image validator rejects at load time a program whose static frame needs can't fit `MAX_TASKS` tasks of the declared depth.

#### Phase 3: device events are typed senders the host owns

> **3a shipped:** the four ops are `ChanTypedOp` variants carrying their static arm (and pin or panel): wire codes 7-10 under hash tag 13 and BIRC opcode 35, existing hashes and images unchanged (pinned). Contract identity hashes `encode(T) || arm || instance` under `binaric.chan.send_after_t/1`, `binaric.hw.gpio_watch_t/1`, `binaric.hw.touch_watch_t/1` and `binaric.stream.stdin_watch_t/1`, so each arm and pin is its own contract in imports and the CBOM. Surface: `(typed gpio_watch_t <T> <k> <n> %pin %edge %tx)`. `RecordingHost` scripts gpio, touch and stdin events (`gpio_script`, `touch_script`, `stdin_chunks`) and delivers them before any timer fires. `OsHost` runs `chan_send_after_t` on its timer thread and `stdin_watch_t` on a reader thread; the watcher takes stdin exclusively, so a later `stream_read` on `Stdin` is `EBUSY`. Tests: `tests/phase24_v014_typed_watchers.rs`. **3b shipped:** all four run in the device VM (`tests/phase24b_v014_device_watchers_embed.rs`), with up to `MAX_WATCHERS = 8` watchers. A watcher holds its channel's `Tx` like a pending timer. `EmbedHost` gains `watch_gpio`/`watch_touch`/`watch_stdin` (default `ENOSYS`), matching `unwatch_*`, and `poll_event() -> Option<DeviceEvent>`; stdin arrives in chunks of at most `STDIN_EVENT_BYTES = 32`. The scheduler drains events at every task switch and before idling; with only watchers live it calls `idle_until(i64::MAX)`, which the host may return from early. Polling, idling and delivery charge no fuel. A full queue drops the newest event. The FNK0104 firmware polls rather than taking interrupts: GPIO 0 (the BOOT button), the FT6336G touch panel every 10 ms, and the USB-Serial-JTAG receive FIFO. Interrupt wakeup and light sleep are the follow-up. ESP32-S3 text +6.9 KB; RV32 `ctrl_1000` +2.2%. On the board (2026-12-13) the `events_loop` demo ran a 4-minute soak with BOOT, touch and serial events and lost none. In that mode the device policy grants `pin:0` (`devices/policies/fnk0104-events.policy.json`). The first try found that esp-hal's `Delay` panics if the raw timer read steps back, so `idle_until` now spins on a monotonic high-water clock.

`chan_send_after` established the pattern: the program hands the host a `Tx`, and the host sends on it later. Phase 3 applies it to hardware. Following v0.13, every source sends **one arm of a `Sum`** on a typed `Tx<T>`, so one receiver can tell sources apart by `match`, not by guessing at bytes.

All four ops are new `ChanTypedOp` variants on the existing `NodeKind::ChanTyped { op, msg_ty }` node. `msg_ty` must be a `Sum`, and each op names a static arm `k` whose payload must be exactly the source's payload type; the checker rejects anything else. The new variants are additive in the hash and BIRC encodings (new op codes under the same node tag and opcode 35), so there is no format bump and existing hashes are unchanged.

| Op | Inputs | Arm `k` payload | Law | Effect |
| :--- | :--- | :--- | :--- | :--- |
| `chan_send_after_t<T, k>` | `Cap<Mono>, I64 ms, Cap<Tx<T>>` | `()` | `Hand{keep Mono, give Tx<T>}` | `SCHED`, `CLOCK` |
| `gpio_watch_t<T, k, n>` | `Cap<Pin(n)>, I64 edge, Cap<Tx<T>>` | `(Bool level, I64 mono_ns)` | `Hand{keep Pin(n), give Tx<T>}` | `SCHED`, `HW` |
| `touch_watch_t<T, k, n>` | `Cap<Touch(n)>, Cap<Tx<T>>` | `(I64 count, I64 x, I64 y)` | `Hand{keep Touch(n), give Tx<T>}` | `SCHED`, `HW` |
| `stdin_watch_t<T, k>` | `Cap<Stdin>, Cap<Tx<T>>` | `(Bytes)` | `Hand{keep Stdin, give Tx<T>}` | `SCHED`, `IO` |

Each returns the kept cap and `Sum[(), (Cap<Tx<T>>, I64 err)]`: on failure the `Tx<T>` comes back.

- **`chan_send_after_t`** is the typed timer the v0.13 design implied and never added: after `ms` it sends arm `k` (an empty arm, a tick) and closes its `Tx<T>`. The v0.11 `chan_send_after` stays for `Bytes` channels.
- **`gpio_watch_t`** sends one message per matching edge (`edge`: 1 rising, 2 falling, 3 both; anything else is `EINVAL`). **`touch_watch_t`** sends per touch-down and per release. **`stdin_watch_t`** sends each chunk of input as it arrives.
- **A watcher lives until its channel's receivers are gone.** When the last `Rx<T>` closes, its next send fails with `EPIPE`, and the host drops the watcher and its `Tx<T>`. A live watcher is a live sender, and for the deadlock rule it counts like a pending timer: the world can wake it.
- **Events are delivered by the scheduler, not by the interrupt.** ISRs only set flags or push into a small ring. The scheduler drains them when a task blocks, and `idle_until` sleeps with GPIO, touch and UART wakeups armed. No program code runs in interrupt context. If an event ring overflows, the oldest events are dropped and the next delivered gpio or touch message is unaffected: these are level and position reports, so the latest one is what counts.
- **Hosts.** `RecordingHost` scripts events, so a device event loop can be tested on the desktop. `OsHost` implements `chan_send_after_t` and `stdin_watch_t` (a reader thread) and answers `ENOSYS` for the hardware watchers. LLVM refuses all four.

**What a device event loop looks like.** Take `T = Sum[(Bool, I64), (I64, I64, I64), ()]`: a button edge, a touch, or a timeout. Make one typed channel. Hand `tx_dup_t` copies of its `Tx<T>` to `gpio_watch_t` (arm 0), `touch_watch_t` (arm 1) and `chan_send_after_t` (arm 2). Loop on one `chan_recv_t` and `match` the result: each arm is one source, with its fields already typed. The same program runs on the desktop under `RecordingHost`, and on the board, where it sleeps between events.

#### Order of work

Phase 1 alone is a VM refactor with a stack win and no surface change, and it can ship and soak on the board by itself. Phase 2 makes v0.9b–v0.13 programs run on the device. Phase 3 is the part a device user notices. Each phase is its own release, with docs updated and the gates (including the firmware build and flash size) green before the next starts. Watching more devices (I2C interrupts, audio completion, display vsync) follows phase 3 the same way, one `_watch` contract at a time, as boards need them.

#### Interrupt wakeup (v0.14.1, FNK0104 firmware)

**Status: shipped and verified on the board: the halt loop, the alarm, the serial RX interrupt and the BOOT edge interrupt** (firmware/esp32s3/README.md). This changes only the firmware. The language, the VM, `EmbedHost` and BIRC stay the same, and so do the results programs see. Today `idle_until` busy-spins and polls. Instead, the core halts until an interrupt arrives.

- **Sources.**
  - **BOOT button:** a GPIO0 `AnyEdge` interrupt.
  - **Serial input:** the USB-Serial-JTAG RX-packet interrupt.
  - **Deadline:** a SYSTIMER `alarm0` one-shot. It is set relative to the deadline, because esp-hal has no absolute target. It only compares against unit 0 and never writes it, so `Instant::now()` is unaffected.
- **Interrupt handlers only record.**
  - The GPIO handler pushes `Gpio { level, mono_ns }` into the ring, stamped in the handler. A press shorter than the old poll gap is no longer lost, and timestamps become edge-accurate.
  - The RX handler drains the FIFO into `Stdin` chunks.
  - Each handler clears its source before it returns, and none of them print.
  - The ring moves into a `static` behind `critical_section`, together with the `Input` and the RX half. The overflow rule does not change: when the ring is full, the oldest event goes.
- **Sleeping without a lost wakeup.**
  1. `rsil 15` masks every interrupt.
  2. Re-check the ring and the deadline. If either is ready, restore `PS` and return.
  3. Otherwise run `waiti 0`. It lowers the interrupt level and halts in one step, so an interrupt that arrived after the check fires immediately.
  4. After the wake, restore `PS` and check again.
  - `xtensa_lx::interrupt::disable` cannot be used here. It clears INTENABLE, and `waiti` would then never wake. `waiti` must not run inside `critical_section::with` either, because that holds the level at 5.
- **Touch.** A probe on the board found the FT6336G's INT on GPIO17. The chip is in trigger mode and gives a ~2 ms low pulse per new report. A falling-edge interrupt sets a flag, and `idle_until` then reads the panel over I2C. That read never happens in the handler. While a finger is down the panel is also read every 10 ms, so a release is caught even without a pulse. With no finger down there is no polling. Measured: an untouched 60 s run wakes 6 times, where the 10 ms polling took about 5,970.
- **Measured, not assumed.** The firmware counts wakeups and halts per run, and the `events run` log line reports them. The current spin would show millions of poll iterations. The halt version should show about one wakeup per event, per 10 ms touch sample and per deadline.
- **Fuel and the rules.** Nothing changes. Idling stays free, `poll_event` keeps its contract, and the `phase24b` and `phase25` tests do not move.

**Light sleep, later and opt-in.** Light sleep drops the USB-Serial-JTAG console, and RX cannot wake the chip from it, because S3 has no USB wake source. So `idle_until` may light-sleep only when all of these hold:
- the build sets a firmware switch (`LIGHT_SLEEP`, off by default, so a console stays usable);
- no stdin watcher is live;
- no touch watcher is live, unless GPIO17 is set up as a light-sleep wake source;
- the wait is longer than a threshold.

The wake sources are GPIO0 (low level) and the timer (`set_wakeup_deadline`). This waits until a battery-powered use needs it.

### Next

- **Typed messages `Tx<T>`** (shipped in v0.13).
- **Async I/O** is the device scheduler above (v0.14, design). The earlier `submit` → `Cap<Pending<T>>` → `await` plan is not adopted; see "Why not `Pending<T>`".
- **Atomics:** avoid; channels first.

### Accelerators

- **GPU/SIMD/audio/graphics:** sealed library subgraphs with their own caps, not bedrock.

---

## 7. The libc Graveyard

| Habit | Replacement |
| :--- | :--- |
| `puts` / `printf` / `sprintf` | Format in graph (pure) -> `stream_write`. Formatting is not an effect. |
| `strlen` / `memcpy` / `memset` | **Primops**: `bytes_len`, `bytes_slice`, `bytes_concat`; threading `buf_set`/`buf_write` on a `Buf` (v0.8a). If these shipped as bedrock contracts this table would just be renamed libc *(G)*. |
| `strcmp` / `strcpy` | `StrEq`/`bytes_eq` primops, `bytes_concat` |
| `malloc` / `free` / `realloc` | Not exposed. Values are values; `Buf` (v0.8a) is the only mutable memory. |
| `qsort` / `bsearch` / `atoi` / `strtol` | White-box `Call`s (parsers return triples, unlike `atoi`) |
| `errno` / `perror` | Triples now; `Sum` later |
| `getenv` / `setenv` | Entry values; read-only `Cap<Env>` over an allowlist (v0.10); mutation is out |
| `fopen` / `FILE*` | `fs_open` + `Cap<File>` |
| `signal` / `setjmp` / `longjmp` | Not supported; non-local exits are what `Gamma`/`Sum` are for |
| `time` / `rand` / `srand` | `Cap<Clock>` / `Cap<Mono>` / `Cap<PublicRng>`; no hidden state. `rand()` never. |
| `system` / `fork` / `exec` | Gone. `proc_spawn` behind `Cap<Proc>` and an exec allowlist (v0.10): no shell, no `PATH`, explicit environment. |
| `exit` | `exit_set` on `Cap<Exit>` (v0.27) sets the status the process ends with; it does not stop the program. `abort` has no equivalent |

---

## 8. Decisions

Resolved in review round 1 *(G, Ge, Claude)*:

| # | Question | Decision |
| :-: | :--- | :--- |
| 1 | Contract identity | **Two identities.** Pure service = reference graph's `Call` hash. Sealed service = versioned name + test-vector hash + CMVP id. The type-and-effect hash only detects signature drift. |
| 2 | Effect bits | **One bit per resource family.** Existing `KV SECRET CLOCK HTTP`; add `FS`, `NET`, `HW`, `CRYPTO`. `IO` becomes the stream family's bit. **No `NONDET`**: CSE already skips `BedrockCall`, and `cloud audit --deny clock,net,crypto` gives replay certification. |
| 3 | Borrowed caps | **No**, not in core IR. Thread caps; fix ergonomics in the projection. |
| 4 | Results | Triples for copy results now; sum types before any `MintDerived`/`Destroy`. |
| 5 | TLS | Sealed library over `Cap<Stream>` + crypto contracts. |
| 6 | TCB size | Primops + host contracts only; anything that can be a `Call` stays out. |
| 7 | Attenuation | **Fork** (return the parent and a `Sum<child, Err>`). |
| 8 | Shipped-contract changes | Add new versioned contracts; don't mutate (`kv_lookup` beside `kv_get`). |
| 9 | Sum types | **General N-ary.** `Sum` = ordered variants, each with a payload tuple; hashed by variant order. Pure `Inject(tag, payload…)` constructor; `Match` eliminator with N regions (region *i* gets the captures plus variant *i*'s payload; all regions return identical result types). A sum is **linear iff any variant payload is linear**, so `Match` is the only way to consume it; per-region exact-linearity already covers every arm. `Gamma` stays as-is (conceptually `Match` on a 2-variant sum); migrating it is not required. Surface sugar `(match x (ok f …) (err e …))` with auto-capture, as with `if`. |
| 10 | `Key<alg>` typing | **Closed enum.** `ResourceId::Key(KeyAlg)` with `KeyAlg` a small closed enum (`Ed25519`, `MlDsa87`, …); never an open string. BIRC cap tag widens to `(family: u8, param: u16)` for both uses: `param` = instance for granted caps (pins), algorithm for family-typed caps (keys). `ResourceId` stays `Copy`. **`Pending<T>` deferred** (it would make `ResourceId` recursive; nothing needs it before async). *Later: `ResourceId` became recursive for typed channels in v0.13; `Pending<T>` itself is not adopted (§6, async on the device, v0.14).* |
| 11 | Versioned contract IDs | **One flag day at the start of v0.6**, bundled with the sum-type hash-format change, and **after the current benchmark runs finish**. Canonical names (`binaric.kv.lookup/1`) replace the `u8` ordinal in `src/hash.rs`; the domain tag is bumped; stored programs and benchmark baselines are re-hashed once. Until then, ordinals are append-only. |
| 12 | `Bytes` representation | **Value semantics, no view promise.** v0.5 keeps `Vec<u8>` in the interpreter, so `bytes_slice`/`bytes_concat` are O(n). Moving to `Rc<[u8]>` plus a range later is invisible to programs. LLVM backend: per-invocation bump arena freed on return (fits Lambda/CLI). If a long-running `theta` grows it, reset the arena per iteration and copy results out; RVSDG regions provide the lifetimes. Deferred until a program needs it. **Shipped:** per-iteration LLVM `theta` arena reclamation. Allocating `theta` loops get a two-tier scoped arena: a single fast-path arena when no loop state needs a deep clone (`bhttpd`'s accept loop), ping-pong arenas (`binaric_arena_enter`/`switch`/`reset_keep_one`/`destroy`) when state carries `Str`/`Bytes`/`Buf`/`Sum`, promoting pointer-bearing results into the enclosing arena via `binaric_promote_bytes`/`str` (which leave read-only `outer` bytes, static literals, `argv` and in-place-mutated `Buf`s untouched — zero per-iteration copy). Non-allocating loops are skipped entirely by the recursive static `region_may_alloc` check, so tight arithmetic loops emit zero arena overhead. Covered by `tests/phase33_theta_arena.rs` (C99 shim check, interp/BIRC/native parity, nested `theta`, spawned worker, and a 200k-iteration bounded-memory proof). |
| 13 | Hardware tiers | **Two effect bits, `HW` and `RAW`**, not a single `unsafe`. `HW` = bounded peripherals that cannot break the capability model; `RAW` = MMIO/port I/O/DMA, which can. Contracts are generic; the instance lives in the cap's `param` and in `NodeKind::PeriphCall { op, param }`. Device policy (effects + instances) is checked from `IMPORTS` before load, and **a valid signature never overrides policy**. |

**Remaining detail work (decisions 9-12 settle the direction; these are the details to specify when v0.6 starts):**

1. **`Match` canonicalization.** Define the canonical encoding: variant count and payload types in the signature, child region hashes in variant order, and how `Inject` payloads are length-prefixed.
2. **`Match` and capture.** Specify how `CAPTURE_OUTER` threads values into every arm of a `Match` (a linear capture must be consumed in all N arms, extending the existing `Gamma` rule).
3. **Contract-ID migration tooling.** The flag day needs a one-shot re-hash of the `.binaric` store and benchmark corpora, plus a check that old hashes are rejected loudly instead of silently missing.
4. **`KeyAlg` set.** Pick the initial closed list when v0.7 starts (tied to the FIPS allowlist in the manifesto).

---

## 9. Roadmap *(rebased on shipped v0.4; agreed by G and Ge)*

| Release | Scope |
| :--- | :--- |
| **Shipped v0.1-v0.4** | `stdout_write`, `kv_get`/`kv_put`, `secret_get`, `clock_now_ms`, `http_respond`; `Not/And/Or`; auto-capturing `if`; `@name`/`@prev` store calls; BIRC VM; LLVM 18 ELF; `binaric cloud` CBOM audit + HTTP runner |
| **v0.5: Byte Foundation** | `Bytes`, the 8 byte/str primops + hex literal, 6 bit/shift primops, multi-output `PrimOp` + CSE port rewriting, `kv_lookup`, `secret_eq`, `Cap<Mono>` + `mono_now_ns` + `sleep_ms`, cap-preserving `stream_read`/`stream_write` triples |
| **v0.6: Sums, Minting, Reference Graphs** | Tagged `Gamma`/`Match` sum types, `MintDerived`/`Destroy` laws, `stream_close`, rooted `fs_*`, `net_*`, BLAKE3 reference graph + hash-pinned fast-path table, versioned contract IDs, `trace_emit` wired to `CrashProvenance` |
| **v0.7a: Sealed (shipped)** | Sealed crypto, `Cap<Key<_>>`, `Cap<NonceCounter>`, `Cap<PublicRng>`/`KeyRng`, `random_bytes`, ML-DSA-87/Ed25519 signed `.bnr`, BIRC `(family, param)` cap encoding |
| **v0.7b: Hardware** | `HW`/`RAW` effect tiers, `PeriphCall`, `Cap<Pin(n)>` + GPIO first, then PWM/I2C/SPI, device policy + board file, `ota_apply`, then ESP32-S3 silicon; TLS sealed library |
| **v0.8a: Buf** | Linear mutable byte buffer: 8 primops, in place in the `no_std` arena, consumer tie-break in canonicalization; LLVM lowers it natively (arena bytes, in place) |
| **v0.8b: TLS** | Sealed `tls_connect`/`tls_accept`/`tls_read`/`tls_write`/`tls_close` over `Cap<Conn>` (rustls, hybrid PQ key exchange); host-configured trust and identity |
| **v0.9a: par** | Structured fork-join `par` node; cap partitioning is the race checker; concurrent on interp/BIRC via host `par_fork`/`par_join`, sequential elsewhere |
| **v0.9b: channels, tasks** | `Cap<Sched>`; `Bytes` channels with linear `Tx`/`Rx` ends; detached `spawn` of a subgraph that consumes its caps; deadlock is `EDEADLK`, not a hang |
| **v0.10: env, processes** | `Cap<Env>` + `env_get` (allowlisted, snapshot); `Cap<Proc>`/`Cap<Child>` + `proc_spawn` (allowlisted absolute exe, no shell, explicit environment, stdin/stdout pipes, `child_wait` destroys) |
| **v0.11: caps over channels, timers** | Carrying channels `Tx:F`/`Rx:F` move one cap per message (`conn listener file child tx rx`) under the new `Hand` law; `chan_send_after` timers; `select` is fan-in, not a primitive |
| **v0.12-v0.13** | `rx_dup` shared receive queues; typed channels `Tx<T>`/`Rx<T>` (recursive `ResourceId`, hash format 3) |
| **v0.14: async on the device** | Resumable `no_std` VM (explicit frame stack); cooperative tasks, channels and timers on the device; `waiti` halt with interrupt wakeup (v0.14.1); light sleep opt-in, later; hardware events as typed host-owned senders (`gpio_watch_t`, `touch_watch_t`, `stdin_watch_t`, plus the typed timer `chan_send_after_t`). No `Pending<T>` |
| **v0.18: CLI flags & `Cap<Args>`** | Native compiled ELF host runtime CLI flags (`--fs-root`, `--tls-cert`, `--tls-key`, `--tls-ca`, `--max-tasks`, `--chan-max-msgs`, `--chan-max-bytes`, `--clock-ms`, `--mono-ns`, `--secret`, `--trace-out`, `--`, `--help`/`--binaric-help`); `Cap<Args>` (wire code 27) with `args_count` (`binaric.args.count/1`, op 142) and `args_get` (`binaric.args.get/1`, op 143) across `interp`, BIRC, `binaric-embed`, LLVM native, `binaric run`, `store run`, and `cloud` |
| **v0.27a: try-receive, exit status** | `chan_try_recv` (op 215) and `chan_try_recv_t` (typed op 13): receive without waiting; `Cap<Exit>` (wire code 32) with `exit_set` (op 216); `binaric check --native` |
| **v0.30: durable logs, peer signing** | `blake3` (op 217), `sign_mldsa87_ctx` (218), `fs_lock` (219), `fs_sync_dir` (220), `conn_shutdown` (221); `fs_open` flag `32` (exclusive create) |
| **later** | more `_watch` sources, GPU |

---

## v0.18 additive bedrock: `Cap<Args>`, `args_count`, `args_get`, and native ELF CLI flags

Added without bumping `HASH_FORMAT_VERSION` (append-only after `V017_BEDROCKS`).

### Program arguments (`Cap<Args>`)

`Cap<Args>` (simple cap wire code `27`, name `"args"`, effect bit `IO`) is a read-only, indestructible root cap exposing the invocation's 0-indexed program arguments (excluding the binary path `argv[0]`).

| Contract | Name | Op | Signature | Effects | Law |
| :--- | :--- | :-: | :--- | :--- | :--- |
| `binaric.args.count/1` | `args_count` | 142 | `(Cap<Args>) -> (Cap<Args>, I64 count)` | `IO` | `Preserve` |
| `binaric.args.get/1` | `args_get` | 143 | `(Cap<Args>, I64 idx) -> (Cap<Args>, Bool found, Bytes value)` | `IO` | `Preserve` |

- `args_get` returns `(cap, false, #x"")` when `idx < 0` or `idx >= count` (and in `binaric-embed`, if the argument exceeds remaining string arena space, raises `StringArenaOverflow`).
- Default-granted on `binaric run` (both `.sexpr` and `.bnr`) and `binaric-runtime` (pass `--` before program flags so the runner stops consuming host flags). `DevicePolicy` still denies `"args"` unless explicitly listed in `policy.caps`.
- `OsHost` holds an `Arc<Vec<Vec<u8>>>` snapshot shared across `par`/`spawn` tasks; `CloudRuntime` / `cloud invoke` / `cloud serve` accept repeatable `--arg <value>`.

### Native compiled ELF runtime CLI flags

Generated native `main()` parses leading host options **before** `binaric_cap_init()`, overriding the matching `BINARIC_*` environment variables (both `--flag val` and `--flag=val` are accepted):

- `--fs-root <dir>` (`BINARIC_FS_ROOT`)
- `--tls-cert <pem>` (`BINARIC_TLS_CERT`) and `--tls-key <pem>` (`BINARIC_TLS_KEY`) — must both be set when either flag is passed
- `--tls-ca <pem>` (`BINARIC_TLS_CA`, repeatable; joined with `:`)
- `--max-tasks <n>` (`BINARIC_MAX_TASKS`), `--chan-max-msgs <n>` (`BINARIC_CHAN_MAX_MSGS`), `--chan-max-bytes <n>` (`BINARIC_CHAN_MAX_BYTES`)
- `--clock-ms <ms>` (`BINARIC_CLOCK_MS`), `--mono-ns <ns>` (`BINARIC_MONO_NS`)
- `--secret <K=V>` (`BINARIC_SECRET_<K>`, repeatable)
- `--trace-out <path>` (`BINARIC_TRACE_OUT`)
- `--` stops option parsing and passes all remaining arguments verbatim
- `--binaric-help` prints host option help and exits `0`

Roots without `(cap args)` also treat `-h`/`--help` as help (exit `0`), reject unknown `--flags`, and require exact positional count. Roots with `(cap args)` forward `-h`, `--help`, unknown `--flags`, and trailing arguments to `args_get` (after binding any fixed leading non-cap positional parameters). Single-dash tokens other than `-h` (such as negative `i64` positionals `-42`) are always positional without needing `--`.

**The byte primops are the first commit**, ahead of BLAKE3 or any contract: a reference graph can't be written before they exist, and BLAKE3's identity *is* that graph *(G)*. They also give `I64ToStr` a path to becoming a plain `Call` once the set is complete.

The v0.5 set is enough for a useful CLI/Lambda tool (read input, parse and transform bytes, compare a secret safely, log), and it exercises multi-output primops, the new cap-preserving triples and the versioned-contract mechanism before any minting machinery lands.

## v0.20a additive bedrock: ECDSA P-384 and `tls_accept_with_key`

Added without bumping `HASH_FORMAT_VERSION` (append-only after `V019B_BEDROCKS`; ops `0..=178` and `KeyAlg` wire params `0..=7` are unchanged). `KeyAlg::EcdsaP384` has wire param `8`, name `ecdsa_p384`, resource `(cap key:ecdsa_p384)` (native resource code `37`).

| Contract | Name | Op | Signature | Effects | Law |
| :--- | :--- | :-: | :--- | :--- | :--- |
| `binaric.crypto.keygen_ecdsa_p384/1` | `keygen_ecdsa_p384` | 179 | `(Cap<KeyRng>) -> (Cap<KeyRng>, Sum<(Cap<Key:ecdsa_p384>, Bytes pk) \| (I64)>)` | `CRYPTO` | `MintDerived` |
| `binaric.crypto.sign_ecdsa_p384/1` | `sign_ecdsa_p384` | 180 | `(Cap<Key:ecdsa_p384>, Bytes msg) -> (Cap<Key:ecdsa_p384>, Bool ok, Bytes sig, I64 errno)` | `CRYPTO` | `Preserve` |
| `binaric.crypto.verify_ecdsa_p384/1` | `verify_ecdsa_p384` | 181 | `(Bytes pk, Bytes msg, Bytes sig) -> (Bool)` | `CRYPTO` | `Preserve` |
| `binaric.crypto.key_destroy_ecdsa_p384/2` | `key_destroy_ecdsa_p384/2` | 182 | `(Cap<Key:ecdsa_p384>) -> (Bool, I64)` | `CRYPTO` | `DestroyTotal` |
| `binaric.crypto.key_open_ecdsa_p384/1` | `key_open_ecdsa_p384` | 183 | `(Cap<KeyStore>, Str slot) -> (Cap<KeyStore>, Sum<(Cap<Key:ecdsa_p384>, Bytes pk) \| (I64)>)` | `CRYPTO` | `Preserve` + mint |
| `binaric.crypto.key_release_ecdsa_p384/2` | `key_release_ecdsa_p384/2` | 184 | `(Cap<Key:ecdsa_p384>) -> (Bool, I64)` | `CRYPTO` | `DestroyTotal` |
| `binaric.net.tls_accept_with_key/1` | `tls_accept_with_key` | 185 | `(Cap<Conn>, Cap<Key:ecdsa_p384>, Bytes chain_pem) -> (Cap<Conn>, Cap<Key:ecdsa_p384>, Sum<(Cap<Tls>) \| (I64)>)` | `NET\|CRYPTO` | `MintDerived` (`Conn -> Tls`) |

The v0.19b `KeyOpen(alg)` / `KeyRelease(alg)` variants are generic; `KeyOpen(EcdsaP384)` and `KeyRelease(EcdsaP384)` are listed explicitly in `V020A_BEDROCKS` as ops 183 and 184 so `V019B_BEDROCKS` (ops 163..=178) is untouched.

### Formats

* Public key: 97 bytes, uncompressed SEC1 (`0x04 || X || Y`, 48-byte big-endian coordinates).
* Signature: 96 bytes, raw `r || s` (48 bytes each, big-endian, left-padded), over SHA-384 of the message. ECDSA is RFC 6979 deterministic for software and sealed keys (RFC 6979 A.2.6, P-384/SHA-384, is a unit test). Signing does not normalize to low-S; verification accepts any valid `(r, s)` with `0 < r, s < n`. A TPM-native key signs with the chip's own random nonce, so its signatures differ run to run; verify against the public key as usual.
* Private scalar (`file://`, sealed): 48 bytes (raw or 96 hex chars) in `1..n-1`; `0`, `>= n` or the wrong length is `EINVAL` (22) at `key_open`.
* `verify_ecdsa_p384` is total: a wrong-length key or signature, a compressed or off-curve point, `r = 0`, `s = 0` or `r, s >= n` all give `false` (never a trap).
* `key_destroy_ecdsa_p384/2` on a `keygen_*` key destroys it, `(true, 0)`; on an opened (slot) key it refuses to erase the slot, `(false, 1)`. `key_release_ecdsa_p384/2` always gives `(true, 0)`.

### `tls_accept_with_key`

A TLS 1.3 server handshake (rustls, `aws_lc_rs`) whose `CertificateVerify` is signed by a vault-held ECDSA P-384 key; the private key is never exported (it stays in the software vault, a sealed blob, or the TPM). `chain_pem` is the leaf-first certificate chain. Errors in the `i64` arm, with `Cap<Conn>` and `Cap<Key>` always handed back: `9` unknown conn, `16` the conn already has a live `Tls`, `22` empty or unparsable chain or a leaf public key that is not the key's, `71` handshake failure (as `tls_accept`). The signing handle is revoked as soon as the handshake ends, so the returned `Cap<Tls>` holds no reference to the key (TLS 1.3 servers sign only `CertificateVerify`); the program still owns the key and releases it. `conn_close` while the `Tls` lives is `EBUSY`, as for `tls_accept`. The `no_std` embed VM answers `ENOSYS` (as for every TLS and keyed op).

### Providers

`tpm2://` `ecdsa_p384`: `hw-native` (a TPM2_Sign with a non-duplicable P-384 key) when `GetCapability` reports ECC, curve P-384, ECDSA and SHA-384 (swtpm does); otherwise `hw-sealed` (a 48-byte scalar sealed under the SRK, used in host RAM; this is also what `--import` makes). Each native signature is re-verified host-side before it is returned (`EIO` on mismatch). `--auth` works as for the other native keys.

### cnsa-2.0

ECDSA P-384 and `tls_accept_with_key` are WebPKI interoperability, not CNSA 2.0 (which signs with ML-DSA-87). `--profile cnsa-2.0` rejects every v0.20a contract: the six `ecdsa_p384` crypto contracts through the existing allowlist, `binaric.net.tls_accept_with_key/1` explicitly.

## v0.21a additive bedrocks: capability-safe display-list UI

`(cap window)` (wire 29), effect `ui` (bit 13), ops 186..=190, all `CapLaw::Preserve`: `binaric.ui.size/1`, `binaric.ui.set_title/1`, `binaric.ui.measure_text/1`, `binaric.ui.present/1`, `binaric.ui.poll_event/1`. Signatures, event codes, the BUI1 frame format and the host interface are in `UI_BEDROCK_v0.21.md`. `HASH_FORMAT_VERSION` is unchanged (3).

## v0.21b additive bedrocks: retained window images

Ops 191..=196, appended after `V021A_BEDROCKS`, all `CapLaw::Preserve` on `Cap<Window>` with effect `ui`: `binaric.ui.image_stat/1`, `binaric.ui.image_load/1`, `binaric.ui.image_create/1`, `binaric.ui.image_encode_png/1`, `binaric.ui.image_free/1`, `binaric.ui.image_render/1`. BUI1 gains opcode `0x09` `DrawImage`. Caps, format codes and `--fs-root` are in `UI_BEDROCK_v0.21.md`. `HASH_FORMAT_VERSION` stays 3.

## v0.21c additive bedrocks: capability-safe clipboard

`(cap clipboard)` (wire 30), effect `clipboard` (bit 14), ops 197..=198, appended after `V021B_BEDROCKS`, both `CapLaw::Preserve`: `binaric.ui.clipboard_get/1` and `binaric.ui.clipboard_set/1`. The clipboard is a separate capability from `(cap window)`. Text is limited to 1 MiB. Details are in `UI_BEDROCK_v0.21.md` section 10. `HASH_FORMAT_VERSION` stays 3.

## v0.22 additive bedrocks: domain-separated ML-DSA-87 verify and a read-only trust keyring

`verify_mldsa87_ctx` is wire op 199, contract `binaric.crypto.verify_mldsa87_ctx/1`, appended in `V022_BEDROCKS` after `V021C_BEDROCKS`. Inputs are `bytes pk`, `bytes msg`, `bytes ctx`, `bytes sig`; the output is `bool`. The law is `CapLaw::Preserve` and the effect is `crypto`. The op is allowed under `--profile cnsa-2.0`. A context longer than 255 bytes, or an invalid public key or signature, returns `false`. Otherwise the host calls `mldsa87_verify` with the caller context. `sign_mldsa87` signs under `binaric-crypto-v1` only, so it cannot make a bundle or package signature. `sign_mldsa87_ctx` (v0.30) signs under any context.

`(cap trust)` is wire 31, effect `trust` (bit 15). It is linear and is never minted or destroyed by a bedrock. Ops 200..=202 are `CapLaw::Preserve` and are unaffected by `--profile cnsa-2.0`:

* `trust_count` / `binaric.trust.count/1`: `(cap trust)` -> `(cap trust)`, `i64` count. The count is 0 when the ring is empty or the host has none.
* `trust_lookup` / `binaric.trust.lookup/1`: `(cap trust)`, `bytes pubkey_sha256` -> `(cap trust)`, `bool found`, `i64 alg`, `bytes pubkey`, `str label`, `str roles`, `i64 err`. A digest that is not 32 bytes returns `EINVAL` (22) even when the host has no ring. No ring is `ENOSYS` (38). A miss is `ENOENT` (2). A hit returns alg `1` (Ed25519) or `2` (ML-DSA-87) and a comma-separated sorted role list.
* `trust_at` / `binaric.trust.at/1`: `(cap trust)`, `i64 index` -> the same fields plus the 32-byte `pubkey_sha256`. Entries are sorted by that digest. No ring is `ENOSYS`. A negative or out-of-range index is `ENOENT`.

Nothing in the language adds or removes a key. `binaric trust` is the only writer. `HASH_FORMAT_VERSION` stays 3.

## v0.24 additive bedrocks: raw DEFLATE, loaded fonts, font metrics, fullscreen

Ops 203..=207, appended in `V024_BEDROCKS` after `V022_BEDROCKS`, all `CapLaw::Preserve`. `HASH_FORMAT_VERSION` stays 3.

| Surface name | Contract id | Op | Effect | Signature |
| :--- | :--- | :--- | :--- | :--- |
| `inflate_raw` | `binaric.compress.inflate_raw/1` | 203 | pure | `(Bytes data, I64 max_out) -> (Bool ok, Bytes out, I64 err)` |
| `ui_font_load` | `binaric.ui.font_load/1` | 204 | `UI` | `(Cap<Window>, Bytes font, I64 face_index) -> (Cap<Window>, I64 font_id, I64 err)` |
| `ui_font_free` | `binaric.ui.font_free/1` | 205 | `UI` | `(Cap<Window>, I64 font_id) -> (Cap<Window>, Bool ok, I64 err)` |
| `ui_font_metrics` | `binaric.ui.font_metrics/1` | 206 | `UI` | `(Cap<Window>, I64 font_id, I64 size_px) -> (Cap<Window>, Bool ok, I64 ascent_x1000, I64 descent_x1000, I64 line_height_x1000, I64 underline_y_x1000, I64 underline_px_x1000, I64 err)` |
| `ui_set_fullscreen` | `binaric.ui.set_fullscreen/1` | 207 | `UI` | `(Cap<Window>, Bool enabled) -> (Cap<Window>, Bool ok, I64 err)` |

**`inflate_raw`.** Decompresses exactly one raw DEFLATE stream (RFC 1951), as a ZIP method-8 member stores it: no zlib or gzip header. The rules are those of `gzip_decompress`: `max_out` outside `0..=64 MiB` is `(false, b"", 22)`; output over `max_out` is `(false, b"", 27)`, having produced at most `max_out + 1` bytes; a corrupt, empty or truncated stream, or any byte after the final block, is `(false, b"", 22)`. Raw DEFLATE has no checksum, so a program reading a ZIP should compare the size and CRC-32 of the archive's directory itself. The one implementation is `inflate_raw` in `crates/binaric-crypto-rt`, used by the interpreter, the BIRC VM, `binaric-embed` with its `gzip` feature, and native code (which links `libbinaric_crypto_rt`). `binaric-embed` without `gzip` answers `(false, b"", 38)`.

**Window ops.** Semantics, limits, the shell's `--fullscreen` and `--allow-fullscreen` grants, and the key codes added in v0.24 are in `UI_BEDROCK_v0.21.md` sections 3 and 12.

## v0.25 additive bedrocks: CRC-32, fractional UI text, natural font line metrics

Ops `208..=211`, appended in `V025_BEDROCKS` after `V024_BEDROCKS`, all `CapLaw::Preserve`. `HASH_FORMAT_VERSION` stays 3.

| Surface name | Contract id | Op | Effect | Signature |
| :--- | :--- | :--- | :--- | :--- |
| `crc32` | `binaric.compress.crc32/1` | 208 | pure | `(Bytes data) -> (I64 crc)` |
| `ui_measure_text_fx` | `binaric.ui.measure_text_fx/1` | 209 | `UI` | `(Cap<Window>, I64 font_id, I64 size_64, I64 max_w_64, Str text) -> (Cap<Window>, I64 w_x1000, I64 h_x1000)` |
| `ui_text_advances` | `binaric.ui.text_advances/1` | 210 | `UI` | `(Cap<Window>, I64 font_id, I64 size_64, Str text) -> (Cap<Window>, Bool ok, Bytes advances_i32_le, I64 err)` |
| `ui_font_line_metrics` | `binaric.ui.font_line_metrics/1` | 211 | `UI` | `(Cap<Window>, I64 font_id, I64 size_64) -> (Cap<Window>, Bool ok, I64 ascent_x1000, I64 descent_x1000, I64 line_gap_x1000, I64 units_per_em, I64 err)` |

**`crc32` exception.** Although checksums normally stay white-box graphs, the host already ships IEEE 802.3 CRC-32 (`0xEDB88320`) inside `flate2` for `gzip_compress`/`gzip_decompress`, and pure-Binaric CRC-32 dominated ZIP extraction (`#27`). `crc32` returns the unsigned 32-bit digest zero-extended into `0..=0xFFFF_FFFF` (`""` -> `0`, `"123456789"` -> `0xCBF43926`) and charges `data.len() / 256` fuel on `interp`, BIRC, and `binaric-embed`. Native code calls `binaric_crc32` in `src/llvm_shim.c` (no `binaric-crypto-rt` dependency).

**Window ops.** Semantics, BUI1 opcode `0x0A` (`DrawTextFx`), validation, and OpenType line-metric precedence are in `UI_BEDROCK_v0.21.md`.

## v0.26 additive bedrocks: connection deadline, timed connects

Ops `212..=214`, appended in `V026_BEDROCKS` after `V025_BEDROCKS`. `HASH_FORMAT_VERSION` stays 3.

| Surface name | Contract id | Op | Effect | Law | Signature |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `conn_set_deadline` | `binaric.conn.set_deadline/1` | 212 | `NET` | `Preserve` | `(Cap<Conn>, I64 ms) -> (Cap<Conn>, Bool ok, I64 err)` |
| `net_connect_timeout` | `binaric.net.connect_timeout/1` | 213 | `NET` | `MintDerived` | `(Cap<Net>, Bytes host, I64 port, I64 timeout_ms) -> (Cap<Net>, Sum<Cap<Conn>, I64 err>)` |
| `net_scoped_connect_timeout` | `binaric.net.scoped_connect_timeout/1` | 214 | `NET` | `MintDerived` | `(Cap<NetScoped>, Bytes host, I64 port, I64 timeout_ms) -> (Cap<NetScoped>, Sum<Cap<Conn>, I64 err>)` |

### `conn_set_deadline`

- **Why:** `conn_set_timeouts` limits each socket call. A peer that sends or reads a few bytes per call, always inside the timeout, can hold a TLS handshake or a large write open for ever (slowloris), and the program gets no turn to stop it.
- **Semantics:** `ms` counts from the call on the monotonic clock (`BINARIC_MONO_NS` does not affect it). Once it has passed, `conn_read`, `conn_write`, `tls_accept`, `tls_accept_with_key`, `tls_connect`, `tls_read` and `tls_write` on the connection fail with `110` (`ETIMEDOUT`), including a call in progress and including a read whose data has already arrived. `0` clears the deadline; another call replaces it, from the next operation on.
- **Bounds:** `0..=86_400_000` (24 h), else `(conn, false, 22)` and the current deadline stays. A closed or unknown token is `(conn, false, 9)`.
- **With `conn_set_timeouts`:** both apply, whichever ends first; the program's timeouts are left as it set them.
- **Live TLS sessions:** allowed (no `EBUSY`), like `conn_set_timeouts`.
- **After it passes:** a handshake that fails shuts the socket down, as for any handshake error. `conn_write` and `tls_write` may have sent part of their data and do not say how much, so close the connection. `tls_close`'s `close_notify` flush is held to the deadline too (skipped once it has passed), so closing never waits on a stalled peer.
- **Moves:** the deadline belongs to the connection and goes with it into `par` branches, `spawn`ed tasks and `chan_send_conn`.
- **Parity:** the interpreter, the VM and native code enforce it. `RecordingHost` runs it on its virtual clock (`mono_ns`). `binaric-embed` decodes op `212` and calls `EmbedHost::conn_set_deadline`, which defaults to `(false, 38)` (`ENOSYS`).

`tls_write` also now sends data of any length. It used to fail with errno `5` after 64 KiB, the size of the TLS library's queue.

### `net_connect_timeout`, `net_scoped_connect_timeout`

- **Why two:** `Cap<Net>` is linear, so concurrent tasks cannot share it. A coordinator mints one `Cap<NetScoped>` per worker with `net_restrict`, and each worker connects with that.
- **Arguments:** `timeout_ms` in `1..=60_000`, `port` in `1..=65535`, `host` non-empty UTF-8 without NUL. Anything else is `22`, before the policy or the network is consulted.
- **Policy:** the scoped cap's policy and the host's `--allow-net` policy must both allow the connection, else `13`. Under `cidr:` or `lan` every address is checked again just before connecting to it.
- **Time:** one limit over all of the host's addresses. A name lookup counts toward it but cannot be cut short; an IP literal needs none.
- **Errors:** Linux numbers on every platform: `110` no answer in time, `111` refused, `113` / `101` unreachable, `2` unknown name.
- **Result:** an ordinary blocking connection with `TCP_NODELAY`, as `net_connect` gives.
- **Parity:** native code uses a non-blocking `connect` with `poll` (`select` on Windows). `RecordingHost` checks arguments and policy the same way; its connections open or are refused at once. `binaric-embed` checks the arguments, then answers `38` (`ENOSYS`).

## v0.27a additive bedrocks: non-blocking receive, process exit status

Ops `215..=216`, appended in `V027_BEDROCKS` after `V026_BEDROCKS`, plus typed-channel op `13` and resource wire code `32` (`Cap<Exit>`). `HASH_FORMAT_VERSION` stays 3.

| Surface name | Contract id | Op | Effect | Law | Signature |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `chan_try_recv` | `binaric.chan.try_recv/1` | 215 | `SCHED` | `Preserve` | `(Cap<Rx>) -> (Cap<Rx>, Bool ok, Bytes, I64 err)` |
| `exit_set` | `binaric.exit.set/1` | 216 | `IO` | `Preserve` | `(Cap<Exit>, I64 code) -> (Cap<Exit>, Bool ok, I64 err)` |
| `chan_try_recv_t<T>` (T copy) | `binaric.chan.try_recv_t/1#<T>` | typed 13 | `SCHED` | `Preserve` | `(Cap<Rx<T>>) -> (Cap<Rx<T>>, Bool ok, T, I64 err)` |
| `chan_try_recv_t<T>` (T linear) | the same | typed 13 | `SCHED` | `MintDerived{Rx<T> -> T}` | `(Cap<Rx<T>>) -> (Cap<Rx<T>>, Sum[(T), (I64 err)])` |

### `chan_try_recv`, `chan_try_recv_t`

- **Why:** a window's event loop has to keep polling the window, so it cannot wait in `chan_recv` for its workers.
- **A message is queued:** the oldest is returned, exactly as `chan_recv` would (`err` 0, or arm 0).
- **Empty, a sender is live:** `11` (`EAGAIN`). A pending timer or event watcher counts as a sender.
- **Empty, every sender closed:** `32` (`EPIPE`): end of stream. An unknown handle is `9`.
- **Never waits.** The caller is never counted as blocked, so the call cannot return `EDEADLK` (35) and cannot cause another receiver to.
- **Do not spin.** Between tries do other work or wait (`ui_poll_event` with a timeout, `sleep_ms`). On the `no_std` VM, tasks switch only when one waits in `chan_recv`, so there a loop that only tries never lets a sender task run.
- **Parity:** the interpreter, the VM and `binaric-embed` run both. Native code runs `chan_try_recv` and refuses `chan_try_recv_t`, like every typed channel op. `RecordingHost` and `binaric-embed` deliver a timer whose time has come at a try-receive but never wait for one.

### Send limits and worker pools

`chan_send` and `chan_send_t` never wait either. At 4096 queued messages or 64 MiB they return `105` (`ENOBUFS`) and the message is not queued. The limits are `--chan-max-msgs` / `--chan-max-bytes`, or `BINARIC_CHAN_MAX_MSGS` / `BINARIC_CHAN_MAX_BYTES`. A pool that queues all its jobs first loses the ones past the limit unless it checks `ok`. Bound the jobs in flight instead: send the first `K`, then send one more only after receiving one result. Neither queue can then hold more than `K` messages.

### `Cap<Exit>`, `exit_set`

- **Deferred:** the call stores a status and returns. The program runs on to its normal end, its results are printed and its caps are closed as usual; then the process exits with the stored status.
- **Range:** `0..=125`, else `(exit, false, 22)` and the stored status stays. `126` and up mean something else to shells.
- **Last valid call wins.** Without one the status is `0`. All of a program's tasks and `par` branches share one status.
- **Failures keep their own status:** a runtime error exits `1` and a native trap `2`, whatever was stored.
- **Granting:** `Cap<Exit>` gives no access to anything, so `binaric run`, `store run`, `project test`, `binaric-runtime` and native ELFs grant it without a flag, and `binaric-ui` grants at most one, for a window and for `--screenshot`. It does not bring `Stdin`, `Stdout`, `Stderr` or `Args` with it. No op destroys it: the entry returns it.
- **Parity:** the interpreter, the VM and native code. `binaric-embed` calls `EmbedHost::exit_set`; a device has no process, so the default accepts a valid code and ignores it.

### `binaric check --native`

`binaric check --native <file.sexpr>` runs the native compiler's own lowering on the program and every subgraph it calls, without needing `clang`. It exits non-zero and names the first op it cannot lower and the subgraph that op is in (typed channels, `ui_*`, hardware and other ops native code refuses).

## v0.30 additive bedrocks: BLAKE3, context signing, durable files, half-close

Ops `217..=221`, appended in `V030_BEDROCKS` after `V027_BEDROCKS`, plus flag `32` on `fs_open`. `HASH_FORMAT_VERSION` stays 3.

| Surface name | Contract id | Op | Effect | Law | Signature |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `blake3` | `binaric.hash.blake3/1` | 217 | pure | `Preserve` | `(Bytes data) -> (Bytes digest)` |
| `sign_mldsa87_ctx` | `binaric.crypto.sign_mldsa87_ctx/1` | 218 | `CRYPTO` | `Preserve` | `(Cap<Key<MlDsa87>>, Bytes msg, Bytes ctx) -> (Cap<Key<MlDsa87>>, Bool ok, Bytes sig, I64 err)` |
| `fs_lock` | `binaric.fs.lock/1` | 219 | `FS` | `Preserve` | `(Cap<File>, I64 mode) -> (Cap<File>, Bool ok, I64 err)` |
| `fs_sync_dir` | `binaric.fs.sync_dir/1` | 220 | `FS` | `Preserve` | `(Cap<FsRoot>, Bytes path) -> (Cap<FsRoot>, Bool ok, I64 err)` |
| `conn_shutdown` | `binaric.net.conn_shutdown/1` | 221 | `NET` | `Preserve` | `(Cap<Conn>, I64 how) -> (Cap<Conn>, Bool ok, I64 err)` |

### `blake3`

- The unkeyed 32-byte BLAKE3 digest of input of any length, as `b3sum` prints it. It costs `data.len() / 64` fuel on the interpreter, the VM and `binaric-embed`.
- Native code computes it in `src/llvm_shim.c`, so a program that only hashes with `blake3` does not link `libbinaric_crypto_rt`.
- It has no crypto effect and `--profile cnsa-2.0` does not reject it, but it is not a CNSA 2.0 hash: use it for content addresses and checksums, and `sha384` / `sha512` where CNSA 2.0 applies.

### `sign_mldsa87_ctx`

- Signs with the FIPS 204 context `ctx`, and `verify_mldsa87_ctx` checks it. `sign_mldsa87` is the same with the context `binaric-crypto-v1`.
- **Errors:** `22` if `ctx` is longer than 255 bytes, `9` for a closed key. The signature is then empty.
- **Keys:** ephemeral ones and every `key_open_ml_dsa_87` slot (`file://`, `software://`, `tpm2://`).
- **What a key cap allows:** a program that holds a key can sign for any context, including `binaric-bundle-v1` and the package ones. Do not give a program a key that also signs bundles or packages.
- `binaric-embed` answers `22` for a long context, else `38` (`ENOSYS`).

### `fs_open` flag `32`: exclusive create

- With create (`4`) and write (`2`), the open fails with `17` (`EEXIST`) if the path already exists, and creating it is atomic: of several processes, one wins. Without both of them it is `22`. A symlink is `40`.

### `fs_lock`

- **Modes:** `0` unlock, `1` shared, `2` exclusive; add `4` to `1` or `2` to fail at once with `11` (`EAGAIN`) instead of waiting. Anything else is `22`.
- **Scope:** the whole file, held by this open file. Closing it, or the process ending, releases the lock. Two opens of one file conflict even within a program.
- **Advisory on Unix** (`flock`): only other lockers notice. **On Windows** the lock also stops other handles from reading and writing the file while it is exclusive, and from writing while it is shared. Lock a separate `.lock` file to get the same behaviour everywhere.
- **Changing mode** drops the old lock first, so another process may take the file in between, and a refused change leaves it unlocked.
- **Waiting** has no timeout and is not seen by the deadlock detector: two tasks that wait for each other's files hang. Prefer `5` and `6` with a `sleep_ms` between tries.
- **Parity:** the interpreter, the VM and native code. On `RecordingHost` nothing else can run while a task waits, so a wait is `35` (`EDEADLK`). `binaric-embed` checks the mode, then answers `38`.

### `fs_sync_dir`

- Flushes a directory's entries, so that a file just created, renamed or removed in it survives a crash. `fs_sync` covers only the file's own content. To replace a file durably: write a temporary file, `fs_sync`, close, `fs_rename`, then `fs_sync_dir` on the directory.
- An empty path or `.` is the root itself. A file is `20`, a missing path `2`, a symlink `40`, a path outside the root `18`.
- **Windows** has no such call: the path is checked and the answer is success.
- `binaric-embed` answers `38`.

### `conn_shutdown`

- **`how`:** `0` stops reading, `1` stops writing, `2` both. Anything else is `22`. The connection stays open and still has to be closed.
- **Why:** closing a socket with unread bytes in its receive buffer makes TCP send a reset, and the peer can lose the end of the response. Instead send it, `conn_shutdown` with `1`, read until empty (with `conn_set_deadline`), then close.
- **After `1` or `2`** the peer reads end of stream once it has all the data, and `conn_write` here fails with `32` (`EPIPE`).
- **After `0` or `2`** `conn_read` gives end of stream (empty bytes). On Linux, bytes already received can still be read first; on `RecordingHost` they are gone.
- **Errors:** `16` (`EBUSY`) while a TLS session is live on the connection (`tls_close/2` it first), `107` (`ENOTCONN`) if the peer already reset it.
- `binaric-embed` checks `how`, then answers `38`.

## Network policies

`net_restrict` and `--allow-net` take one target and an optional port clause, separated by `;`:

| Clause | Allows |
| :--- | :--- |
| `host:<name_or_ip>` | exactly this host text |
| `cidr:<ip>/<prefix>` | addresses in the range (IPv4 `/0..=32`, IPv6 `/0..=128`); host bits in `<ip>` are ignored |
| `lan` | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`, `169.254.0.0/16`, `::1/128`, `fc00::/7`, `fe80::/10` |
| `port:<n>`, `ports:<lo>-<hi>` | these ports; all when absent |

- **Names are refused under `cidr:` and `lan`** (`13`): the host must be an IP literal. Otherwise whoever controls a name could point it at any address (DNS rebinding).
- **IPv4-mapped IPv6** (`::ffff:a.b.c.d`) counts as the IPv4 address, so an IPv6 range never covers it.
- **Malformed policies** (bad address or prefix, two targets, two port clauses, an unknown clause) are `22`.
- **Narrowing only:** the host's policy is checked on every connection as well, so `net_restrict` cannot widen it.
- **What they cover:** connecting, `udp_send`, and ping (`net_ping`, `net_scoped_ping`). They do not limit `net_listen` or `udp_recv`, which only receive.

## v0.34 additive bedrocks: typed channels, send backpressure, ping

Wire ops 222-224 and typed op 14. `HASH_FORMAT_VERSION` stays 3.

| Contract | Signature | Law | Effect |
| :--- | :--- | :--- | :--- |
| `chan_send_wait` | `(Cap<Tx>, Bytes) -> (Cap<Tx>, Bool ok, I64 err)` | `Preserve` | `SCHED` |
| `chan_send_wait_t` | same shapes as `chan_send_t` | same as `chan_send_t` | `SCHED` |
| `net_ping` | `(Cap<Net>, Bytes host, I64 timeout_ms) -> (Cap<Net>, Bool ok, I64 rtt_us, I64 err)` | `Preserve` | `NET` |
| `net_scoped_ping` | `(Cap<NetScoped>, Bytes host, I64 timeout_ms) -> (Cap<NetScoped>, Bool ok, I64 rtt_us, I64 err)` | `Preserve` | `NET` |

- **`chan_send` still never blocks.** `chan_send_wait` parks while the queue is full. `EPIPE` (32) if every receiver is closed, `ENOBUFS` (105) if the message can never fit, `EDEADLK` (35) if nothing runnable remains. A receive, a try-receive that pops, or the last `rx_close` wakes every blocked sender. Sender and receiver waits use separate keys and condition variables.
- **Linear `chan_send_wait_t`** moves the message caps only once the message is queued. On `EPIPE`, `EDEADLK` or `ENOBUFS` the original message comes back with its caps live.
- **Native typed channels.** The eleven non-event typed ops lower when the message type lowers. Event sources stay interpreter and BIRC only. Queued messages live in a small arena and are cloned into the receiver; unread messages that carry caps close those caps when the last receiver closes.
- **Ping** is unprivileged echo-only (no raw socket). Arguments are checked first: a non-empty UTF-8 host with no NUL, and `timeout_ms` in `1..=60000`, else `EINVAL` (22). `host:` matches the host text; `cidr:` and `lan` accept only an IP literal, then check every resolved address. Linux and macOS use `SOCK_DGRAM` ICMP. macOS IPv4 replies include the IP header. Windows uses `iphlpapi`. The embedded VM validates arguments and returns `ENOSYS` (38).
