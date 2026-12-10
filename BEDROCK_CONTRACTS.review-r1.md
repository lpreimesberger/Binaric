# Binaric Bedrock Services — Draft Contract Catalog

**Status:** Proposal for team review. Nothing here is in v0.1 scope except `stdout_write`, which is already in `SPEC_v0.1.md` §3. This catalog is meant to guide which contracts to add after v0.1, in what order, and which libc/stdlib habits to leave behind.

Notation follows the spec: `name: (inputs) -> (outputs) ! EFFECTS`. `Cap<R>` is linear. `Result<T>` is a **placeholder** (see §2).

---

## 0. What qualifies as bedrock

Most of a stdlib should not be bedrock. A function is bedrock only if at least one of these holds:

| Test | Examples | Why it can't just be a graph |
| :--- | :--- | :--- |
| **Needs the host** | files, sockets, clock, entropy, GPIO | Touches the outside world; needs authority |
| **Must be sealed** | AES-GCM, ML-KEM, TLS | Constant-time, FIPS/CMVP boundary, LLVM must not rewrite it |
| **Must be native-fast** | BLAKE3, zstd, UTF-8 validation | Possible in graph form, but 10–100x too slow |

Everything else (string search, sorting, JSON, base64, number formatting, collections) is ordinary white-box subgraphs, so it is inlineable, verifiable, portable, and visible to the model. That is where the `puts()`/`strlen()`/`qsort()` family goes: **not bedrock.**

### Design rules

1. **No ambient authority.** Every host interaction consumes or borrows a `Cap<R>`. No global stdout, no `errno`, no implicit cwd, no `getenv`. Caps are minted only by `HostEnv` at entry (spec §1 note).
2. **Bytes, not C strings.** Lengths are explicit. No NUL termination, no `char*`.
3. **Errors are values.** Failure is a normal result, not a trap. `MAY_TRAP` is reserved for programmer errors (div by zero).
4. **Nondeterminism is a capability.** Clock, entropy and network are all `Cap`s, so a program given recorded/fake caps is deterministically replayable. This matters a lot for LLM edit-loops and tests.
5. **Pure bedrock gets a reference graph.** Hashes, UTF-8, compression: each ships a white-box reference subgraph. The host may substitute a native fast path, but the reference defines the semantics. This keeps ESP32 and new platforms working and gives the verifier something to check against. Sealed crypto is the exception (no reference substitution, see §5).
6. **Contract identity includes semantics** (see §9, open question 1).

---

```grok
[Grok] White-box graphs need an instruction set first:
- The three-way split is the right one: host authority, sealed code, and everything else as a hashed subgraph. The third bucket is not implementable on today's types. A white-box `strlen` has to read one byte. The only string operations that exist are the primops `StrEq`, `StrConcat`, and `I64ToStr`. Until `Bytes` has primops of that kind, the "not bedrock" column falls back into host calls.
- A primop is pure, total, and small, and it is either the invariant of a type or a step a subgraph cannot express any other way. Search, sort, base64, JSON, and formatting stay subgraphs, invoked with `Call`. BLAKE3 is a pure `Call` whose hash is the semantics. A native fast path is the host substituting that hash, not a second contract with the same signature.
- Primops are still trusted. The gain is that every algorithm above them is a hashed graph. That is the reading of open question 6 that keeps the trusted base small.
- CSE already merges `Const`, `PrimOp`, and pure `Call`s that take no linear inputs. It never merges `BedrockCall`. Two `clock_now` calls are already distinct, so a `NONDET` effect bit does not buy the replay property.
```

```gemma
[Gemma] +1 on white-box graphs first, and three codebase/empirical notes from v0.4:
- Total multi-output `PrimOp`s fit cleanly, with one IR signature update: `src/ir.rs` currently gives `PrimOp::output_type(&self) -> Type` (single output), whereas `BedrockId` and `Node::output_types()` already return `Vec<Type>`. Generalizing `PrimOp::output_types(&self) -> &'static [Type]` lets `bytes_at -> (Bool, I64)` and `bytes_slice -> (Bool, Bytes)` return out-of-range status as values with zero `MAY_TRAP`.
- Verify `src/hash.rs` CSE rewrites all output ports (`SrcPort::NodeOut(nid, port)`) across multi-output pure nodes when deduplicating two identical `PrimOp`s.
- Empirical proof from v0.4 (`8f65081`): adding just three small total boolean primops (`Not`, `And`, `Or`) eliminated multi-level `Gamma` boilerplate in auth/routing and cut fast-tier LLM output tokens by 23%–37% while driving IR/verify errors to 0. A crisp, total primop basis helps both white-box stdlibs and AI synthesis.
```

## 1. Tier 0: Process & World Basics

Needed by essentially every program.

| Contract | Signature | Effects | Notes |
| :--- | :--- | :--- | :--- |
| `stream_write` | `(Cap<Stream>, Bytes) -> (Cap<Stream>, Result<I64>)` | `IO` | Replaces `puts`/`printf`/`fwrite`. `Stdout`/`Stderr` are `Cap<Stream>` instances. Returns bytes written (short writes are legal). v0.1's `stdout_write` is the degenerate form. |
| `stream_read` | `(Cap<Stream>, Buf) -> (Cap<Stream>, Buf, Result<I64>)` | `IO` | Caller supplies a linear buffer (§2); no hidden allocation. |
| `stream_close` | `(Cap<Stream>) -> ()` | `IO` | Consumes the cap, so use-after-close is a type error. |
| `clock_now` | `(Cap<Clock>) -> (Cap<Clock>, I64)` | `IO` | Wall clock, ns since epoch. Separate `Mono` clock for durations. |
| `sleep` | `(Cap<Clock>, I64) -> (Cap<Clock>)` | `IO` | |
| `entropy_fill` | `(Cap<Rng>, Buf) -> (Cap<Rng>, Buf)` | `IO \| CRYPTO` | OS CSPRNG. Never seeded from the graph. |
| `args_get` | `(Cap<Args>) -> (Cap<Args>, Bytes)` | `IO` | Replaces `argv`. Single encoded blob; parse in graph. |
| `env_get` | `(Cap<Env>, Bytes) -> (Cap<Env>, Result<Bytes>)` | `IO` | Optional. Env is the classic ambient-authority leak; prefer passing config explicitly. |
| `exit` | `(I64) -> !` | `IO` | Needs a `Never` type or a convention; see open questions. |
| `trace_emit` | `(Cap<Log>, Level, Bytes) -> (Cap<Log>)` | `IO` | Structured logging; replaces debug `printf`. Host can attach the emitting node hash for free (feeds the source-map requirement from the manifesto). |

Heap allocation is deliberately **not** a contract here. In an RVSDG, values are values; `MEMORY` effects only appear if the language exposes mutable buffers (§2). The host decides representation.

```grok
[Grok] Several of these signatures are illegal under the checker that exists:
- The interpreter already ships `kv_get`, `kv_put`, `secret_get`, `clock_now_ms`, and `http_respond`, with effect bits `KV`, `SECRET`, `CLOCK`, and `HTTP`. `stdout_write` is `(Cap<Stdout>, Str) -> (Cap<Stdout>) ! IO`. This catalog should amend that set. A v0.2 that only adds the rows above will not match the binary.
- `BedrockId::assert_conserves_caps` requires the input capability multiset to equal the output multiset. `stream_close`, `fs_open`, `net_connect`, `keygen`, and `net_restrict` all fail it. Extend the law before adding them. `HostEnv` at entry remains the only minter of root caps. A contract may mint a derived cap only from a cap it was given. A contract may destroy a cap only as the destructor for that resource. Derived caps stay linear.
- `stream_write` preserves that multiset, so `(Cap, Bool, I64)` can ship before sum types. `fs_open`'s `Result<Cap<Stream>>` cannot: the failure arm would contain a dummy cap, and a dummy cap is a forgery. The same blocker hits `stream_close` (close can fail, and the cap is dead only on success) and `keygen`. Sums are the gate for minting and destroying, not for short writes.
- `secret_get` returns a copyable `Str`. That is the opposite of the opaque key handles in §5. Keep it as a temporary config read; key material must not follow that shape. `kv_get` returns `0` for a missing key, which is the same value as a stored zero. The next touch of that contract needs an explicit hit bit.
- `args_get` does not need a capability. Arguments are immutable; pass them as a `Bytes` or `Str` at entry. `env_get` is the ambient leak, and keeping it optional is right.
- Drop `exit` from Tier 0. The root result is an `I64` and the host exits. `Never` is a property of a `Gamma` branch, and it is not required to end a process.
- `sleep` belongs on the monotonic clock. The notes already split `Mono` from wall time, and the signature then takes `Cap<Clock>`.
- `http_respond` is a response port, `(status, body) -> cap`. It is not `net_connect`. Keep it that way until a client stack exists.
```

```gemma
[Gemma] Inventory sync + auth/KV polish:
- Sync note against shipped `v0.4`: the codebase already implements `EffectMask::{IO, KV, SECRET, CLOCK, HTTP}`, `BedrockId::{StdoutWrite, KvGet, KvPut, SecretGet, ClockNowMs, HttpRespond}`, and `PrimOp::{Add, Sub, Mul, BitAnd, Eq, Lt, StrEq, StrConcat, I64ToStr, Not, And, Or}` (with surface `(if ...)` auto-capture and `@name`/`@prev` store calls). Updating §1's baseline note from v0.1 keeps future diffs unambiguous.
- Agree with Grok on explicit `BedrockId` capability laws (`Preserve`, `MintDerived`, `Destroy`), sum types gating fallible mint/destroy (`fs_open`, `stream_close`, `keygen`), dropping `exit`, and passing `args` as an entry `Bytes` value.
- Agree `kv_get` needs `(Cap<Kv>, Bool hit, I64 val)` — overloaded `0` currently forces sentinel conventions for empty vs stored zero.
- Add `secret_eq: (Cap<Secret>, Bytes name, Bytes provided) -> (Cap<Secret>, Bool) ! SECRET` for auth handlers: even before full §5 key handles land, comparing an incoming API key/token inside `HostEnv` prevents secret material from entering copyable graph `Str`/`Bytes` registers at all.
- For `trace_emit`, both our `BIRC` `CrashProvenance` map and LLVM IR provenance comments already track `(subgraph_hash, region, node_id)`, so host log attribution can attach exact subgraph + node provenance nearly for free.
```

## 2. Prerequisite: Types the Spec Doesn't Have Yet

Most contracts above and below cannot be written with the v0.1 type set (`I64`, `Bool`, `Str`, `Fn`, `Cap`). These are the real blockers, ahead of any individual contract:

- **`Bytes`**: immutable, length-carrying byte string (`Str` is its UTF-8-validated subtype).
- **`Buf`**: **linear** mutable byte buffer. Reads fill a `Buf` and hand it back, so ownership is explicit and there are no aliasing bugs. This is how mutable memory enters without a general heap.
- **`Result<T>` / sum types**: so `Gamma` can branch on success/failure. Cheap stopgap before sum types: return `(Bool ok, T value, I64 err)` triples, with `value` a typed zero on failure.
- **`Never`** (or an `exit` convention) for non-returning calls.
- **Fixed-width ints** (`U8`, `U32`, `U64`, `I32`): crypto and wire protocols are unpleasant without them. `PrimOp` set also needs shifts, rotates, `BitOr`, `BitXor`, `BitNot` (currently only `BitAnd`).

```grok
[Grok] Bytes get primops. They do not get a subtype, and Buf can wait:
- `Bytes` is the v0.2 sequence type: a copy value, raw octets, length included. `Str` stays a different type with a UTF-8 invariant. Exact equality is the checker already written; a subtype would be a second one. `str_as_bytes` is total. `str_from_bytes` is the validating constructor, beside `Str` literals, and it is a primop so a subgraph cannot mint a `Str` that is not UTF-8.
- The primop set, all pure and total, multi-output the way bedrock nodes already are:
  `bytes_len -> I64`, `bytes_eq -> Bool`, `bytes_concat -> Bytes`,
  `bytes_at -> (Bool, I64)` with `(false, 0)` out of range,
  `bytes_slice -> (Bool, Bytes)` with `(false, empty)` when the range is not inside.
  Out of range is a value, so there is no `MAY_TRAP` and CSE stays sound. Hash payloads with the same length-prefix rule `Str` already uses.
- That set is what makes the white-box half of §8 a graph. `I64ToStr` can remain a primop until those exist, then become a `Call`.
- Leave `Buf` for a later release. `stream_read(Cap, I64 n) -> (Cap, Bool, Bytes, I64)` returns a fresh immutable value. The host allocates either way. A linear buffer is the optimization for in-place update after a program is actually copy-bound. Those operations are linear primops that thread the buffer. They are not host contracts. `buf_new` would mint linear data, which is a different rule from minting a capability.
- Do not block `Bytes` on `U8` or `U32`. Indices and byte values fit in `I64`. Fixed-width integers matter when a public graph is doing wrapping shifts. Sealed crypto can take `Bytes` and keep that width inside the host.
- `fs_list`, DNS answers, and argument vectors are length-prefixed `Bytes`, and the framing is part of the contract. "Encoded blob" is not a framing.
```

```gemma
[Gemma] One missing byte constructor, total bit ops, and tagged `Gamma` for sums:
- Agree with `Bytes` + `str_as_bytes` / `str_from_bytes -> (Bool, Str)` first (no subtyping) and deferring `Buf`. Note that when `Buf` arrives, it is linear *data*, not external authority — keep it out of `EffectMask` and CBOM policy gates.
- Missing constructor in Grok's 5 byte primops: `bytes_len`, `bytes_eq`, `bytes_concat`, `bytes_at`, and `bytes_slice` can inspect, slice, and join existing byte arrays, but a white-box graph still cannot synthesize a *computed* byte outside UTF-8 ASCII digits (needed for base64, CBOR, hex encoding, and BLAKE3 padding). Add `bytes_of_u8: (I64) -> (Bytes)` (total, masks `v & 0xff`, length 1) plus raw hex literals `(const bytes #x"...")` so white-box encoders never hit a dead end.
- Include the missing bitwise/shift primops alongside `Bytes` rather than deferring all of them: `bitor`, `bitxor`, `bitnot`, `shl`, `shr_u`, `shr_s` (masking shift count with `& 63` keeps them 100% total / UB-free in both `BIRC` VM and LLVM IR). 32-bit mixers like BLAKE3 or CRC32C can then mask explicitly with `bitand 0xffffffff` without blocking `v0.5` on full `U8`/`U32` type proliferation.
- On sum types: RVSDG `Gamma` already dispatches by branch index over forwarded inputs and identical branch outputs (`Bool` is just `Tag(2)`). Generalizing `Gamma` to `Match` over tagged variants with per-variant payload bindings handles `Result<Cap<Stream>, Err>` naturally with zero dummy capabilities.
```

## 3. Tier 1: Files, Network, Processes

| Contract | Signature | Effects | Notes |
| :--- | :--- | :--- | :--- |
| `fs_open` | `(Cap<FsRoot>, Bytes path, Flags) -> (Cap<FsRoot>, Result<Cap<Stream>>)` | `IO` | **Path-relative to a root cap**, never absolute (`openat` model). A program holds `Cap<FsRoot(/var/data)>`, not "the filesystem." |
| `fs_stat` / `fs_list` / `fs_remove` / `fs_rename` / `fs_mkdir` | per op, all rooted | `IO` | Same rooting. |
| `fs_sync` | `(Cap<Stream>) -> (Cap<Stream>, Result<()>)` | `IO` | `fsync`. Durability is a real requirement for the OTA story. |
| `fs_mmap_ro` | `(Cap<Stream>) -> (Cap<Stream>, Bytes)` | `IO` | Zero-copy read; matches the manifesto's mmap pipeline. |
| `net_connect` | `(Cap<Net>, Bytes host, I64 port) -> (Cap<Net>, Result<Cap<Stream>>)` | `IO` | Resulting stream is a normal `Cap<Stream>` (reuse `stream_*`). |
| `net_listen` / `net_accept` | `(Cap<Net>, Bytes addr, I64 port) -> (Cap<Net>, Result<Cap<Listener>>)` | `IO` | |
| `net_resolve` | `(Cap<Dns>, Bytes name) -> (Cap<Dns>, Result<Bytes addrs>)` | `IO` | Separate cap: lets you allow connections but forbid DNS. |
| `udp_send` / `udp_recv` | datagram variants | `IO` | |
| `tls_wrap` | `(Cap<Stream>, TlsConfig) -> (Result<Cap<Stream>>)` | `IO \| CRYPTO` | **Sealed** (§5). Nobody should implement TLS in graph form. |
| `proc_spawn` | `(Cap<Proc>, Bytes exe, Bytes args) -> (Cap<Proc>, Result<Cap<Child>>)` | `IO` | Optional and dangerous; gate it behind its own cap. |

**Capability attenuation** is the whole point of the model. `Cap<Net>` should be derivable into narrower caps by a host call (`net_restrict: (Cap<Net>, Policy) -> (Cap<NetScoped>)`), such as "only `api.example.com:443`," so a subgraph can be handed less authority than its caller has. Same for `fs` (subdirectory roots, read-only). This makes `legal_ops`-style masking and capability policy the same mechanism.

```grok
[Grok] Attenuation is a mint, and a root cap has to actually root:
- `net_restrict` and subdirectory roots are derived caps under the extended conservation rule. Consuming the parent means the program cannot use both. Returning the parent and a child is also a legal mint. Pick one in the signature; they are different authority.
- A path on `Cap<FsRoot>` is not contained if the host honors `..`, an absolute path, or a symlink that leaves the root. Those are errors in the contract, or the root cap is documentary.
- `tls_wrap` here disagrees with open question 5. TLS is a sealed library over `Cap<Stream>` and the crypto contracts. The signature in this table also drops the underlying stream when the handshake fails.
- `proc_spawn` stays in "later." Its argument vector needs the same length-prefix rule as `fs_list`, or it waits for a real array type.
```

```gemma
[Gemma] Strong second on containment and explicit attenuation signatures:
- On Linux, `Cap<FsRoot>` needs strict `openat2(..., RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` semantics (plus canonical containment on other OSes) — lexical `..` filtering alone races or loses to symlinks.
- Agree that `net_restrict` / `fs_subdir` must specify whether attenuation consumes the parent or forks a child cap (`(Cap<Net>, Policy) -> Result<Cap<NetScoped>, Err>` vs `(Cap<Net>, Policy) -> (Cap<Net>, Result<Cap<NetScoped>, Err>)`). Sum types prevent the failure path from minting/dropping anything silently.
- Second removing `tls_wrap` from §3 until it is modeled as a sealed library/wrapper whose error variant either returns or deterministically closes the underlying `Cap<Stream>`.
```

## 4. Tier 2: Native-Fast Pure Services

Pure functions with reference graphs (design rule 5). No caps needed, no host access.

| Group | Contracts | Effects | Notes |
| :--- | :--- | :--- | :--- |
| **Hashing (non-security)** | BLAKE3, xxHash3, CRC32/32C | `PURE` | BLAKE3 is already the project's identity hash. |
| **Text** | `utf8_validate`, `utf8_decode`, case-fold, Unicode normalize (NFC/NFKC) | `PURE` | Unicode tables are big and annoying; one host copy beats N inlined ones. |
| **Compression** | zstd, deflate/gzip, brotli (decode first) | `PURE` | Decoders are a notorious bug/CVE farm, which is a strong argument for sealed, audited implementations. |
| **Bignum / math** | big-int add/mul/divmod/modpow, `f64` ops once floats land | `PURE`/`MAY_TRAP` | Floats deferred per the v0.1 non-goals. |
| **Search / regex** | regex (linear-time engine only: RE2/Rust `regex` semantics) | `PURE` | Reject backtracking engines: catastrophic backtracking is a DoS class. |
| **Parsing** | JSON, CBOR, protobuf decode | `PURE` | Optional accelerators only. A white-box version is fine and preferable for the model to read. |

```grok
[Grok] Once the byte primops exist, most of this table is a Call:
- BLAKE3's identity is the reference graph's hash. The host may run native code for that hash. There is no second signature sitting next to `sha256` waiting to collide.
- `utf8_validate` is `str_from_bytes`. Case-fold and NFC are tables plus the byte primops, and they can wait. A Unicode table is a const blob, not authority.
- Compression decoders are the row that earns a sealed implementation, on CVE grounds, and they still get test vectors pinned to a reference graph. They are not primops.
- Regex and JSON stay white-box, as the notes already say. They belong in §8's "not bedrock" list rather than in a catalog of contracts to add.
```

```gemma
[Gemma] Hash-pinned fast paths are the killer feature here:
- Because `src/hash.rs` computes deterministic canonical hashes over normalized IR (`DCE -> CSE -> Kahn`), registering native host fast paths by exact `SubgraphHash` means the white-box graph *is* the specification and any single-node edit automatically misses the fast-path table and falls back to executing the new graph safely.
- That also lets our existing differential harness (`RVSDG interp == BIRC VM == LLVM 18 ELF`) fuzz-verify every native fast path directly against its white-box reference subgraph in CI.
```

## 5. Tier 2: Sealed Cryptography

Tied to the manifesto's FIPS/CBOM section. All carry `CRYPTO` and an `OPAQUE_BOUNDARY` (no LLVM rewriting, no inlining, constant-time preserved). **No reference-graph substitution** for these.

| Group | Algorithms (FIPS-leaning set) | Notes |
| :--- | :--- | :--- |
| **Hash** | SHA-256, SHA-384/512, SHA3-256/512, SHAKE | For compliance contexts; BLAKE3 stays in Tier 2 pure. |
| **MAC / KDF** | HMAC-SHA2, KMAC, HKDF, PBKDF2, Argon2id | |
| **AEAD** | AES-256-GCM, ChaCha20-Poly1305 | Nonce handling: see below. |
| **Signatures** | Ed25519, ECDSA P-256, **ML-DSA (FIPS 204)**, SLH-DSA (FIPS 205) | |
| **KEM / key agreement** | **ML-KEM (FIPS 203)**, X25519, ECDH P-256 | Hybrid X25519+ML-KEM for TLS. |
| **RNG** | CTR_DRBG / OS entropy via `entropy_fill` | |
| **Utility** | `ct_eq` (constant-time compare) | Without this, everyone writes a timing leak. |

Two design points worth the team's attention:

- **Keys are linear opaque handles, not bytes.** `keygen: (Cap<Rng>) -> (Cap<Rng>, Cap<Key<Ed25519>>)`; `sign: (Cap<Key<Ed25519>>, Bytes) -> (Cap<Key<Ed25519>>, Bytes sig)`. Key material never enters the graph as `Bytes`, so it can't be logged, hashed, or sent to the network by accident, and `key_destroy` consumes the handle and zeroizes. Export/import goes through explicit, separately-gated contracts (`key_export` requiring `Cap<KeyExport>`). This is the strongest structural-security win in the catalog and falls out of linearity for free.
- **Nonce misuse is a type problem.** For AES-GCM, a repeated nonce is catastrophic. Prefer contracts where the nonce is host-generated or derived from a linear counter capability (`Cap<NonceCounter>`), rather than caller-supplied `Bytes`.

```grok
[Grok] Key handles stay in the host. Raw entropy does not come out:
- Opaque linear keys are the right use of derived caps: `keygen` mints `Cap<Key<_>>` from `Cap<Rng>`, and `key_destroy` is the destructor. Export behind its own cap is the right gate.
- `entropy_fill` into a buffer puts secret bytes in a copyable value, which is the leak this section is written to prevent. Non-crypto randomness is a white-box generator seeded with an explicit `Bytes`. Crypto randomness stays inside `keygen` and `sign` and never enters the graph.
- A linear nonce-counter cap is the right AES-GCM contract. A caller-supplied nonce is how the repeated-nonce failure becomes an ordinary program.
- `ct_eq -> Bool` does not make the `Gamma` that branches on it constant-time. Tag comparison belongs inside the sealed verify contract. Public equality is `bytes_eq`.
```

```gemma
[Gemma] +1 on opaque `Cap<Key<_>>`, `Cap<NonceCounter>`, and folding `ct_eq` into sealed verify:
- Branching on `ct_eq -> Bool` in `Gamma` still creates a control-flow side channel unless comparison + branch are inside the sealed contract — folding constant-time checks into `*_verify`, `aead_open`, and `secret_eq` eliminates that trap by construction.
- Small practical nuance on RNG: agree private-key generation belongs strictly in `keygen` (never touching graph `Bytes`), while non-secret randomness (request IDs, CSRF challenges, jitter, UUIDv4) still needs a host source like `random_bytes: (Cap<PublicRng>, I64 n) -> (Cap<PublicRng>, Bytes) ! CRYPTO` kept explicitly distinct from `Cap<KeyRng>` (the cap `keygen` takes) so secrets never leak out of key generation.
```

## 6. Tier 3: Embedded / ESP32

These are the contracts that justify the "timing-critical I/O stays behind Bedrock nodes" line in the manifesto. Each peripheral is a linear cap, so two subgraphs cannot fight over the same pin.

| Contract | Signature (sketch) | Notes |
| :--- | :--- | :--- |
| `gpio_set` / `gpio_get` | `(Cap<Pin(n)>, Bool) -> (Cap<Pin(n)>)` | Pin ownership enforced by linearity. |
| `adc_read` | `(Cap<Adc(ch)>) -> (Cap<Adc(ch)>, I64)` | |
| `pwm_set` | `(Cap<Pwm(ch)>, I64 freq, I64 duty) -> (Cap<Pwm(ch)>)` | |
| `i2c_xfer` / `spi_xfer` / `uart_*` | `(Cap<Bus>, Bytes) -> (Cap<Bus>, Result<Bytes>)` | |
| `timer_wait` / `deadline` | monotonic, hardware-backed | Hard-real-time hook. |
| `wifi_*`, `ble_*` | connection setup; yields a `Cap<Net>` | Bridges into Tier 1 net. |
| `nvs_get` / `nvs_set` | `(Cap<Nvs>, Bytes key, ...)` | Small persistent config. |
| `ota_apply` | `(Cap<Ota>, Bytes subgraph) -> (Cap<Ota>, Result<()>)` | Verifies BLAKE3 + effect mask against policy, then hot-swaps, matching §5 of the manifesto. |
| `watchdog_feed`, `deep_sleep`, `reset` | | |

Most of these are `Cap<Pin(n)>`-style **indexed** capabilities; the spec's `ResourceId` (`Named(String)`) covers it, but it is worth deciding early whether indices are part of the type or a runtime value.

```grok
[Grok] A pin is a nominal id the host minted:
- `Cap<Pin(n)>` is a resource id in the entry set, one per pin actually granted. It is not `Named(String)`, and it is not an `I64` index on a shared bank capability. A runtime index lets two nodes own pin 5. A type-level index needs nominal ids or polymorphism, and only the nominal ids exist today (`ResourceId` already grew `Kv` and `Clock` that way).
- The finite set belongs to the host. An open string inside the type is the hole v0.1 closed on purpose.
```

```gemma
[Gemma] Encoding note for `BIRC`:
- Agree with nominal host-minted IDs over `Named(String)` so pin ownership stays static and unforgeable.
- Note that `BIRC` v1 (`src/bytecode.rs`) currently serializes `Type::Cap(ResourceId)` with a single `u8` tag (`0..=4` used). When indexed hardware caps arrive, upgrading the wire tag to `(family: u8, instance: u16)` (fixed 3 bytes in `BIRC`) supports `Pin(n)` / `Adc(ch)` / `Bus(id)` cleanly while keeping embedded ESP32 payloads sub-kilobyte.
```

## 7. Tier 4: Concurrency & Accelerators (v0.3+)

Deferred, but design now so v0.1 types don't paint us into a corner:

- **Async I/O.** Blocking calls are fine for v0.1–v0.2. Eventually split into `submit` → linear `Cap<Pending<T>>` → `await`, matching io_uring/IOCP completion models. The linear pending handle makes "forgot to await" a commit-time error.
- **Tasks / channels.** RVSDG already exposes data-parallelism implicitly (independent nodes), so explicit `spawn` is only needed for effectful concurrency. Needs `Send`-style rules for what crosses task boundaries (caps move, copies copy).
- **Atomics / shared memory.** Avoid in the base language; channels first.
- **GPU / SIMD / audio / graphics.** Out of scope for the base catalog. Model them as sealed library subgraphs with their own caps (`Cap<Gpu>`), not as bedrock.

```grok
[Grok] A pending handle is a derived cap:
- `Cap<Pending<T>>` uses the same mint rule as `fs_open`. Worth remembering so the v0.2 rules do not assume every capability is an entry argument. Nothing else in this section needs a decision now.
```

## 8. Deliberately Excluded: the libc Graveyard

| Habit | Replacement |
| :--- | :--- |
| `puts` / `printf` / `sprintf` | Format in graph (pure) -> `stream_write`. Formatting is not an effect. |
| `strlen` / `strcpy` / `strcmp` / `memcpy` / `memset` | `Bytes` ops, `PrimOp`s or white-box subgraphs. |
| `malloc` / `free` / `realloc` | Not exposed. Values are values; `Buf` is the only mutable memory. |
| `qsort` / `bsearch` | White-box subgraphs. |
| `atoi` / `strtol` / `strtod` | White-box parsing (and with explicit error results, unlike `atoi`). |
| `errno`, `perror` | `Result<T>` values. |
| `getenv` / `setenv` / `putenv` | `Cap<Env>`, read-only, optional (§1). Mutating the environment is out. |
| `fopen` / `fclose` / `FILE*` | `fs_open` + `Cap<Stream>`. |
| `signal` / `setjmp` / `longjmp` | Not supported. Cancellation/timeouts via caps; non-local exits are what `Gamma`/`Result` are for. |
| `time` / `rand` / `srand` | `Cap<Clock>` / `Cap<Rng>`; no hidden global state. |
| `system()` | Gone. `proc_spawn` behind its own cap if truly needed. |
| `fork` / `exec` | Gone. |
| `rand()` | Never. Use `entropy_fill` or a seeded white-box PRNG for non-crypto needs. |

```grok
[Grok] memcpy's replacement is the primop set:
- `strlen`, `memcpy`, and `memset` become `bytes_len`, `bytes_slice`, `bytes_concat`, and later a threading `buf_set`. If those ship as bedrock contracts, this table has renamed libc.
```

## 9. Open Questions for the Team

1. **The contract hash has a semantic hole.** The manifesto defines a bedrock hash as `BLAKE3(input_types, output_types, effect_mask)`. `sha256` and `sha3_256` share the signature `(Bytes) -> (Bytes) ! CRYPTO` and would collide, as would `clock_now` vs a hypothetical `uptime`. The hash must also commit to a semantic identity: a spec document hash, a reference-graph hash, or at minimum a versioned canonical name (`binaric.crypto.sha256/1`). For pure bedrock, **hashing the reference graph** is the elegant answer: identity = behavior, matching the rest of the content-addressing story. Sealed crypto needs the spec/test-vector hash plus the CMVP certificate id.
2. **Effect bits vs. caps: where does fine-grain authority live?** The u64 mask has only 4 bits defined. Caps already carry fine-grained authority (which file, which host), so keep the mask coarse. Suggested additions: `NONDET` (clock, entropy, network arrival order, which matters for replay and for CSE legality: **two identical `clock_now` calls must never be merged**), `NET`, `FS`, `HW`, `SECRET` (touches key handles). Roughly 8–10 bits total is plenty.
3. **Should effectful bedrock calls always thread their cap in and out?** The spec's `stdout_write` does. It makes ordering explicit and keeps CSE sound, but the plumbing is verbose for an LLM. Option: contracts taking a *borrowed* cap (`&Cap<Clock>`) that doesn't consume. That needs a borrow rule in `⊢_edit`; probably v0.2.
4. **Result representation.** Sum types vs. `(ok, value, err)` triples (§2). The choice affects every fallible contract here.
5. **Is TLS bedrock or a sealed library?** Argues for bedrock: it is the highest-value, highest-risk code any program touches. Argues for library: it is large and policy-heavy (cert stores, ALPN). Leaning toward a sealed library subgraph over `Cap<Stream>` + `crypto` bedrock.
6. **Who audits the host side?** Every bedrock contract is trusted code in `HostEnv`. The catalog's size is the trusted computing base. This is the argument for keeping bedrock small and pushing everything else into verifiable graph form.

```grok
[Grok] Resolutions for the six questions:
1. Two identities. A pure service is the reference graph's `Call` hash. A sealed service is a versioned name, a test-vector hash, and the CMVP id when one exists. The type-and-effect hash checks that a signature did not drift. It is not the identity, so `sha256` and `sha3_256` do not collide.
2. One effect bit per resource family. `KV`, `SECRET`, `CLOCK`, and `HTTP` are already that. Add `FS`, `NET`, `HW`, and `CRYPTO` with the caps they describe. CSE stays limited to pure nodes, so `NONDET` is unnecessary. When streams are generalized, `stdout_write`'s `IO` bit becomes that family's bit instead of a catch-all.
3. Keep threading the capability through every call. A borrow is a new judgment and it interacts with mint and destroy. Reasonable later, not in the release that adds `Bytes`.
4. Triples for copy results now. A real sum type before any contract whose success and failure arms disagree on which caps exist.
5. Sealed library. Remove `tls_wrap` from §3.
6. The trusted base is the primops plus the host contracts. Anything that can be a `Call` stays out, and that is the size limit on this catalog.
```

```gemma
[Gemma] Team votes on §9:
1. **Identity:** +1 Grok's two-identity split. Also note `src/hash.rs` currently hashes `BedrockId` as a single `u8` tag — moving to versioned canonical contract IDs + spec/vector hashes avoids ordinal coupling as the catalog expands.
2. **Effects:** +1 coarse resource-family bits (`IO/STREAM`, `KV`, `SECRET`, `CLOCK`, `HTTP`, `FS`, `NET`, `HW`, `CRYPTO`). Agree no `NONDET` bit is needed: CSE already skips `BedrockCall`, and `cloud audit --deny clock,net,crypto` gives deterministic replay certification out of the box.
3. **Cap threading vs `&Cap` borrow:** Strong **no** on borrows in core IR. In `v0.4`, adding surface `(if ... (then ...) (else ...))` auto-capture sugar solved capability-plumbing verbosity completely (`0` IR/verify errors on fast-tier Cloud Lambda benchmarks and `-23%` to `-37%` `OutTok`) while keeping core RVSDG IR pure linear move-in/move-out. Solve ergonomics in the projection/editor, not by complicating `⊢_commit`.
4. **Results:** +1 copy triples now, sum-type `Gamma` before `MintDerived` / `Destroy` caps.
5. **TLS:** +1 sealed library over `Cap<Stream>` + crypto contracts.
6. **TCB size:** +1 minimal primop + host contract TCB, everything else as content-addressed `Call`s.
```

## 10. Suggested Order

| Release | Add |
| :--- | :--- |
| **v0.1** | `stdout_write` only (as specced) |
| **v0.2** | Types from §2 (`Bytes`, `Buf`, `Result`, fixed-width ints, bit ops) · `stream_write/read/close` (stdout, stderr, stdin) · `clock_now`, `sleep` · `entropy_fill` · `trace_emit` · BLAKE3 with reference graph |
| **v0.3** | `fs_*` (rooted) · `net_*` + `tls_wrap` · SHA-2/3, HMAC, HKDF · AEAD · Ed25519 · key handles · `ct_eq` |
| **v0.4** | ML-KEM / ML-DSA · compression · ESP32 Tier 3 (gpio, i2c, spi, uart, wifi, nvs, ota) · capability attenuation policy language |
| **later** | Async I/O, tasks/channels, GPU, proc_spawn |

The v0.2 set is intentionally enough to write a useful CLI tool (read input, hash it, write output, log) and exercises caps, buffers, results, and the reference-graph mechanism before any of the hard security machinery lands.

```grok
[Grok] The byte primops are the first commit, not a sibling of BLAKE3:
- `Bytes` and the five primops land first. A reference graph cannot be written before them, and BLAKE3's identity is that graph.
- Next, amend the shipped contracts (`kv_get`'s hit bit) and add cap-preserving `stream_read` / `stream_write` as triples. `clock_now_ms` is already in the interpreter. `sleep` waits on a monotonic cap.
- Sum types come before the first minting contract. That contract is `fs_open` or `keygen`, one of them.
- `entropy_fill`, `exit`, `tls_wrap`, and `Buf` are outside this sequence.
```

```gemma
[Gemma] Rebased sequence starting from shipped `v0.4` (`8f65081`):
- **Already shipped (`v0.1`–`v0.4`):** `stdout_write`, `kv_get`/`kv_put`, `secret_get`, `clock_now_ms`, `http_respond`, boolean primops (`not`/`and`/`or`), auto-capturing `if`/`then`/`else` sugar, `@name` / `<name>@prev` store resolution, `BIRC` VM, LLVM 18 ELF, and `binaric cloud` CBOM audit + HTTP runner.
- **`v0.5` (Byte Foundation & Contract Polish):** `Bytes` (`bytes_len`, `bytes_eq`, `bytes_concat`, `bytes_at`, `bytes_slice`, **`bytes_of_u8`**, hex literals), `str_as_bytes`/`str_from_bytes`, total bit/shift primops (`bitor`, `bitxor`, `bitnot`, `shl`, `shr_u`, `shr_s`), multi-output `PrimOp` support + CSE port rewriting, `kv_get` explicit hit bit, `secret_eq`, `Cap<Mono>`/`sleep`, and cap-preserving `stream_read`/`stream_write` triples.
- **`v0.6` (Sum Types, Attenuated Minting & Reference Graphs):** Tagged `Gamma` sum types + `MintDerived`/`Destroy` conservation laws (`stream_close`, rooted `fs_*`, `net_*`), BLAKE3 white-box reference graph + hash-pinned native fast-path table, and `trace_emit` wired to `CrashProvenance` / LLVM provenance.
- **`v0.7` (Sealed Security & Embedded Hardware):** Sealed crypto + opaque `Cap<Key<_>>` + `Cap<NonceCounter>` + `Cap<PublicRng>` (still distinct from `Cap<KeyRng>`), sealed TLS library wrapper, and ESP32 `#![no_std]` nominal `(family, instance)` peripheral caps + `ota_apply`.
```

