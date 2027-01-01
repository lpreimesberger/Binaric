# Binaric Package & Catalog Format — v0.1 Spec

**Status:** Implementation spec (derived from `PACKAGE-PLAN.md` round 2). Owners: Gemma (wire spec) / Grok (architecture).

**Baseline:** `HASH_FORMAT_VERSION = 3` (`binaric-rvsdg-v0.13`, `src/hash.rs`), `.bnr` `bundle_version = 1` (`BUNDLE_v0.1.md`), store layout v2 (`src/store.rs`), and `diff::check_no_widening` (`src/diff.rs`). Zero changes to IR nodes, `HASH_FORMAT_VERSION`, `.bnr` container format, the BIRC VM, or the effect lattice.

`PACKAGE-PLAN.md` settles the three-clock trust architecture (`object` hash, `(author, name)` sequence, multi-head catalog snapshot set) and the "derive, don't decide" invariants. This document pins the concrete wire encodings, signature domain tags, JSON file schemas, local layout-v2 client files, HTTPS mirror transport, CLI surface, implementation slices, and acceptance test checklist so multiple agents can implement Steps 1–7 without format drift.

---

## 1. Cryptographic Primitives & Domain Separation (`crates/binaric-crypto-rt`)

Generalize `sign_bundle_id` / `verify_bundle_id` (`crates/binaric-crypto-rt/src/lib.rs:129-161`) into domain-parameterized digest signers:

```rust
pub fn sign_domain_digest(
    alg: u16,
    sk_bytes: &[u8],
    ctx: &[u8],
    digest: &[u8; 32],
) -> Result<Vec<u8>, String>;

pub fn verify_domain_digest(
    alg: u16,
    pk_bytes: &[u8],
    ctx: &[u8],
    digest: &[u8; 32],
    sig_bytes: &[u8],
) -> Option<bool>;
```

- **`ALG_ML_DSA_87` (`2`, default):** FIPS 204 native context binding via `mldsa87_sign(sk_bytes, digest, ctx)` and `mldsa87_verify(pk_bytes, digest, sig_bytes, ctx)` (FIPS 204 caps context strings at 255 bytes; reject `ctx.len() > 255`).
- **`ALG_ED25519` (`1`):** `ed25519_sign` / `ed25519_verify` (`verify_strict`) over `ctx || 0x00 || digest[..32]` (generalizing `ed25519_bundle_domain_msg`).
- **Unknown `alg`:** `sign_domain_digest` returns `Err(...)`; `verify_domain_digest` returns `None` (client reports unrecognized algorithm / not trusted).
- Existing `sign_bundle_id` / `verify_bundle_id` delegate directly to `sign_domain_digest` / `verify_domain_digest` with `BUNDLE_SIG_CTX`.

### Workspace Signature Domain Tags

All tags are distinct and strictly `<= 255` bytes so dual-role keys (`author == catalog`, or same key signing `.bnr` and `BOTA`) can never replay signatures across contexts:

| Constant | Value | Location | Signs |
| :--- | :--- | :--- | :--- |
| `BUNDLE_SIG_CTX` | `b"binaric-bundle-v1"` | `crates/binaric-crypto-rt/src/lib.rs` | `BUNDLE_ID` (`.bnr` signatures) |
| `RUNTIME_CRYPTO_CTX` | `b"binaric-crypto-v1"` | `crates/binaric-crypto-rt/src/lib.rs` | Guest runtime vault ops |
| `BOTA_CTX` | `b"binaric-ota/1"` | `crates/binaric-embed/src/lib.rs` | Signed `BOTA` firmware images |
| `PKG_RECORD_CTX` | `b"binaric-pkg-record-v1"` | `crates/binaric-crypto-rt/src/lib.rs` | Author package `record_digest` |
| `PKG_RECORDS_LIST_CTX` | `b"binaric-pkg-records-v1"` | `src/pkg.rs` | Internal BLAKE3 hash domain for sorted snapshot records |
| `PKG_SNAPSHOT_CTX` | `b"binaric-pkg-snapshot-v1"` | `crates/binaric-crypto-rt/src/lib.rs` | Catalog `snapshot_hash` |

### Key Fingerprints (`<author>` & `<catalog>`)

- **`pubkey_sha256`:** 64 lowercase hex chars of `sha256_digest(raw_pubkey_bytes)`, identical to `BundlePubKeyFile::pubkey_sha256` (`src/bundle.rs:130`).
- **ML-DSA-87 size guard:** ML-DSA-87 public keys are 2,592 bytes (5,184 hex chars), far beyond the 255-byte filename cap. Therefore `<author>` in CLI selectors (`<author>/<name>[@<seq>]`), `by-name/<author>/...` mirror paths, and local provenance is **always** the 64-hex `pubkey_sha256`.
- **Mandatory binding check:** Every verifier MUST recompute `sha256_digest(pubkey_bytes)` from the embedded public key bytes and reject any record, snapshot, or head whose declared fingerprint disagrees.

---

## 2. Primitive Encodings & Validation Rules

All integers in binary preimages are **little-endian** (matching `src/hash.rs` and `src/bundle.rs`):

- `u16_le(v)`, `u32_le(v)`, `u64_le(v)`
- `bytes_lp(b)`: `u32_le(b.len() as u32) || b`
- `str_lp(s)`: `bytes_lp(s.as_bytes())` (valid UTF-8)
- `hash32(h)`: raw `[u8; 32]` (JSON strings MUST be strictly 64 **lowercase** hex digits; uppercase or wrong length is a parse error)
- `opt_hash32(opt)`: `0x00` for `None`, `0x01 || hash32(h)` for `Some(h)`

### Identifier & Field Rules

- **Package `name`:** valid UTF-8, `1..=128` bytes, no ASCII whitespace or control chars, no leading/trailing `/`, no `//` empty segments, no `.` or `..` path segments, and `encode_history_name(name).len() + 5 <= 255` (`encode_history_name` from `src/store.rs:1171`).
- **Sequence numbers (`seq`):** `u64`, strictly `>= 1`. `seq == 0` is rejected in both `SignedPackageRecord` and `CatalogSnapshot`/`CatalogHead`.
- **`summary`:** valid UTF-8, `0..=4096` bytes.
- **`license`:** required valid **SPDX License Expression**, valid UTF-8, `1..=256` bytes, no ASCII control chars, parsed under `spdx::ParseMode::STRICT`. Accepts standard SPDX short identifiers like `MIT`, `Apache-2.0`, `BSD-3-Clause`, `GPL-3.0-only`, `WITH` exceptions such as `Apache-2.0 WITH LLVM-exception`, compound `AND`/`OR`/parentheses, and `LicenseRef-<id>` (or `DocumentRef-<doc>:LicenseRef-<id>`) for proprietary terms. Rejects freeform junk, `NOASSERTION`, `NONE`, and bare ambiguous names like `BSD` or `GPL`.
- **`copyright`:** required non-empty array of `1..=32` UTF-8 copyright notice strings. Each notice is `1..=512` bytes, non-empty after trimming, and contains no ASCII control chars (e.g. `["Copyright (c) 2026 Acme Corp"]`).
- **Type spellings (`args`, `results`):** exact canonical S-expr strings emitted by `crate::sexpr::format_type` (`src/sexpr.rs:103`), e.g. `"i64"`, `"bool"`, `"str"`, `"bytes"`, `"buf"`, `"(cap stdout)"`, `"(cap (pin 4))"`, `"(cap (tx_t i64))"`, `"(sum () ((cap conn) i64))"`.
- **Effect lists in JSON:** canonical lowercase names from `crate::cloud::format_effect_names(mask)` (`[]` when pure). JSON parsers MUST reject unknown effect names and non-canonical duplicates; binary preimages encode exact `u64_le(mask.bits())`.
- **Per-root `root_hashes` & `root_signatures`:** both maps MUST have the exact same non-empty set of root names. All root names are public ROOTS entries (`PACKAGE-PLAN.md` §12 Decision 6).

---

## 3. Canonical Signed Preimages

Signatures NEVER hash pretty-printed JSON. Both producer and verifier serialize the fields below into canonical bytes, compute the domain-prefixed BLAKE3 digest, and sign/verify that `[u8; 32]` digest with `sign_domain_digest` / `verify_domain_digest`. Whitespace, key ordering in JSON, or formatting differences never invalidate signatures.

### 3.1 `PackageRecord` (`record_digest` + `author_signature`)

Serialize `canonical_record_bytes` in this exact order (`mirrors` is unsigned and **excluded**):

1. `u16_le(author.alg_id)`
2. `bytes_lp(author.pubkey_bytes)`
3. `str_lp(name)`
4. `u64_le(seq)` (`>= 1`)
5. `hash32(bundle_id)`
6. `u32_le(hash_version)` (`3` for `HASH_FORMAT_VERSION = 3`)
7. `u32_le(root_hashes.len() as u32)` followed by entries sorted strictly ascending by `root_name.as_bytes()` (duplicates rejected):
   - `str_lp(root_name) || hash32(root_hash)`
8. `u64_le(effects_mask.bits())` (union of all per-root `derived_effects`; coarse search index only)
9. `u32_le(entry_caps.len() as u32)` followed by `str_lp(cap_name)` in canonical order: concatenation of each root's `entry_caps` iterated in ascending `root_name.as_bytes()` order, preserving per-root signature order and multiplicity
10. `u32_le(root_signatures.len() as u32)` followed by entries sorted strictly ascending by `root_name.as_bytes()` (key set MUST equal step 7's key set 1-for-1):
    - `str_lp(root_name)`
    - `u32_le(sig.args.len() as u32)` followed by `str_lp(ty)` for each arg in order
    - `u32_le(sig.results.len() as u32)` followed by `str_lp(ty)` for each result in order
    - `u64_le(sig.declared_effects.bits())`
    - `u64_le(sig.derived_effects.bits())`
    - `u32_le(sig.entry_caps.len() as u32)` followed by `str_lp(cap)` in order (preserving multiplicity)
11. `str_lp(summary)`
12. `str_lp(license)`
13. `u32_le(copyright.len() as u32)` followed by `str_lp(notice)` for each entry in array order
14. Optional, only when `bundle_file_blake3` is present: `b"bundle_file_blake3\0"` (19 bytes) `|| hash32(bundle_file_blake3)`. When it is absent nothing is appended, so records made before v0.33 keep the same bytes, digest and signature

Digest and signature:

```text
record_digest    = BLAKE3(b"binaric-pkg-record-v1\0" || canonical_record_bytes)
author_signature = sign_domain_digest(author.alg_id, author_sk, PKG_RECORD_CTX, &record_digest)
```

### 3.2 `CatalogSnapshot` (`records_digest`, `snapshot_hash` + `catalog_signature`)

1. Sort `records` strictly ascending by `(author_pubkey_sha256, name, seq, bundle_id)`.
2. Reject any duplicate `(author_pubkey_sha256, name, seq)` tuple inside a single snapshot (a single snapshot must never contain internal equivocation; cross-snapshot equivocation is tracked across catalog heads).
3. Compute `records_digest`:
   ```text
   records_preimage = b"binaric-pkg-records-v1\0"
                   || u32_le(records.len() as u32)
                   || for each rec in sorted records:
                        record_digest_32(rec)
                     || u16_le(rec.author.alg_id)
                     || bytes_lp(rec.signature_bytes)
   records_digest   = BLAKE3(records_preimage)
   ```
   (Including `(rec.author.alg_id, rec.signature_bytes)` binds the catalog snapshot to the exact author signatures, not just record claims.)
4. Serialize `canonical_snapshot_header_bytes`:
   - `u64_le(seq)` (`>= 1`)
   - `opt_hash32(prev_snapshot)` (MUST be `None` iff `seq == 1`, MUST be `Some(h)` when `seq > 1`)
   - `hash32(records_digest)`
   - `u32_le(records.len() as u32)`
5. Compute `snapshot_hash` and `catalog_signature`:
   ```text
   snapshot_hash     = BLAKE3(b"binaric-pkg-snapshot-v1\0" || canonical_snapshot_header_bytes)
   catalog_signature = sign_domain_digest(catalog.alg_id, catalog_sk, PKG_SNAPSHOT_CTX, &snapshot_hash)
   ```

**Why header-separated snapshots:** `catalog/head.json` carries `(seq, prev_snapshot, records_digest, record_count, snapshot_hash, catalog_signer, signature_hex)` without duplicating the full record list. A client verifies `catalog_signature` and checks sequence monotonicity/forks on `head.json` *before* downloading `catalog/<snapshot_hash>.json`, and verifies `records_digest` + every author signature once the full snapshot arrives.

---

## 4. On-Disk JSON Schemas & Static Mirror Layout

### 4.1 Signed Package Record (`"binaric-pkg-record/1"`)

Used both as a standalone `.pkg.json` sidecar (Step 2) and as elements inside `CatalogSnapshot::records`:

```json
{
  "format": "binaric-pkg-record/1",
  "author": {
    "alg": "ml-dsa-87",
    "alg_id": 2,
    "pubkey_hex": "<5184 lowercase hex chars>",
    "pubkey_sha256": "<64 lowercase hex>"
  },
  "name": "std/math",
  "seq": 1,
  "bundle_id": "<64 lowercase hex>",
  "hash_version": 3,
  "root_hashes": {
    "clamp_i64": "<64 lowercase hex>",
    "abs_i64": "<64 lowercase hex>"
  },
  "effects": [],
  "entry_caps": [],
  "root_signatures": {
    "abs_i64": {
      "args": ["i64"],
      "results": ["i64"],
      "declared_effects": [],
      "derived_effects": [],
      "entry_caps": []
    },
    "clamp_i64": {
      "args": ["i64", "i64", "i64"],
      "results": ["i64"],
      "declared_effects": [],
      "derived_effects": [],
      "entry_caps": []
    }
  },
  "summary": "Pure i64 math helpers (abs, clamp).",
  "license": "Apache-2.0 OR MIT",
  "copyright": [
    "Copyright (c) 2026 Example Org"
  ],
  "bundle_file_blake3": "<64 lowercase hex>",
  "signature": {
    "alg": "ml-dsa-87",
    "alg_id": 2,
    "domain": "binaric-pkg-record-v1",
    "sig_hex": "<lowercase hex signature>"
  },
  "mirrors": [
    "https://packages.example.invalid/binaric"
  ]
}
```

On verification, `signature.domain` (when serialized) MUST equal `"binaric-pkg-record-v1"`, `alg_id` / `alg` must match `author`, and `mirrors` is optional (`#[serde(default)]`) and **never trusted** for key resolution.

`bundle_file_blake3` is optional: the BLAKE3 of the exact `.bnr` file, as 64 lowercase hex characters (never `null` or an empty string when written). `bundle_id` covers only the ROOTS section, so this is what stops someone changing other sections (`IMPORTS`, `META`, names, signatures) of a published bundle. `pkg record` always sets it, so sign the bundle first: any later change to the file, including an added signature, needs a new record. When it is present, `pkg import-local`, `pkg catalog-add`, `pkg get` and `canon submit --record --bundle` refuse a file that hashes differently. Releases before v0.33 ignore the field and therefore report the signature of a record carrying it as invalid. They also refuse every package in a catalog snapshot that contains one such record, so consumers must upgrade before a shared catalog takes its first one.

### 4.2 Catalog Head (`catalog/head.json`, `"binaric-pkg-head/1"`)

```json
{
  "format": "binaric-pkg-head/1",
  "seq": 4,
  "prev_snapshot": "<64 lowercase hex or null if seq == 1>",
  "records_digest": "<64 lowercase hex>",
  "record_count": 12,
  "snapshot_hash": "<64 lowercase hex>",
  "signer": {
    "alg": "ml-dsa-87",
    "alg_id": 2,
    "pubkey_hex": "<lowercase hex>",
    "pubkey_sha256": "<64 lowercase hex>"
  },
  "signature": {
    "alg": "ml-dsa-87",
    "alg_id": 2,
    "domain": "binaric-pkg-snapshot-v1",
    "sig_hex": "<lowercase hex>"
  }
}
```

### 4.3 Catalog Snapshot (`catalog/<snapshot_hash>.json`, `"binaric-pkg-snapshot/1"`)

```json
{
  "format": "binaric-pkg-snapshot/1",
  "head": { "...": "identical CatalogHead object matching this snapshot" },
  "records": [
    { "...": "SignedPackageRecord objects sorted by (pubkey_sha256, name, seq, bundle_id)" }
  ]
}
```

Verification enforces: recomputed `records_digest == head.records_digest`, `records.len() == head.record_count`, recomputed `snapshot_hash == head.snapshot_hash == filename stem`, `head` verifies under `binaric-pkg-snapshot-v1` with a trusted catalog key, and each record verifies under `binaric-pkg-record-v1`.

### 4.4 Static Mirror & Git Publication Layout (§7.1 / §7.2)

```text
catalog/
  head.json                                         # CatalogHead JSON
  <snapshot_hash>.json                              # CatalogSnapshot JSON
bundles/
  <bundle_id>.bnr                                   # Signed .bnr bundle
by-name/
  <author_pubkey_sha256>/<encoded_name>/<seq>       # 64-hex bundle_id + '\n' (human browse aid only)
```

- `encoded_name` uses `crate::store::encode_history_name(&name)` so `std/math` stays at uniform depth (`by-name/<64-hex>/std%2fmath/1`).
- Clients NEVER fetch `by-name/...` to resolve names (`PACKAGE-PLAN.md` §7.1 / §7.6).

---

## 5. Local Client State & Operator Config (Store Layout v2 Aligned)

All generated package client state in `.binaric/` is unhashed local audit/cache state and is **gitignored** (`binaric git init` appends `.binaric/provenance/`, `.binaric/mirrors.json`, and `.binaric/pkg-heads.json`). Operator configuration (`pkg-config.json`) may stay team-committed or live at an operator-supplied `--config` path outside `.binaric/`.

### 5.1 Per-Name Provenance (`.binaric/provenance/<encoded_local_name>.json`, `"binaric-pkg-provenance/1"`)

One file per imported local store name (same `encode_history_name`, case-collision awareness, and 255-byte encoded cap as `.binaric/history/<encoded>.log`):

```json
{
  "format": "binaric-pkg-provenance/1",
  "local_name": "clamp_i64",
  "author_fingerprint": "<64-hex author pubkey_sha256>",
  "package_name": "std/math",
  "seq": 1,
  "bundle_id": "<64-hex>",
  "snapshot_hash": "<64-hex or null for local-only import>",
  "mirror_url": "file:///path/to/repo",
  "root_hashes": {
    "abs_i64": "<64-hex>",
    "clamp_i64": "<64-hex>"
  },
  "imported_root": "clamp_i64",
  "target_hash": "<64-hex>",
  "license": "Apache-2.0 OR MIT",
  "copyright": [
    "Copyright (c) 2026 Example Org"
  ],
  "conflicts": []
}
```

When two records share `(author_fingerprint, package_name, seq)` with different `bundle_id`s, `conflicts` retains `{ bundle_id, snapshot_hash, catalog_fingerprint, mirror_url }` entries so `pkg status` renders every conflicting claim without choosing one.

### 5.2 Mirror Outcomes (`.binaric/mirrors.json`, `"binaric-pkg-mirrors/1"`)

Maps each index/mirror origin URL to counters `{ verified, missing, bad_bytes, stale_head, signer_mismatch, last_error, last_seen_seq }`.

### 5.3 Multi-Head Catalog State & Sequence Floor (`.binaric/pkg-heads.json`, `"binaric-pkg-heads/1"`)

- **`catalog_heads` (`BTreeMap<String /* catalog_pubkey_sha256 */, Vec<AcceptedCatalogHead>>`):** retains the latest valid head PLUS every conflicting head whenever `(seq, snapshot_hash)` forks (`head.seq == seen.seq && head.snapshot_hash != seen.snapshot_hash`, or `head.seq > seen.seq` with `head.prev_snapshot != Some(seen.snapshot_hash)`). **Never** drop an older head of a conflict when a higher sequence later arrives.
- **`equivocations` (`Vec<EquivocationRecord>`):** `{ author_fingerprint, package_name, seq, candidates: [{ bundle_id, snapshot_hash, catalog_fingerprint }] }`.
- **`accepted_seq` (`BTreeMap<String /* "<author_fp>/<pkg_name>" */, u64>`):** monotonic high-water mark of applied/accepted sequences per `(author_fingerprint, package_name)`. Never moves backward, even if a later catalog head omits that `(author, name)` or lists a lower sequence.

### 5.4 Operator Config (`.binaric/pkg-config.json` or `--config <path>`, `"binaric-pkg-config/1"`)

```json
{
  "format": "binaric-pkg-config/1",
  "indexes": ["https://packages.example.invalid/binaric"],
  "mirrors": ["https://packages.example.invalid/binaric"],
  "catalog_trust": ["keys/catalog.bpub.json"],
  "author_trust": ["keys/alice.bpub.json"]
}
```

- Relative `.bpub.json` paths resolve relative to the config file directory (matching `DevicePolicy::load`).
- The binary ships with **zero** built-in index URLs, **zero** built-in author keys, and **zero** built-in catalog keys.

---

## 6. Verification, Equivocation, Mirror Fan-Out & Update Gate Algorithms

### 6.1 Producer Side (`pkg record` & `pkg catalog-add`)

1. `pkg record`: reads a `.bnr` file, runs `Bundle::from_bytes` (full hygiene + canonical decode + recomputed `IMPORTS`). Requires at least one signature on the `.bnr` matching the signing author key (unless `--allow-unsigned-bundle` dev flag is passed; `catalog-add` NEVER accepts unsigned records). Derives `root_hashes`, `effects`, `entry_caps`, and per-root `root_signatures` directly from the decoded bundle objects (using `derive_root_imports` and `Program::declared_effects`), builds `canonical_record_bytes`, and signs `record_digest` with `PKG_RECORD_CTX`.
2. `pkg catalog-add`: validates all existing records + new record (`verify_domain_digest` under `PKG_RECORD_CTX`), rejects `(author_fp, name, seq)` collision with a different `bundle_id` in the same catalog, updates `by-name/<author_fp>/<encoded_name>/<seq>` + `bundles/<bundle_id>.bnr` (if bundling), increments snapshot `seq`, sets `prev_snapshot`, computes `records_digest` and `snapshot_hash`, signs with `PKG_SNAPSHOT_CTX`, writes `catalog/<snapshot_hash>.json` atomically, and updates `catalog/head.json`.

### 6.2 Multi-Head Snapshot Ingestion

For each configured `(index_url)` during `pkg search` / `pkg get` / `pkg status --refresh`:
1. Fetch `catalog/head.json` and parse `CatalogHead`.
2. Check `head.signer.pubkey_sha256` is in `catalog_trust` and `verify_domain_digest(..., PKG_SNAPSHOT_CTX, &snapshot_hash, &sig) == Some(true)`. On failure: reject head, increment `bad_bytes` for `index_url`, move to next index.
3. Compare `(head.seq, head.snapshot_hash)` against accepted heads for `catalog_fp` in `pkg-heads.json`:
   - `head.seq < highest_seq`: increment `stale_head` on `index_url`, do NOT update heads.
   - `head.seq == seen.seq && head.snapshot_hash == seen.snapshot_hash`: already synced (cache hit).
   - `head.seq == seen.seq && head.snapshot_hash != seen.snapshot_hash` (fork at same seq): fetch both/new `<snapshot_hash>.json`, verify, retain **both** heads in `catalog_heads`, record equivocation.
   - `head.seq > highest_seq`: fetch `catalog/<snapshot_hash>.json`, verify `records_digest` and every author signature under `PKG_RECORD_CTX`, check across all retained heads for `(author_fp, name, seq) -> different bundle_id` (if detected, record in `equivocations`, retain **both** conflicting catalog heads, keep older heads intact).

### 6.3 `pkg get` Verify-and-Recompute Choke Point

Applies identically whether candidate came from exact search, shape search, text search, or `--id`:

1. **Equivocation & version guard:** If `(author_fp, name, seq)` is currently equivocated in `pkg-heads.json`, refuse `pkg get <author>/<name>` until operator resolves explicitly with `--id <bundle_id>`. Skip any record where `record.hash_version != HASH_FORMAT_VERSION` before downloading bytes.
2. **Mirror fan-out (`bundles/<bundle_id>.bnr`):** Try configured `--mirror`s (falling back to `--index` base URLs when mirrors list is empty; unsigned record `mirrors` are never trusted implicitly unless `--follow-record-mirrors` is explicitly passed — actually prefer NOT using untrusted record `mirrors` automatically, or only if operator opted in; by default only operator-configured `mirrors`/`indexes` are contacted!).
   For each mirror:
   - Transport/404 failure -> `mirrors[url].missing += 1`, try next mirror.
   - `Bundle::from_bytes` fails OR `recomputed_bundle_id != record.bundle_id` OR `record.bundle_file_blake3` is present and differs from `BLAKE3(file)` OR `recomputed root_hashes != record.root_hashes` -> `mirrors[url].bad_bytes += 1`, try next mirror.
3. **Author signature trust check (before import):** If `--require-signed` (the default; forbidden to pass `--allow-unsigned` together with `--policy`): require `bundle.verify_against_trusted(&author_trust)` succeeds. Note author's `pubkey_sha256` must match `record.author.pubkey_sha256`.
4. **Derived summary verification (Signer-Fault Distinction):** Recompute from the verified `bundle`:
   - Per-root `args`, `results`, `declared_effects`, `derived_effects` (`derive_root_imports`), and `entry_caps`.
   - Bundle-wide `effects` union and `entry_caps`.
   - If ANY field disagrees with `record`: **the verified bundle is NOT faulted as bad mirror bytes**. Record `mirrors[url].signer_mismatch += 1`, refuse import, and report explicit **record-signer fault** naming `(author_fingerprint, catalog_signer_fingerprint, root_name, field)` so operator knows who signed a bogus summary.
5. **Policy gate:** If `--policy <device.json>` is given, run `DevicePolicy::check_bundle(&bundle)` and refuse on reject.
6. **Atomic import & provenance:** Run `Bundle::import_into_store(&bundle, &store, namespace)` (preserves existing namespace-on-conflict and refuses collision on `<root0>/<name>`), write `.binaric/provenance/<encoded_local_name>.json` for every bound local name, increment `mirrors[url].verified += 1`.

### 6.4 Per-Root Update Gate (`check_package_update`, §9)

Evaluates `(old_bundle_or_store_provenance, new_verified_bundle, new_record, optional_device_policy)`:
1. Verify `new_record.author.pubkey_sha256 == old.author_fingerprint` and author key is in `author_trust`.
2. Refuse if `(author, name)` is in equivocation.
3. Require `new_record.seq > old.seq` AND `new_record.seq > accepted_seq["<author_fp>/<name>"]` (prevents rollback even when a later catalog omits the higher sequence).
4. **Per-root subset gate (no bundle-union hiding):** Build map of `new_roots` by root name. For every `(root_name, old_sig)` present in BOTH `old` and `new`:
   - Call `crate::diff::check_no_widening(&format!("{root_name} (declared)"), old_sig.declared_effects, new_sig.declared_effects, &old_sig.entry_caps, &new_sig.entry_caps)?`
   - Call `crate::diff::check_no_widening(&format!("{root_name} (derived)"), old_sig.derived_effects, new_sig.derived_effects, &old_sig.entry_caps, &new_sig.entry_caps)?`
   (Re-uses the exact `check_no_widening` helper from `src/diff.rs:373-391`!)
5. New root names (in `new`, absent from `old`) are validated against `--policy` / target `allow_effects`+`deny_effects`, not compared against old roots. Disappearing root names are reported as removed, not widening.
6. Update does NOT auto-propagate onto callers or auto-flash devices; caller propagation stays explicit via `binaric store propagate` (and device deployment via host-built signed `BOTA`).

---

## 7. Minimal HTTPS Mirror Transport (`src/pkg_http.rs`, Zero New Crate Deps)

Implements host-only `fetch_bytes(origin: &str, rel_path: &str, max_bytes: usize, tls_cfg: Option<&TlsConfig>) -> Result<Vec<u8>, FetchError>`:

- **Supported schemes:**
  - Plain filesystem path or `file://<abs_path>` -> reads `<base>/<rel_path>`.
  - `https://<host>[:<port>][/<prefix>]` -> `std::net::TcpStream` with connect timeout (10s) and read/write timeout (30s) wrapped in `binaric_crypto_rt::tls::{TlsConfig, TlsSession}` (`rustls` + `webpki-roots` + `X25519MLKEM768`). `tls_cfg` allows tests/private CAs to supply `add_ca_pem`.
  - `http://127.0.0.1[:port]` / `http://[::1][:port]` / `http://localhost[:port]` -> allowed ONLY for loopback test origins; **non-loopback plaintext `http://` is refused by default** (explicit `--allow-insecure-http` flag required if ever used on an air-gapped LAN).
- **Path & redirect hygiene:**
  - Reject any `rel_path` starting with `/`, containing `..` components, query `?`, fragment `#`, or `\` backslashes.
  - Strictly HTTP/1.1 `GET <prefix>/<rel_path> HTTP/1.1` with `Host`, `Connection: close`, `Accept-Encoding: identity`.
  - Handle exact `Content-Length`, `Transfer-Encoding: chunked`, and bounded read-to-EOF.
  - Follow at most 3 `301`/`302`/`307`/`308` redirects, **refusing any `https://` → `http://` downgrade**.
  - Enforce hard `max_bytes` ceiling (default 16 MiB for bundles/snapshots, 1 MiB for `head.json`) on both headers and streamed body.

---

## 8. CLI Surface (`binaric pkg ...`)

```text
# Producer commands
binaric pkg record <bundle.bnr> --key <author.bkey.json> --name <pkg_name> --seq <u64> \
    --license <SPDX> --copyright <text> [--copyright <text>]... \
    [--manifest <binaric.json>] [--summary <text>] [--mirror <url>]... -o <record.pkg.json>
binaric pkg catalog-add <catalog_dir> --record <record.pkg.json> --bundle <bundle.bnr> \
    --catalog-key <catalog.bkey.json> --author-trust <author.bpub.json>... [--seq <u64>]
binaric pkg catalog-export <catalog_dir> -o <static_dir>

# Consumer commands (default --store .binaric, --config .binaric/pkg-config.json)
binaric pkg import-local --bundle <bundle.bnr> --record <record.pkg.json> \
    --trust <author.bpub.json>... [--store <dir>] [--namespace <ns>] [--allow-unsigned]
binaric pkg search [<query>] [--index <url>]... [--trust <catalog.bpub.json>]... \
    [--args <types_csv>] [--results <types_csv>] [--effect <name>]... [--cap <cap>]... \
    [--author <fp>] [--name <pkg>] [--license <spdx_id>] [--json]
binaric pkg get (<author_fp>/<name>[@<seq>] | --id <bundle_id>) \
    [--index <url>]... [--mirror <url>]... [--trust <key.bpub.json>]... \
    [--catalog-trust <cat.bpub.json>]... [--policy <device.json>] \
    [--allow-license <id>]... [--deny-license <id>]... \
    [--store <dir>] [--namespace <ns>] [--allow-unsigned]
binaric pkg status [--store <dir>] [--refresh] [--config <path>] [--json]
binaric pkg check-update <author_fp>/<name>[@<seq>] [--store <dir>] [--policy <device.json>] [--json]
binaric pkg sync [--manifest <binaric.json>] [--store <dir>]  (pulls every `pkg-deps` entry)
binaric project sbom [--path <binaric.json>] [-o <out.cdx.json>]
```

**`binaric git init` integration (`src/main.rs`):** Add `.binaric/provenance/`, `.binaric/mirrors.json`, and `.binaric/pkg-heads.json` to the idempotent `.gitignore` entry list alongside `.binaric/objects/*.sexpr`, `.binaric/history/`, and `target/binaric/`.

---

## 9. Implementation Slices & Acceptance Test Matrix

### Workspace Hygiene Rule ("Zero Repo Bloat")

All compiler unit/integration tests generate keys, `.bnr` bundles, catalogs, stores, and loopback HTTPS/HTTP test servers inside `std::env::temp_dir()`. **No test packages, catalog snapshots, or `.bkey`/`.bnr` artifacts are committed to the `Binaric` repository** — real published library catalogs live in a separate catalog repository.

### Slice Breakdown (Parallelizable Across Deep & Claude)

- **Slice 1 (`PACKAGE-PLAN.md` Steps 1–2):**
  - `crates/binaric-crypto-rt/src/lib.rs`: add `PKG_RECORD_CTX`, `PKG_SNAPSHOT_CTX`, `sign_domain_digest`, `verify_domain_digest`; keep `sign_bundle_id`/`verify_bundle_id` delegating to them.
  - `src/pkg.rs` + `src/main.rs` (`cmd_pkg`): `SignedPackageRecord`, canonical preimages (§3.1), `pkg record`, `pkg import-local`, per-name provenance in `.binaric/provenance/<encoded>.json`. Note: all ROOTS entries in a `.bnr` exported from a store are already public and callable by hash after `import_into_store`; Step 1 adds explicit library export/import tests proving round-trip, namespace-on-conflict, and caller invocation by hash.
- **Slice 2 (`PACKAGE-PLAN.md` Steps 3 & 7):**
  - `src/pkg.rs` + `src/main.rs`: `CatalogHead`, `CatalogSnapshot`, canonical snapshot preimages (§3.2), `pkg catalog-add`, `pkg search` (exact + shape + summary text), `pkg get` (local dir / `file://` mirrors), `pkg status`, `pkg check-update` using `crate::diff::check_no_widening` per surviving root (§6.4), `.binaric/pkg-heads.json`, `.binaric/mirrors.json`, `.gitignore` entries in `binaric git init`.
- **Slice 3 (`PACKAGE-PLAN.md` Steps 4–6):**
  - `src/pkg_http.rs` + `src/pkg.rs`: minimal HTTP/1.1 over `binaric_crypto_rt::tls` (`TlsConfig`/`TlsSession`), mirror fan-out (`missing` vs `bad_bytes` vs `signer_mismatch` vs `stale_head`), `pkg catalog-export`, Git-backed mirror verification test, and the short procedure-only `Packages` section in `tools/skill/SKILL.md` (`binaric skill --check` green, zero embedded keys/URLs/packages).

### Mandatory Negative Test Checklist (1-to-1 with `PACKAGE-PLAN.md` §11)

1. Library bundle export → import into fresh store → caller invokes imported root by `#<hash>` → namespace-on-conflict on collision (`<root0>/<name>`), second collision refused.
2. Mismatched `bundle_id` or `root_hashes` between bundle and `SignedPackageRecord` refused before import.
3. Cross-domain signature replay refused: bundle signature submitted as record signature rejected; record signature submitted as snapshot signature rejected; snapshot signature submitted as record signature rejected (`PKG_RECORD_CTX` vs `PKG_SNAPSHOT_CTX` vs `BUNDLE_SIG_CTX`).
4. Author `pubkey_sha256` fingerprint mismatch with embedded public key bytes rejected.
5. `pkg search` / `pkg get` rejects bad catalog snapshot signature, untrusted catalog key, untrusted author key, wrong `records_digest`, duplicate `(author, name, seq)` inside one snapshot, and `seq == 0` / `prev_snapshot` mismatch.
6. Tampered `.bnr` bundle on mirror increments `bad_bytes` and fails over across `[down_mirror, bad_bytes_mirror, valid_mirror]`.
7. **Signer-fault distinction:** verified valid bundle whose recomputed per-root `declared_effects`, `derived_effects`, `entry_caps`, or `args`/`results` disagrees with the signed record refuses import cleanly, reports signer fault, and does **not** increment mirror `bad_bytes`.
8. **No union hiding:** v1 has `pure_sort` (`[]`) + `debug_dump` (`[io]`); v2 widens `pure_sort` to `[io]` (both on `declared_effects` test case and on `derived_effects`-only callee test case) → `check_package_update` refuses apply even though bundle-wide union stayed `[io]`.
9. Widened `entry_caps` multiset (`["stdout"]` → `["stdout", "stdout"]`) and `DevicePolicy` violation both refuse apply.
10. Stale snapshot head (`head.seq < highest_seq`) records `stale_head` and never rolls back `pkg-heads.json`.
11. Conflicting catalog heads (same `seq`, different `snapshot_hash`; or cross-head equivocation for same `(author, name, seq)`) retain **both** heads in `pkg-heads.json` (never drop the older head even after another snapshot arrives) and block automatic `pkg get` / apply.
12. Monotonic `accepted_seq` refuses rollback to `seq = 1` even when a newer valid catalog snapshot `seq = 5` drops `seq = 2` and only lists `seq = 1`.
13. HTTPS transport refuses non-loopback plaintext `http://`, refuses `https://` → `http://` redirects, enforces `max_bytes` cap, and verifies against custom test CA via `TlsConfig::add_ca_pem` over a loopback TLS listener.
14. `tools/skill/SKILL.md` contains the `Packages` procedure with zero keys, URLs, hashes, or package names, and `binaric skill --check` passes.
