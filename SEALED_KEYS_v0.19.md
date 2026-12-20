# Binaric Sealed Keys & CNSA 2.0 Specification (v0.19)

**Status:** Draft specification — ready for implementation across Phases 19a, 19b, and 19c.
**Amends:** [`BEDROCK_CONTRACTS.md`](BEDROCK_CONTRACTS.md) §5 (Sealed Cryptography).
**Baseline:** `v0.18` (wire ops `0..=143`, `ResourceId::Args = Simple(27)`, `KeyAlg` `0..=3`, `HASH_FORMAT_VERSION = 3`).

---

## 1. Overview, Security Posture, and Compliance Floor

This specification defines Binaric's **CNSA 2.0 / FIPS 180-4 / FIPS 203 / FIPS 204** cryptographic additions and a **hardware-agnostic sealed key store** (`Cap<KeyStore>` + host-side `KeyProvider`).

Goals:
1. **CNSA 2.0 & FIPS 180-4 parity:** Add SHA-384, SHA-512, HMAC-SHA384, HMAC-SHA512, ML-KEM-1024 (FIPS 203 Level 5), and sealed HKDF derivation so Binaric programs meet modern high-assurance and regulated environment baselines.
2. **Zero raw key leakage:** Private signing keys, decapsulation keys, symmetric MAC/AEAD keys, and ML-KEM shared secrets **never enter Binaric `Bytes`, graph memory, or arenas**. Only opaque linear handles (`(cap key:<alg>)`) cross the graph boundary.
3. **Readable persistent key slots & hardware transparency:** Applications open named slots (for example `"jwt-2026-q1"` for `kid` rotation or `"webhook-stripe"`) via `Cap<KeyStore>`. The same unmodified Binaric graph runs transparently against software dev vaults, deterministic `file://` test vectors, Linux TPM 2.0 (`/dev/tpmrm0` and `swtpm`), PKCS#11 v3.2 HSMs, confidential compute enclaves (Intel TDX, AMD SEV-SNP, AWS Nitro Enclaves, ARM CCA), Cloud KMS, and MCU secure elements.
4. **Separate non-destructive release vs destructive zeroization:** `key_release_<alg>/2` flushes transient hardware handles (essential for TPM 2.0's 3-slot transient RAM) while preserving persistent keys; `key_destroy_<alg>/2` destroys ephemeral keys and refuses to delete persistent slots (still flushing the handle).
5. **Additive, zero hash breakage:** All additions append new `ResourceId`, `KeyAlg`, and `BedrockId` entries after `v0.18`. Existing committed graphs, BLAKE3 hashes, `.bnr` bundles, and `BIRC` images keep their exact bytes and semantics.

### Strict Classical Floor & Permanent Exclusions

Binaric **permanently excludes** the following algorithms from bedrock contracts:
- Elliptic curves: **P-256** (`secp256r1`), **secp256k1**
- Legacy RSA: **RSA-2048** (and smaller)
- Weak symmetric / hash: **AES-128**, **3DES**, **SHA-1**, **MD5**

Existing interop contracts (`sha256`, `hmac_sha256`, `ed25519`) remain supported for backwards compatibility and external interop, and are statically deniable at check, audit, verify, and run time via `--profile cnsa-2.0`.

> **Hardware reality note (Apple Secure Enclave):** SEP silicon only supports P-256 natively (no P-384, RSA, or ML-DSA-87). Binaric does **not** lower its algorithm floor to P-256. Devices without native PQC silicon either use a hardware-sealed KEK protecting seed blobs unsealed only inside trusted memory/enclave (`HardwareSealed`) or run `binaric-crypto-rt` inside a confidential enclave/HSM (`HardwareNative` / `EnclaveNative`).

---

## 2. IR Additions (`v0.19`)

### 2.1 New Root Capability

| `ResourceId` | Wire Encoding | S-expr | Effect | Description |
| :--- | :--- | :--- | :--- | :--- |
| `ResourceId::KeyStore` | `CapWire::Simple(28)` | `(cap keystore)` | `EffectMask::CRYPTO` | Least-privilege handle to host-configured named key slots (open/use/release only; no key creation or deletion). |

### 2.2 New `KeyAlg` Variants (`CAP_FAMILY_KEY = 1`)

| `KeyAlg` | `wire_param` | `KeyAlg::name()` | S-expr | Key / Output Size | Standard |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `MlDsa87` *(existing)* | `0` | `ml_dsa_87` | `(cap key:ml_dsa_87)` | 32 B seed | FIPS 204 Level 5 |
| `Ed25519` *(existing)* | `1` | `ed25519` | `(cap key:ed25519)` | 32 B seed | RFC 8032 *(interop only)* |
| `Aes256Gcm` *(existing)* | `2` | `aes_256_gcm` | `(cap key:aes_256_gcm)` | 32 B key | NIST SP 800-38D / CNSA 2.0 |
| `HmacSha256` *(existing)* | `3` | `hmac_sha256` | `(cap key:hmac_sha256)` | 32 B key / 32 B tag | RFC 2104 *(interop only)* |
| **`HmacSha384`** *(new)* | **`4`** | `hmac_sha384` | `(cap key:hmac_sha384)` | 48 B key / 48 B tag | FIPS 198-1 / CNSA 2.0 |
| **`HmacSha512`** *(new)* | **`5`** | `hmac_sha512` | `(cap key:hmac_sha512)` | 64 B key / 64 B tag | FIPS 198-1 / FIPS 180-4 |
| **`MlKem1024`** *(new)* | **`6`** | `ml_kem_1024` | `(cap key:ml_kem_1024)` | 1,568 B `ek`, 1,568 B `ct`, 64 B `(d, z)` seed | FIPS 203 Level 5 / CNSA 2.0 |
| **`KdfSecret`** *(new)* | **`7`** | `kdf_secret` | `(cap key:kdf_secret)` | 32–64 B opaque IKM/PRK | RFC 5869 (sealed) |

All existing S-expr aliases keep their spelling. Note that `KeyAlg::name()` uses underscores (`ml_dsa_87`, `aes_256_gcm`, `hmac_sha256`, `hmac_sha384`, `hmac_sha512`, `ml_kem_1024`, `kdf_secret`, `ed25519`); the new `key_open_<alg_name>` and `key_release_<alg_name>/2` contracts use `KeyAlg::name()` verbatim so naming is uniform across all 8 algorithms. Legacy `key_destroy_*` contracts retain their existing `v0.7a`/`v0.15` spellings (`key_destroy_mldsa87/2`, `key_destroy_ed25519/2`, `key_destroy_aes256gcm/2`, `key_destroy_hmac_sha256/2`).

---

## 3. Normative Contract Table (`ops 144..=178`)

Every contract below carries `EffectMask::CRYPTO`. All new destructors use `CapLaw::DestroyTotal` directly (no legacy `/1` sum-returning destructors are added for `v0.19`).

### 3.1 Phase 19a — `V019A_BEDROCKS` (19 ops, `144..=162`)

| Op | `BedrockId` | S-expr name | Contract ID | Signature | `CapLaw` |
| :---: | :--- | :--- | :--- | :--- | :--- |
| 144 | `Sha384` | `sha384` | `binaric.crypto.sha384/1` | `(Bytes) -> (Bytes)` *(48 B)* | `Preserve` |
| 145 | `Sha512` | `sha512` | `binaric.crypto.sha512/1` | `(Bytes) -> (Bytes)` *(64 B)* | `Preserve` |
| 146 | `KeygenHmacSha384` | `keygen_hmac_sha384` | `binaric.crypto.keygen_hmac_sha384/1` | `(Cap<KeyRng>) -> (Cap<KeyRng>, Sum[(Cap<Key<HmacSha384>>), (I64)])` | `MintDerived` |
| 147 | `HmacSha384Sign` | `hmac_sha384_sign` | `binaric.crypto.hmac_sha384_sign/1` | `(Cap<Key<HmacSha384>>, Bytes) -> (Cap<Key<HmacSha384>>, Bool, Bytes, I64)` | `Preserve` |
| 148 | `HmacSha384Verify` | `hmac_sha384_verify` | `binaric.crypto.hmac_sha384_verify/1` | `(Cap<Key<HmacSha384>>, Bytes, Bytes) -> (Cap<Key<HmacSha384>>, Bool)` *(const-time)* | `Preserve` |
| 149 | `KeyDestroyHmacSha384` | `key_destroy_hmac_sha384/2` | `binaric.crypto.key_destroy_hmac_sha384/2` | `(Cap<Key<HmacSha384>>) -> (Bool, I64)` | `DestroyTotal` |
| 150 | `KeygenHmacSha512` | `keygen_hmac_sha512` | `binaric.crypto.keygen_hmac_sha512/1` | `(Cap<KeyRng>) -> (Cap<KeyRng>, Sum[(Cap<Key<HmacSha512>>), (I64)])` | `MintDerived` |
| 151 | `HmacSha512Sign` | `hmac_sha512_sign` | `binaric.crypto.hmac_sha512_sign/1` | `(Cap<Key<HmacSha512>>, Bytes) -> (Cap<Key<HmacSha512>>, Bool, Bytes, I64)` | `Preserve` |
| 152 | `HmacSha512Verify` | `hmac_sha512_verify` | `binaric.crypto.hmac_sha512_verify/1` | `(Cap<Key<HmacSha512>>, Bytes, Bytes) -> (Cap<Key<HmacSha512>>, Bool)` *(const-time)* | `Preserve` |
| 153 | `KeyDestroyHmacSha512` | `key_destroy_hmac_sha512/2` | `binaric.crypto.key_destroy_hmac_sha512/2` | `(Cap<Key<HmacSha512>>) -> (Bool, I64)` | `DestroyTotal` |
| 154 | `KeygenMlKem1024` | `keygen_ml_kem_1024` | `binaric.crypto.keygen_ml_kem_1024/1` | `(Cap<KeyRng>) -> (Cap<KeyRng>, Sum[(Cap<Key<MlKem1024>>, Bytes), (I64)])` *(Bytes = 1,568 B `ek`)* | `MintDerived` |
| 155 | `MlKem1024Encap` | `ml_kem_1024_encap` | `binaric.crypto.ml_kem_1024_encap/1` | `(Cap<KeyRng>, Bytes ek) -> (Cap<KeyRng>, Sum[(Bytes ct, Cap<Key<KdfSecret>>), (I64)])` *(ct = 1,568 B)* | `MintDerived{KeyRng -> Key<KdfSecret>}` |
| 156 | `MlKem1024Decap` | `ml_kem_1024_decap` | `binaric.crypto.ml_kem_1024_decap/1` | `(Cap<Key<MlKem1024>>, Bytes ct) -> (Cap<Key<MlKem1024>>, Sum[(Cap<Key<KdfSecret>>), (I64)])` *(FIPS 203 implicit rejection)* | `MintDerived{Key<MlKem1024> -> Key<KdfSecret>}` |
| 157 | `KeyDestroyMlKem1024` | `key_destroy_ml_kem_1024/2` | `binaric.crypto.key_destroy_ml_kem_1024/2` | `(Cap<Key<MlKem1024>>) -> (Bool, I64)` | `DestroyTotal` |
| 158 | `KeyDestroyKdfSecret` | `key_destroy_kdf_secret/2` | `binaric.crypto.key_destroy_kdf_secret/2` | `(Cap<Key<KdfSecret>>) -> (Bool, I64)` | `DestroyTotal` |
| 159 | `HkdfSha384DeriveAes256Gcm` | `hkdf_sha384_derive_aes256gcm` | `binaric.crypto.hkdf_sha384_derive_aes256gcm/1` | `(Cap<Key<KdfSecret>>, Bytes salt, Bytes info) -> (Cap<Key<KdfSecret>>, Sum[(Cap<Key<Aes256Gcm>>), (I64)])` *(32 B OKM)* | `MintDerived` |
| 160 | `HkdfSha384DeriveHmacSha384` | `hkdf_sha384_derive_hmac_sha384` | `binaric.crypto.hkdf_sha384_derive_hmac_sha384/1` | `(Cap<Key<KdfSecret>>, Bytes salt, Bytes info) -> (Cap<Key<KdfSecret>>, Sum[(Cap<Key<HmacSha384>>), (I64)])` *(48 B OKM)* | `MintDerived` |
| 161 | `HkdfSha512DeriveHmacSha512` | `hkdf_sha512_derive_hmac_sha512` | `binaric.crypto.hkdf_sha512_derive_hmac_sha512/1` | `(Cap<Key<KdfSecret>>, Bytes salt, Bytes info) -> (Cap<Key<KdfSecret>>, Sum[(Cap<Key<HmacSha512>>), (I64)])` *(64 B OKM)* | `MintDerived` |
| 162 | `HkdfSha384DeriveKdfSecret` | `hkdf_sha384_derive_kdf_secret` | `binaric.crypto.hkdf_sha384_derive_kdf_secret/1` | `(Cap<Key<KdfSecret>>, Bytes salt, Bytes info) -> (Cap<Key<KdfSecret>>, Sum[(Cap<Key<KdfSecret>>), (I64)])` *(48 B OKM)* | `MintDerived` |

Notes on `MlKem1024Encap` / `MlKem1024Decap`:
- Malformed `ek` (length != 1,568 B or FIPS 203 encapsulation-key modulus check failure) returns Sum tag `1` with `EINVAL` (`22`).
- Malformed `ct` length (length != 1,568 B) returns Sum tag `1` with `EINVAL` (`22`). A valid-length tampered `ct` runs FIPS 203 implicit rejection and returns Sum tag `0` with a pseudorandom `Cap<Key<KdfSecret>>` derived from `z`, never leaking a decryption oracle.
- Standard wire interoperability (Python/Go/Rust/OpenSSL) is preserved because `ek`, `ct`, `salt`, `info`, tags, and AES-256-GCM ciphertexts follow FIPS 203 + RFC 5869 + SP 800-38D verbatim while keeping the shared secret inside `KeyVault`.

### 3.2 Phase 19b — `V019B_BEDROCKS` (16 ops, `163..=178`)

Factored in `src/ir.rs` as `BedrockId::KeyOpen(KeyAlg)` and `BedrockId::KeyRelease(KeyAlg)`, ordered by `KeyAlg::ALL` (`wire_param = 0..=7`).

| Op | `BedrockId` | S-expr name | Contract ID | Signature | `CapLaw` |
| :---: | :--- | :--- | :--- | :--- | :--- |
| 163 | `KeyOpen(MlDsa87)` | `key_open_ml_dsa_87` | `binaric.crypto.key_open_ml_dsa_87/1` | `(Cap<KeyStore>, Str) -> (Cap<KeyStore>, Sum[(Cap<Key<MlDsa87>>, Bytes), (I64)])` | `MintDerived` |
| 164 | `KeyOpen(Ed25519)` | `key_open_ed25519` | `binaric.crypto.key_open_ed25519/1` | `(Cap<KeyStore>, Str) -> (Cap<KeyStore>, Sum[(Cap<Key<Ed25519>>, Bytes), (I64)])` | `MintDerived` |
| 165 | `KeyOpen(Aes256Gcm)` | `key_open_aes_256_gcm` | `binaric.crypto.key_open_aes_256_gcm/1` | `(Cap<KeyStore>, Str) -> (Cap<KeyStore>, Sum[(Cap<Key<Aes256Gcm>>), (I64)])` | `MintDerived` |
| 166 | `KeyOpen(HmacSha256)` | `key_open_hmac_sha256` | `binaric.crypto.key_open_hmac_sha256/1` | `(Cap<KeyStore>, Str) -> (Cap<KeyStore>, Sum[(Cap<Key<HmacSha256>>), (I64)])` | `MintDerived` |
| 167 | `KeyOpen(HmacSha384)` | `key_open_hmac_sha384` | `binaric.crypto.key_open_hmac_sha384/1` | `(Cap<KeyStore>, Str) -> (Cap<KeyStore>, Sum[(Cap<Key<HmacSha384>>), (I64)])` | `MintDerived` |
| 168 | `KeyOpen(HmacSha512)` | `key_open_hmac_sha512` | `binaric.crypto.key_open_hmac_sha512/1` | `(Cap<KeyStore>, Str) -> (Cap<KeyStore>, Sum[(Cap<Key<HmacSha512>>), (I64)])` | `MintDerived` |
| 169 | `KeyOpen(MlKem1024)` | `key_open_ml_kem_1024` | `binaric.crypto.key_open_ml_kem_1024/1` | `(Cap<KeyStore>, Str) -> (Cap<KeyStore>, Sum[(Cap<Key<MlKem1024>>, Bytes), (I64)])` | `MintDerived` |
| 170 | `KeyOpen(KdfSecret)` | `key_open_kdf_secret` | `binaric.crypto.key_open_kdf_secret/1` | `(Cap<KeyStore>, Str) -> (Cap<KeyStore>, Sum[(Cap<Key<KdfSecret>>), (I64)])` | `MintDerived` |
| 171 | `KeyRelease(MlDsa87)` | `key_release_ml_dsa_87/2` | `binaric.crypto.key_release_ml_dsa_87/2` | `(Cap<Key<MlDsa87>>) -> (Bool, I64)` | `DestroyTotal` |
| 172 | `KeyRelease(Ed25519)` | `key_release_ed25519/2` | `binaric.crypto.key_release_ed25519/2` | `(Cap<Key<Ed25519>>) -> (Bool, I64)` | `DestroyTotal` |
| 173 | `KeyRelease(Aes256Gcm)` | `key_release_aes_256_gcm/2` | `binaric.crypto.key_release_aes_256_gcm/2` | `(Cap<Key<Aes256Gcm>>) -> (Bool, I64)` | `DestroyTotal` |
| 174 | `KeyRelease(HmacSha256)` | `key_release_hmac_sha256/2` | `binaric.crypto.key_release_hmac_sha256/2` | `(Cap<Key<HmacSha256>>) -> (Bool, I64)` | `DestroyTotal` |
| 175 | `KeyRelease(HmacSha384)` | `key_release_hmac_sha384/2` | `binaric.crypto.key_release_hmac_sha384/2` | `(Cap<Key<HmacSha384>>) -> (Bool, I64)` | `DestroyTotal` |
| 176 | `KeyRelease(HmacSha512)` | `key_release_hmac_sha512/2` | `binaric.crypto.key_release_hmac_sha512/2` | `(Cap<Key<HmacSha512>>) -> (Bool, I64)` | `DestroyTotal` |
| 177 | `KeyRelease(MlKem1024)` | `key_release_ml_kem_1024/2` | `binaric.crypto.key_release_ml_kem_1024/2` | `(Cap<Key<MlKem1024>>) -> (Bool, I64)` | `DestroyTotal` |
| 178 | `KeyRelease(KdfSecret)` | `key_release_kdf_secret/2` | `binaric.crypto.key_release_kdf_secret/2` | `(Cap<Key<KdfSecret>>) -> (Bool, I64)` | `DestroyTotal` |

`key_open_*` error codes (`I64` in Sum tag `1`):
- `ENOENT` (`2`): slot name not configured in host policy / `--key-slot`
- `EIO` (`5`): hardware / I/O failure reading blob or talking to TPM/HSM
- `EACCES` (`13`): algorithm mismatch, slot denied by policy, or assurance tier below `--min-key-tier`
- `EINVAL` (`22`): malformed slot name (allowed: `[A-Za-z0-9._-]{1,64}`) or malformed key material/blob
- `ENOSYS` (`38`): backend/provider not available on this host

### 3.3 Release vs Destroy Semantics

Ephemeral keys (`keygen_*`, `ml_kem_1024_encap/decap`, `hkdf_*`) and persistent keys opened via `key_open_*` share the same linear type `(cap key:<alg>)` so libraries stay backend-agnostic. Their two total destructors differ strictly on **origin**:

| Contract | Persistent / hardware handle (`key_open_*`) | Ephemeral handle (`keygen_*`, `encap`/`decap`, `hkdf_*`) |
| :--- | :--- | :--- |
| **`key_release_<alg>/2`** | Flushes transient handle (`TPM2_FlushContext` / HSM session close) and zeroizes any unsealed RAM copy; **persistent key stays intact** for later `key_open_*`. Returns `(true, 0)`. | Zeroizes and frees the ephemeral key safely. Returns `(true, 0)`. |
| **`key_destroy_<alg>/2`** | Still flushes the transient handle and zeroizes RAM (never leaks a TPM transient slot!), refuses to erase the persistent slot, returns `(false, EPERM)` (`1`). | Zeroizes RAM and permanently destroys the key. Returns `(true, 0)`. |

Because every `(cap key:<alg>)` is linear, the checker statically guarantees every opened TPM/HSM handle is released or destroyed on every path including error arms.

---

## 4. `KeyProvider` Architecture, Configuration, and Policy

### 4.1 Assurance Tiers

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeyAssuranceTier {
    /// Software RAM vault or `file://` fixture (dev/CI/test vectors).
    Software = 0,
    /// Key seed / symmetric key sealed to hardware (e.g. TPM 2.0 SRK + optional PCR policy)
    /// and unsealed only inside zeroized process/enclave memory.
    HardwareSealed = 1,
    /// Cryptographic operation executes natively inside hardware (TPM 2.0 native HMAC,
    /// PKCS#11 v3.2 HSM, or attested confidential enclave).
    HardwareNative = 2,
}
```

Hosts accept `--min-key-tier software|hw-sealed|hw-native` (default: `software`). Any `key_open_*` whose resolved slot tier is strictly below the configured floor fails closed with `EACCES` (`13`).

### 4.2 Slot URIs & Reserved Backends

| URI Scheme | Phase | Tier | Semantics |
| :--- | :--- | :--- | :--- |
| `software://ephemeral/<label>` | 19b | `Software` | Generates a fresh key on first open and retains it for the process lifetime (in-memory persistent slot). |
| `file:///abs/or/rel/path` | 19b | `Software` | Reads raw or hex-encoded key material/seed from disk (validated exact length per algorithm). Enables deterministic test vectors (e.g. RFC 4231 / Python `hmac.new` cross-checks). |
| `tpm2:///dev/tpmrm0?blob=/path/slot.btpm` | 19c | `HardwareNative` (HMAC) / `HardwareSealed` (PQC, AES-GCM, KDF) | Pure-Rust TCG TPM 2.0 client over Linux kernel resource manager. |
| `tpm2+swtpm://127.0.0.1:<port>?blob=/path/slot.btpm` *(or Unix socket path)* | 19c | same as `tpm2://` *(marked `emulated: true` in `attest`)* | Software TPM emulator for automated CI and dev testing. |
| `pkcs11://...` | reserved | `HardwareNative` | PKCS#11 v3.2 HSM / CloudHSM. |
| `enclave://...` | reserved | `HardwareNative` | Intel TDX / AMD SEV-SNP / AWS Nitro / ARM CCA. |
| `kms://...` | reserved | `HardwareNative` | Remote Cloud KMS sign/MAC/unwrap. |

`KeySlotConfig` entries bind a readable slot name (`[A-Za-z0-9._-]{1,64}`) to an expected `KeyAlg`, URI, and optional policy metadata.

### 4.3 CLI & Native ELF Provisioning Flags

Supported identically on `binaric run` (`.bnr` and `.sexpr`), `binaric-runtime`, and compiled native ELFs (`src/llvm_shim.c`):
- `--key-slot <name>=<uri>` *(repeatable)*: binds slot `<name>` to `<uri>`. Passing at least one `--key-slot` (or `--allow-keystore`) grants `Cap<KeyStore>`. Without either, `Cap<KeyStore>` is denied by default.
- `--key-policy <path.json>`: JSON manifest declaring slots, expected algorithms, and optional `min_key_tier`.
- `--min-key-tier <software|hw-sealed|hw-native>`: enforces minimum backing assurance tier for every `key_open_*`.

`--allow-crypto` continues to gate `PublicRng`, `KeyRng`, `NonceCounter`, and crypto execution on `OsHost`.

### 4.4 Static CBOM Compliance Profile (`--profile cnsa-2.0`)

Because every contract ID is hashed into a bundle's transitive closure and CBOM, `--profile cnsa-2.0` on `cloud audit`, `bundle verify`, `project check`, and `run` statically enforces CNSA 2.0 algorithm hygiene:

- **Admitted crypto contracts:** `sha384`, `sha512`, `ml_dsa_87` (`keygen`/`sign`/`verify`/`key_destroy_mldsa87*`/`key_open_ml_dsa_87`/`key_release_ml_dsa_87/2`), `ml_kem_1024`, `kdf_secret`, `hkdf_*`, `aes_256_gcm`, `hmac_sha384`, `hmac_sha512`, `random_bytes`, `tls_*` *(note: TLS negotiation relies on host rustls policy; `X25519MLKEM768` is offered first)*.
- **Rejected crypto contracts:** `sha256`, `hmac_sha256` (`keygen`/`sign`/`verify`/`key_destroy_hmac_sha256*`/`key_open_hmac_sha256`/`key_release_hmac_sha256/2`), `ed25519` (`keygen`/`sign`/`verify`/`key_destroy_ed25519*`/`key_open_ed25519`/`key_release_ed25519/2`).

### 4.5 Concurrency (`par` and `spawn`)

- Opened `(cap key:<alg>)` handles are linear and move into `par` branches or spawned tasks via `KeyVault::split_off` / `absorb` identically to ephemeral keys (preserving provider origin metadata and TPM handles without copying key bytes).
- `Cap<KeyStore>` itself is linear and stays with one owner: a listener/coordinator opens per-worker handles and hands them to spawned workers, which call `key_release_<alg>/2` before exiting.

---

## 5. Pure-Rust TPM 2.0 Backend (`crates/binaric-crypto-rt/src/tpm2.rs`, Phase 19c)

- **Zero C `libtss2` FFI:** Direct TCG TPM 2.0 big-endian binary command/response framing over:
  - `/dev/tpmrm0` (Linux kernel TPM 2.0 resource manager — handles transient slot virtualization across processes), and
  - `swtpm` TCP/Unix socket transport for CI and development.
- **SRK Storage Primary Selection:**
  - Probes `TPM2_GetCapability(TPM_CAP_ALGS)`.
  - Prefers **ECC NIST P-384 + SHA-384 + AES-256-CFB** storage parent where supported by the TPM.
  - Falls back to standard TCG **RSA-2048 + SHA-256 + AES-128-CFB** SRK strictly as the internal device-bound storage wrapper when a chip lacks ECC P-384 / AES-256 primary support. The chosen SRK profile is always recorded in `.btpm` and reported by `binaric key info` / `binaric key attest`.
- **Native Hardware HMAC (`HmacSha256`, `HmacSha384`, `HmacSha512`):**
  - Created via `TPM2_Create` as `TPM_ALG_KEYEDHASH` (`TPM_ALG_HMAC`) under the SRK with `fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth`.
  - Messages are MAC'd via streaming `TPM2_HMAC_Start` + chunked `TPM2_SequenceUpdate` (<= 1,024 B/chunk) + `TPM2_SequenceComplete` so arbitrarily large inputs work cleanly without exceeding TPM command buffer limits.
  - Raw HMAC key bytes **never enter host RAM** (`HardwareNative`). If a chip lacks SHA-384 or SHA-512 in silicon, creation/open can fall back to `HardwareSealed` unless `--min-key-tier hw-native` forbids it.
- **Sealed Seed Objects (`MlDsa87`, `MlKem1024`, `Aes256Gcm`, `KdfSecret`):**
  - Every seed/key fits well inside TPM 2.0's 128-byte `MAX_SYM_DATA` sealed-object limit: 32 B (`MlDsa87`), 64 B `(d, z)` (`MlKem1024`), 32 B (`Aes256Gcm`), 32–64 B (`KdfSecret`).
  - Created with `TPM2_Create` sealed data + optional `TPM2_PolicyPCR` (`--pcr 0,7`).
  - On `key_open`: `TPM2_Load` + `TPM2_Unseal` expands the seed into `Zeroizing` RAM (`mldsa87_keygen_from_seed` / `ml_kem_1024::keygen_from_seed`).
  - On `key_release`: RAM material is zeroized and `TPM2_FlushContext` frees the TPM transient handle (`HardwareSealed`).
- **`.btpm` On-Disk Blob Format (JSON, zero plaintext secrets):**
  ```json
  {
    "schema_version": 1,
    "slot": "jwt-2026-q1",
    "alg": "ml_kem_1024",
    "tier": "hw-sealed",
    "srk_profile": "ecc-p384-sha384-aes256",
    "pcr_selection": [0, 7],
    "emulated": false,
    "pubkey_hex": "...",
    "tpm2b_public_hex": "...",
    "tpm2b_private_hex": "..."
  }
  ```
- **Host Admin CLI:**
  - `binaric key create --slot <name> --alg <alg> --backend <tpm2:///dev/tpmrm0|tpm2+swtpm://...|file://...> --out <blob.btpm> [--pcr 0,7]`
  - `binaric key info <blob.btpm>` (prints slot, alg, tier, SRK profile, PCR selection, public key hash, emulated flag)
  - `binaric key attest <blob.btpm>` (verifies TPM can load/quote or validate the sealed object and reports active PCR/tier status)

---

## 6. Implementation Phases & Verification Gates

| Phase | Scope | New Test Suite |
| :--- | :--- | :--- |
| **19a** | `KeyAlg` `4..=7`, `V019A_BEDROCKS` (`144..=162`), `fips203 = "0.5"` + `hkdf = "0.12"` in `binaric-crypto-rt`, C FFI + `llvm_shim.c`, 4-way execution (`interp == BIRC == LLVM ELF == no_std VM decode`), oracle bless, `SKILL.md` refresh | `tests/phase34_v019a_cnsa2_primitives.rs` |
| **19b** | `ResourceId::KeyStore` (`Simple(28)`), `V019B_BEDROCKS` (`163..=178`), `KeyProvider` trait + `KeyAssuranceTier` + `SoftwareKeyProvider` (`software://`, `file://`), `--key-slot` / `--key-policy` / `--min-key-tier` (CLI + native ELF), `--profile cnsa-2.0` CBOM audit, oracle bless, `SKILL.md` refresh | `tests/phase35_v019b_keystore_policy.rs` |
| **19c** | Pure-Rust `tpm2.rs` wire client, `.btpm` blob format, `Tpm2KeyProvider`, `binaric key create\|info\|attest`, native ELF `tpm2://` wiring, `swtpm` automated suite + optional live `/dev/tpmrm0` test (`BINARIC_TPM2_TEST_DEVICE=/dev/tpmrm0`) | `tests/phase36_v019c_tpm2.rs` |

Every phase must pass:
- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo check -p binaric-embed --no-default-features`
- `cargo run -- skill --check`
- `cargo test --workspace` (including `BINARIC_BLESS=1 cargo test --test bootstrap_oracle` when contract tables grow)
- Release rebuild of `libbinaric_crypto_rt.a` and `binaric`.
