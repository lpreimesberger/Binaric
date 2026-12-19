// Copyright (c) 2026 Creative Artistic Technology Camp

pub mod tls;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ed25519_dalek::{Signature as EdSig, Signer as _, SigningKey as EdSk, VerifyingKey as EdPk};
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::ptr;
use std::slice;
use std::sync::{Arc, Mutex, OnceLock};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const ALG_ED25519: u16 = 1;
pub const ALG_ML_DSA_87: u16 = 2;

pub const KEY_ALG_ML_DSA_87: u16 = 0;
pub const KEY_ALG_ED25519: u16 = 1;
pub const KEY_ALG_AES_256_GCM: u16 = 2;
pub const KEY_ALG_HMAC_SHA256: u16 = 3;

pub const BUNDLE_SIG_CTX: &[u8] = b"binaric-bundle-v1";
pub const RUNTIME_CRYPTO_CTX: &[u8] = b"binaric-crypto-v1";
pub const PKG_RECORD_CTX: &[u8] = b"binaric-pkg-record-v1";
pub const PKG_SNAPSHOT_CTX: &[u8] = b"binaric-pkg-snapshot-v1";

pub fn alg_name(alg: u16) -> Option<&'static str> {
    match alg {
        ALG_ED25519 => Some("ed25519"),
        ALG_ML_DSA_87 => Some("ml-dsa-87"),
        _ => None,
    }
}

pub fn mldsa87_keygen() -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    let (pk, sk) = ml_dsa_87::try_keygen().map_err(|e| e.to_string())?;
    let pk_bytes = pk.into_bytes().to_vec();
    let sk_bytes = Zeroizing::new(sk.into_bytes().to_vec());
    Ok((pk_bytes, sk_bytes))
}

pub fn mldsa87_keygen_from_seed(seed: &[u8; 32]) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
    let (pk, sk) = ml_dsa_87::KG::keygen_from_seed(seed);
    let pk_bytes = pk.into_bytes().to_vec();
    let sk_bytes = Zeroizing::new(sk.into_bytes().to_vec());
    (pk_bytes, sk_bytes)
}

pub fn mldsa87_sign(sk_bytes: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, String> {
    let mut arr = Zeroizing::new([0u8; ml_dsa_87::SK_LEN]);
    if sk_bytes.len() != ml_dsa_87::SK_LEN {
        return Err(format!(
            "invalid ML-DSA-87 secret key length {} (expected {})",
            sk_bytes.len(),
            ml_dsa_87::SK_LEN
        ));
    }
    arr.copy_from_slice(sk_bytes);
    let sk = ml_dsa_87::PrivateKey::try_from_bytes(*arr).map_err(|e| e.to_string())?;
    let sig = sk.try_sign(msg, ctx).map_err(|e| e.to_string())?;
    Ok(sig.to_vec())
}

pub fn mldsa87_verify(pk_bytes: &[u8], msg: &[u8], sig_bytes: &[u8], ctx: &[u8]) -> bool {
    let Ok(pk_arr) = <[u8; ml_dsa_87::PK_LEN]>::try_from(pk_bytes) else {
        return false;
    };
    let Ok(sig_arr) = <[u8; ml_dsa_87::SIG_LEN]>::try_from(sig_bytes) else {
        return false;
    };
    let Ok(pk) = ml_dsa_87::PublicKey::try_from_bytes(pk_arr) else {
        return false;
    };
    pk.verify(msg, &sig_arr, ctx)
}

pub fn ed25519_keygen() -> (Vec<u8>, Zeroizing<Vec<u8>>) {
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *seed);
    ed25519_keygen_from_seed(&seed)
}

pub fn ed25519_keygen_from_seed(seed: &[u8; 32]) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
    let sk = EdSk::from_bytes(seed);
    let pk = sk.verifying_key();
    (
        pk.to_bytes().to_vec(),
        Zeroizing::new(sk.to_bytes().to_vec()),
    )
}

pub fn ed25519_sign(sk_bytes: &[u8], msg: &[u8]) -> Result<Vec<u8>, String> {
    let mut arr = Zeroizing::new([0u8; 32]);
    if sk_bytes.len() != 32 {
        return Err(format!(
            "invalid Ed25519 secret key length {} (expected 32)",
            sk_bytes.len()
        ));
    }
    arr.copy_from_slice(sk_bytes);
    let sk = EdSk::from_bytes(&arr);
    let sig: EdSig = sk.sign(msg);
    Ok(sig.to_bytes().to_vec())
}

pub fn ed25519_verify(pk_bytes: &[u8], msg: &[u8], sig_bytes: &[u8]) -> bool {
    let Ok(pk_arr) = <[u8; 32]>::try_from(pk_bytes) else {
        return false;
    };
    let Ok(sig_arr) = <[u8; 64]>::try_from(sig_bytes) else {
        return false;
    };
    let Ok(pk) = EdPk::from_bytes(&pk_arr) else {
        return false;
    };
    let sig = EdSig::from_bytes(&sig_arr);
    pk.verify_strict(msg, &sig).is_ok()
}

fn ed25519_domain_msg(ctx: &[u8], digest: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(ctx.len() + 1 + 32);
    msg.extend_from_slice(ctx);
    msg.push(0);
    msg.extend_from_slice(digest);
    msg
}

/// Domain-parameterized digest signer. `ctx` MUST be `<= 255` bytes (FIPS 204 caps ML-DSA-87
/// context strings at 255 bytes); longer contexts are rejected outright so that every signer
/// agrees on the bound regardless of algorithm.
pub fn sign_domain_digest(
    alg: u16,
    sk_bytes: &[u8],
    ctx: &[u8],
    digest: &[u8; 32],
) -> Result<Vec<u8>, String> {
    if ctx.len() > 255 {
        return Err("signature domain context exceeds 255 bytes".to_string());
    }
    match alg {
        ALG_ML_DSA_87 => mldsa87_sign(sk_bytes, digest, ctx),
        ALG_ED25519 => {
            let msg = ed25519_domain_msg(ctx, digest);
            ed25519_sign(sk_bytes, &msg)
        }
        other => Err(format!("unsupported signing algorithm id 0x{other:04x}")),
    }
}

/// Returns `Some(true)` for valid signatures, `Some(false)` for invalid signatures using a
/// known algorithm, or `None` for unrecognized future algorithm IDs or oversized contexts.
pub fn verify_domain_digest(
    alg: u16,
    pk_bytes: &[u8],
    ctx: &[u8],
    digest: &[u8; 32],
    sig_bytes: &[u8],
) -> Option<bool> {
    if ctx.len() > 255 {
        return None;
    }
    match alg {
        ALG_ML_DSA_87 => Some(mldsa87_verify(pk_bytes, digest, sig_bytes, ctx)),
        ALG_ED25519 => {
            let msg = ed25519_domain_msg(ctx, digest);
            Some(ed25519_verify(pk_bytes, &msg, sig_bytes))
        }
        _ => None,
    }
}

pub fn sign_bundle_id(alg: u16, sk_bytes: &[u8], bundle_id: &[u8; 32]) -> Result<Vec<u8>, String> {
    sign_domain_digest(alg, sk_bytes, BUNDLE_SIG_CTX, bundle_id)
}

/// Returns `Some(true)` for valid signatures, `Some(false)` for invalid signatures using a
/// known algorithm, or `None` for unrecognized future algorithm IDs.
pub fn verify_bundle_id(
    alg: u16,
    pk_bytes: &[u8],
    bundle_id: &[u8; 32],
    sig_bytes: &[u8],
) -> Option<bool> {
    verify_domain_digest(alg, pk_bytes, BUNDLE_SIG_CTX, bundle_id, sig_bytes)
}

pub fn sha256_digest(msg: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(msg);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[derive(Zeroize, ZeroizeOnDrop)]
enum VaultKey {
    MlDsa87(Zeroizing<Vec<u8>>),
    Ed25519(Zeroizing<[u8; 32]>),
    Aes256Gcm(Zeroizing<[u8; 32]>),
    HmacSha256(Zeroizing<[u8; 32]>),
}

impl VaultKey {
    fn alg_code(&self) -> u16 {
        match self {
            VaultKey::MlDsa87(_) => KEY_ALG_ML_DSA_87,
            VaultKey::Ed25519(_) => KEY_ALG_ED25519,
            VaultKey::Aes256Gcm(_) => KEY_ALG_AES_256_GCM,
            VaultKey::HmacSha256(_) => KEY_ALG_HMAC_SHA256,
        }
    }
}

#[derive(Default)]
pub struct KeyVault {
    keys: BTreeMap<u64, VaultKey>,
    nonces: BTreeMap<u64, ([u8; 4], u64)>,
}

impl Drop for KeyVault {
    fn drop(&mut self) {
        self.clear();
    }
}

impl KeyVault {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of key handles currently held (for tests and leak checks).
    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    pub fn clear(&mut self) {
        self.keys.clear();
        for state in self.nonces.values_mut() {
            state.0.zeroize();
            state.1 = 0;
        }
        self.nonces.clear();
    }

    /// Moves the keys behind `key_toks` and the nonce counters behind `nonce_toks` into a new
    /// vault (`par` fork). Tokens this vault does not hold are skipped.
    pub fn split_off(&mut self, key_toks: &[u64], nonce_toks: &[u64]) -> KeyVault {
        let mut out = KeyVault::new();
        for t in key_toks {
            if let Some(k) = self.keys.remove(t) {
                out.keys.insert(*t, k);
            }
        }
        for t in nonce_toks {
            if let Some(n) = self.nonces.remove(t) {
                out.nonces.insert(*t, n);
            }
        }
        out
    }

    /// Moves every key and nonce counter of `other` into this vault (`par` join). Token ids
    /// are engine-allocated and unique, so nothing is overwritten in a well-formed program.
    pub fn absorb(&mut self, mut other: KeyVault) {
        self.keys.append(&mut other.keys);
        self.nonces.append(&mut other.nonces);
    }

    pub fn random_bytes(&mut self, len: i64) -> Result<Vec<u8>, i64> {
        if !(0..=65536).contains(&len) {
            return Err(22);
        }
        let mut out = vec![0u8; len as usize];
        OsRng.try_fill_bytes(&mut out).map_err(|_| 5i64)?;
        Ok(out)
    }

    pub fn sha256(&self, data: &[u8]) -> Vec<u8> {
        sha256_digest(data).to_vec()
    }

    pub fn keygen_mldsa87(&mut self, tok: u64) -> Result<Vec<u8>, i64> {
        if self.keys.contains_key(&tok) {
            return Err(17);
        }
        let (pk, sk) = mldsa87_keygen().map_err(|_| 5i64)?;
        self.keys.insert(tok, VaultKey::MlDsa87(sk));
        Ok(pk)
    }

    pub fn sign_mldsa87(&self, tok: u64, msg: &[u8]) -> Result<Vec<u8>, i64> {
        let Some(VaultKey::MlDsa87(sk)) = self.keys.get(&tok) else {
            return Err(9);
        };
        mldsa87_sign(sk, msg, RUNTIME_CRYPTO_CTX).map_err(|_| 5i64)
    }

    pub fn verify_mldsa87(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        mldsa87_verify(pk, msg, sig, RUNTIME_CRYPTO_CTX)
    }

    pub fn keygen_ed25519(&mut self, tok: u64) -> Result<Vec<u8>, i64> {
        if self.keys.contains_key(&tok) {
            return Err(17);
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        OsRng.try_fill_bytes(&mut *seed).map_err(|_| 5i64)?;
        let sk = EdSk::from_bytes(&seed);
        let pk = sk.verifying_key().to_bytes().to_vec();
        self.keys.insert(tok, VaultKey::Ed25519(seed));
        Ok(pk)
    }

    pub fn sign_ed25519(&self, tok: u64, msg: &[u8]) -> Result<Vec<u8>, i64> {
        let Some(VaultKey::Ed25519(seed)) = self.keys.get(&tok) else {
            return Err(9);
        };
        ed25519_sign(&**seed, msg).map_err(|_| 5i64)
    }

    pub fn verify_ed25519(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        ed25519_verify(pk, msg, sig)
    }

    pub fn keygen_aes256gcm(&mut self, tok: u64) -> Result<(), i64> {
        if self.keys.contains_key(&tok) {
            return Err(17);
        }
        let mut raw = Zeroizing::new([0u8; 32]);
        OsRng.try_fill_bytes(&mut *raw).map_err(|_| 5i64)?;
        self.keys.insert(tok, VaultKey::Aes256Gcm(raw));
        Ok(())
    }

    pub fn aead_seal(
        &mut self,
        key_tok: u64,
        nonce_tok: u64,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, i64> {
        let Some(VaultKey::Aes256Gcm(key_bytes)) = self.keys.get(&key_tok) else {
            return Err(9);
        };
        let state = match self.nonces.get_mut(&nonce_tok) {
            Some(entry) => entry,
            None => {
                let mut prefix = [0u8; 4];
                OsRng.try_fill_bytes(&mut prefix).map_err(|_| 5i64)?;
                self.nonces.entry(nonce_tok).or_insert((prefix, 0u64))
            }
        };
        if state.1 == u64::MAX {
            return Err(34);
        }
        let ctr = state.1;
        state.1 = ctr + 1;

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..4].copy_from_slice(&state.0);
        nonce_bytes[4..].copy_from_slice(&ctr.to_le_bytes());

        let cipher = Aes256Gcm::new_from_slice(&**key_bytes).map_err(|_| 22i64)?;
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| 5i64)?;

        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn aead_open(&self, key_tok: u64, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, i64> {
        let Some(VaultKey::Aes256Gcm(key_bytes)) = self.keys.get(&key_tok) else {
            return Err(9);
        };
        if sealed.len() < 12 + 16 {
            return Err(22);
        }
        let (nonce_bytes, ct) = sealed.split_at(12);
        let cipher = Aes256Gcm::new_from_slice(&**key_bytes).map_err(|_| 22i64)?;
        cipher
            .decrypt(Nonce::from_slice(nonce_bytes), Payload { msg: ct, aad })
            .map_err(|_| 74i64)
    }

    pub fn keygen_hmac_sha256(&mut self, tok: u64) -> Result<(), i64> {
        if self.keys.contains_key(&tok) {
            return Err(17);
        }
        let mut raw = Zeroizing::new([0u8; 32]);
        OsRng.try_fill_bytes(&mut *raw).map_err(|_| 5i64)?;
        self.keys.insert(tok, VaultKey::HmacSha256(raw));
        Ok(())
    }

    pub fn hmac_sha256_sign(&self, key_tok: u64, msg: &[u8]) -> Result<Vec<u8>, i64> {
        let Some(VaultKey::HmacSha256(key_bytes)) = self.keys.get(&key_tok) else {
            return Err(9);
        };
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&**key_bytes).map_err(|_| 22i64)?;
        mac.update(msg);
        Ok(mac.finalize().into_bytes().to_vec())
    }

    pub fn hmac_sha256_verify(&self, key_tok: u64, msg: &[u8], tag: &[u8]) -> bool {
        let Some(VaultKey::HmacSha256(key_bytes)) = self.keys.get(&key_tok) else {
            return false;
        };
        let Ok(mut mac) = <Hmac<Sha256> as Mac>::new_from_slice(&**key_bytes) else {
            return false;
        };
        mac.update(msg);
        mac.verify_slice(tag).is_ok()
    }

    pub fn destroy_key(&mut self, key_tok: u64, expected_alg: u16) -> Result<(), i64> {
        match self.keys.get(&key_tok) {
            Some(k) if k.alg_code() == expected_alg => {
                self.keys.remove(&key_tok);
                Ok(())
            }
            Some(_) => Err(22),
            None => Err(9),
        }
    }

    /// v0.15 `key_destroy_*/2`: the handle is freed and the key material zeroized (on drop)
    /// whatever the algorithm check says. An algorithm mismatch still reports `EINVAL`, an
    /// unknown handle `EBADF`; neither leaves a key behind.
    pub fn destroy_key_total(&mut self, key_tok: u64, expected_alg: u16) -> Result<(), i64> {
        match self.keys.remove(&key_tok) {
            Some(k) if k.alg_code() == expected_alg => Ok(()),
            Some(_) => Err(22),
            None => Err(9),
        }
    }
}

fn global_vault() -> &'static Mutex<KeyVault> {
    static GLOBAL: OnceLock<Mutex<KeyVault>> = OnceLock::new();
    GLOBAL.get_or_init(|| Mutex::new(KeyVault::new()))
}

unsafe fn bytes_from_raw<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if len == 0 || ptr.is_null() {
        &[]
    } else {
        unsafe { slice::from_raw_parts(ptr, len) }
    }
}

unsafe fn write_out_buf(data: &[u8], out_ptr: *mut *mut u8, out_len: *mut usize) -> i32 {
    if out_ptr.is_null() || out_len.is_null() {
        return 22;
    }
    if data.is_empty() {
        unsafe {
            *out_ptr = ptr::null_mut();
            *out_len = 0;
        }
        return 0;
    }
    let mut boxed = data.to_vec().into_boxed_slice();
    let ptr = boxed.as_mut_ptr();
    let len = boxed.len();
    std::mem::forget(boxed);
    unsafe {
        *out_ptr = ptr;
        *out_len = len;
    }
    0
}

/// Largest `max_out` `gzip_decompress` accepts (64 MiB).
pub const GZIP_MAX_OUT: i64 = 64 * 1024 * 1024;

/// v0.16 `gzip_compress`: `(ok, gz, err)`. `level` outside `0..=9` is `EINVAL` (22). The output
/// is deterministic: mtime 0, OS byte 255 (unknown), no name or comment.
pub fn gzip_compress(data: &[u8], level: i64) -> (bool, Vec<u8>, i64) {
    use flate2::{Compression, GzBuilder};
    use std::io::Write;
    if !(0..=9).contains(&level) {
        return (false, Vec::new(), 22);
    }
    let mut enc = GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(Vec::new(), Compression::new(level as u32));
    if enc.write_all(data).is_err() {
        return (false, Vec::new(), 5);
    }
    match enc.finish() {
        Ok(v) => (true, v, 0),
        Err(_) => (false, Vec::new(), 5),
    }
}

/// v0.16 `gzip_decompress`: `(ok, data, err)`. `max_out` must be in `0..=GZIP_MAX_OUT`
/// (else `EINVAL`). Exactly one gzip member is accepted; trailing bytes after it, a corrupt or
/// truncated stream, or a bad CRC/length are `EINVAL` (22). Output larger than `max_out` is
/// `EFBIG` (27) with an empty buffer. The output buffer grows with the data and is never
/// pre-sized from `max_out` or from the (attacker-controlled) stream.
pub fn gzip_decompress(gz: &[u8], max_out: i64) -> (bool, Vec<u8>, i64) {
    use flate2::bufread::GzDecoder;
    use std::io::Read;
    if !(0..=GZIP_MAX_OUT).contains(&max_out) {
        return (false, Vec::new(), 22);
    }
    let mut dec = GzDecoder::new(gz);
    let mut out = Vec::new();
    let limit = max_out as u64 + 1;
    if (&mut dec).take(limit).read_to_end(&mut out).is_err() {
        return (false, Vec::new(), 22);
    }
    if out.len() as u64 > max_out as u64 {
        return (false, Vec::new(), 27);
    }
    if !dec.get_ref().is_empty() {
        return (false, Vec::new(), 22);
    }
    (true, out, 0)
}

/// # Safety
/// `in_ptr` must be valid for `in_len` bytes when `in_len > 0`; `out_ptr` and `out_len` must be
/// writable. Returns 0 on success or an errno (output untouched).
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_gzip_compress(
    in_ptr: *const u8,
    in_len: usize,
    level: i64,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let data = unsafe { bytes_from_raw(in_ptr, in_len) };
    match gzip_compress(data, level) {
        (true, v, _) => unsafe { write_out_buf(&v, out_ptr, out_len) },
        (false, _, e) => e as i32,
    }
}

/// # Safety
/// As [`binaric_rt_gzip_compress`].
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_gzip_decompress(
    in_ptr: *const u8,
    in_len: usize,
    max_out: i64,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let data = unsafe { bytes_from_raw(in_ptr, in_len) };
    match gzip_decompress(data, max_out) {
        (true, v, _) => unsafe { write_out_buf(&v, out_ptr, out_len) },
        (false, _, e) => e as i32,
    }
}

/// # Safety
/// `ptr` must have been allocated by this crate with length `len` or be null/`len == 0`.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        let mut slice = unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(ptr, len)) };
        slice.zeroize();
    }
}

#[no_mangle]
pub extern "C" fn binaric_rt_vault_cleanup() {
    if let Ok(mut guard) = global_vault().lock() {
        guard.clear();
    }
    if let Ok(mut guard) = global_tls_sessions().lock() {
        guard.clear();
    }
}

type TlsSessionHandle = Arc<Mutex<tls::TlsSession>>;

static TLS_SESSIONS: OnceLock<Mutex<HashMap<u64, TlsSessionHandle>>> = OnceLock::new();
static TLS_CLIENT_CFG: OnceLock<Result<Arc<rustls::ClientConfig>, i32>> = OnceLock::new();
static TLS_SERVER_CFG: OnceLock<Result<Arc<rustls::ServerConfig>, i32>> = OnceLock::new();

fn global_tls_sessions() -> &'static Mutex<HashMap<u64, TlsSessionHandle>> {
    TLS_SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn load_tls_client_cfg() -> Result<Arc<rustls::ClientConfig>, i32> {
    TLS_CLIENT_CFG
        .get_or_init(|| {
            let mut cfg = tls::TlsConfig::new();
            if let Ok(raw) = std::env::var("BINARIC_TLS_CA") {
                for path in raw.split(':').filter(|s| !s.is_empty()) {
                    if !std::path::Path::new(path).exists() {
                        return Err(2);
                    }
                    cfg.add_ca_pem_file(path).map_err(|_| 71)?;
                }
            }
            cfg.client_config().map_err(|_| 71)
        })
        .clone()
}

fn load_tls_server_cfg() -> Result<Arc<rustls::ServerConfig>, i32> {
    TLS_SERVER_CFG
        .get_or_init(|| {
            let cert = std::env::var("BINARIC_TLS_CERT").unwrap_or_default();
            let key = std::env::var("BINARIC_TLS_KEY").unwrap_or_default();
            if cert.is_empty() && key.is_empty() {
                return Err(2);
            }
            if cert.is_empty() || key.is_empty() {
                return Err(22);
            }
            if !std::path::Path::new(&cert).exists() || !std::path::Path::new(&key).exists() {
                return Err(2);
            }
            let mut cfg = tls::TlsConfig::new();
            cfg.set_identity_pem_files(&cert, &key).map_err(|_| 71)?;
            cfg.server_config().map_err(|_| 71)
        })
        .clone()
}

#[cfg(unix)]
unsafe fn with_borrowed_stream<R>(fd: i32, f: impl FnOnce(&mut std::net::TcpStream) -> R) -> R {
    use std::mem::ManuallyDrop;
    use std::os::unix::io::FromRawFd;
    let mut stream = unsafe { ManuallyDrop::new(std::net::TcpStream::from_raw_fd(fd)) };
    f(&mut stream)
}

/// # Safety
/// `out_ptr` and `out_len` must be valid, writable non-null pointers.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_random_bytes(
    len: i64,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let Ok(mut guard) = global_vault().lock() else {
        return 5;
    };
    match guard.random_bytes(len) {
        Ok(buf) => unsafe { write_out_buf(&buf, out_ptr, out_len) },
        Err(e) => e as i32,
    }
}

/// # Safety
/// `in_ptr` must be valid for `in_len` bytes when `in_len > 0`; `out_ptr` and `out_len` must be writable.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_sha256(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let data = unsafe { bytes_from_raw(in_ptr, in_len) };
    let digest = sha256_digest(data);
    unsafe { write_out_buf(&digest, out_ptr, out_len) }
}

/// # Safety
/// `pk_out_ptr` and `pk_out_len` must be valid, writable non-null pointers.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_keygen_mldsa87(
    tok: u64,
    pk_out_ptr: *mut *mut u8,
    pk_out_len: *mut usize,
) -> i32 {
    let Ok(mut guard) = global_vault().lock() else {
        return 5;
    };
    match guard.keygen_mldsa87(tok) {
        Ok(pk) => unsafe { write_out_buf(&pk, pk_out_ptr, pk_out_len) },
        Err(e) => e as i32,
    }
}

/// # Safety
/// `msg_ptr` must be valid for `msg_len` bytes when `msg_len > 0`; `sig_out_ptr` and `sig_out_len` must be writable.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_sign_mldsa87(
    tok: u64,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_out_ptr: *mut *mut u8,
    sig_out_len: *mut usize,
) -> i32 {
    let msg = unsafe { bytes_from_raw(msg_ptr, msg_len) };
    let Ok(guard) = global_vault().lock() else {
        return 5;
    };
    match guard.sign_mldsa87(tok, msg) {
        Ok(sig) => unsafe { write_out_buf(&sig, sig_out_ptr, sig_out_len) },
        Err(e) => e as i32,
    }
}

/// # Safety
/// `pk_ptr`, `msg_ptr`, and `sig_ptr` must be valid for their respective lengths when non-zero.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_verify_mldsa87(
    pk_ptr: *const u8,
    pk_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
) -> i64 {
    let pk = unsafe { bytes_from_raw(pk_ptr, pk_len) };
    let msg = unsafe { bytes_from_raw(msg_ptr, msg_len) };
    let sig = unsafe { bytes_from_raw(sig_ptr, sig_len) };
    i64::from(mldsa87_verify(pk, msg, sig, RUNTIME_CRYPTO_CTX))
}

/// # Safety
/// `pk_out_ptr` and `pk_out_len` must be valid, writable non-null pointers.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_keygen_ed25519(
    tok: u64,
    pk_out_ptr: *mut *mut u8,
    pk_out_len: *mut usize,
) -> i32 {
    let Ok(mut guard) = global_vault().lock() else {
        return 5;
    };
    match guard.keygen_ed25519(tok) {
        Ok(pk) => unsafe { write_out_buf(&pk, pk_out_ptr, pk_out_len) },
        Err(e) => e as i32,
    }
}

/// # Safety
/// `msg_ptr` must be valid for `msg_len` bytes when `msg_len > 0`; `sig_out_ptr` and `sig_out_len` must be writable.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_sign_ed25519(
    tok: u64,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_out_ptr: *mut *mut u8,
    sig_out_len: *mut usize,
) -> i32 {
    let msg = unsafe { bytes_from_raw(msg_ptr, msg_len) };
    let Ok(guard) = global_vault().lock() else {
        return 5;
    };
    match guard.sign_ed25519(tok, msg) {
        Ok(sig) => unsafe { write_out_buf(&sig, sig_out_ptr, sig_out_len) },
        Err(e) => e as i32,
    }
}

/// # Safety
/// `pk_ptr`, `msg_ptr`, and `sig_ptr` must be valid for their respective lengths when non-zero.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_verify_ed25519(
    pk_ptr: *const u8,
    pk_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
) -> i64 {
    let pk = unsafe { bytes_from_raw(pk_ptr, pk_len) };
    let msg = unsafe { bytes_from_raw(msg_ptr, msg_len) };
    let sig = unsafe { bytes_from_raw(sig_ptr, sig_len) };
    i64::from(ed25519_verify(pk, msg, sig))
}

#[no_mangle]
pub extern "C" fn binaric_rt_keygen_aes256gcm(tok: u64) -> i32 {
    let Ok(mut guard) = global_vault().lock() else {
        return 5;
    };
    match guard.keygen_aes256gcm(tok) {
        Ok(()) => 0,
        Err(e) => e as i32,
    }
}

/// # Safety
/// `aad_ptr` and `pt_ptr` must be valid for their respective lengths when non-zero; `out_ptr` and `out_len` must be writable.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_aead_seal(
    key_tok: u64,
    nonce_tok: u64,
    aad_ptr: *const u8,
    aad_len: usize,
    pt_ptr: *const u8,
    pt_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let aad = unsafe { bytes_from_raw(aad_ptr, aad_len) };
    let pt = unsafe { bytes_from_raw(pt_ptr, pt_len) };
    let Ok(mut guard) = global_vault().lock() else {
        return 5;
    };
    match guard.aead_seal(key_tok, nonce_tok, aad, pt) {
        Ok(sealed) => unsafe { write_out_buf(&sealed, out_ptr, out_len) },
        Err(e) => e as i32,
    }
}

/// # Safety
/// `aad_ptr` and `sealed_ptr` must be valid for their respective lengths when non-zero; `out_ptr` and `out_len` must be writable.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_aead_open(
    key_tok: u64,
    aad_ptr: *const u8,
    aad_len: usize,
    sealed_ptr: *const u8,
    sealed_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let aad = unsafe { bytes_from_raw(aad_ptr, aad_len) };
    let sealed = unsafe { bytes_from_raw(sealed_ptr, sealed_len) };
    let Ok(guard) = global_vault().lock() else {
        return 5;
    };
    match guard.aead_open(key_tok, aad, sealed) {
        Ok(pt) => unsafe { write_out_buf(&pt, out_ptr, out_len) },
        Err(e) => e as i32,
    }
}

#[no_mangle]
pub extern "C" fn binaric_rt_keygen_hmac_sha256(tok: u64) -> i32 {
    let Ok(mut guard) = global_vault().lock() else {
        return 5;
    };
    match guard.keygen_hmac_sha256(tok) {
        Ok(()) => 0,
        Err(e) => e as i32,
    }
}

/// # Safety
/// `msg_ptr` must be valid for `msg_len` bytes when `msg_len > 0`; `out_ptr` and `out_len` must be writable.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_hmac_sha256_sign(
    key_tok: u64,
    msg_ptr: *const u8,
    msg_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let msg = unsafe { bytes_from_raw(msg_ptr, msg_len) };
    let Ok(guard) = global_vault().lock() else {
        return 5;
    };
    match guard.hmac_sha256_sign(key_tok, msg) {
        Ok(tag) => unsafe { write_out_buf(&tag, out_ptr, out_len) },
        Err(e) => e as i32,
    }
}

/// # Safety
/// `msg_ptr` and `tag_ptr` must be valid for their respective lengths when non-zero.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_hmac_sha256_verify(
    key_tok: u64,
    msg_ptr: *const u8,
    msg_len: usize,
    tag_ptr: *const u8,
    tag_len: usize,
) -> i64 {
    let msg = unsafe { bytes_from_raw(msg_ptr, msg_len) };
    let tag = unsafe { bytes_from_raw(tag_ptr, tag_len) };
    let Ok(guard) = global_vault().lock() else {
        return 0;
    };
    i64::from(guard.hmac_sha256_verify(key_tok, msg, tag))
}

/// v0.15 total destroy: frees the handle on every path, then reports the errno.
#[no_mangle]
pub extern "C" fn binaric_rt_key_destroy_total(key_tok: u64, expected_alg: u16) -> i32 {
    let Ok(mut guard) = global_vault().lock() else {
        return 5;
    };
    match guard.destroy_key_total(key_tok, expected_alg) {
        Ok(()) => 0,
        Err(e) => e as i32,
    }
}

#[no_mangle]
pub extern "C" fn binaric_rt_key_destroy(key_tok: u64, expected_alg: u16) -> i32 {
    let Ok(mut guard) = global_vault().lock() else {
        return 5;
    };
    match guard.destroy_key(key_tok, expected_alg) {
        Ok(()) => 0,
        Err(e) => e as i32,
    }
}

/// # Safety
/// `fd` must be a valid open stream socket owned by the caller for the duration of the call;
/// `sni_ptr` must be valid for `sni_len` bytes when `sni_len > 0`.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_tls_connect(
    tok: u64,
    fd: i32,
    sni_ptr: *const u8,
    sni_len: usize,
) -> i32 {
    #[cfg(not(unix))]
    {
        let _ = (tok, fd, sni_ptr, sni_len);
        return 38;
    }
    #[cfg(unix)]
    {
        if fd < 0 {
            return 9;
        }
        let sni = unsafe { bytes_from_raw(sni_ptr, sni_len) };
        let cc = match load_tls_client_cfg() {
            Ok(c) => c,
            Err(e) => return e,
        };
        let mut sess = match tls::TlsSession::client(&cc, sni) {
            Ok(s) => s,
            Err(e) => return e as i32,
        };
        let res = unsafe {
            with_borrowed_stream(fd, |stream| {
                let r = sess.handshake(stream);
                if r.is_err() {
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                }
                r
            })
        };
        match res {
            Ok(()) => {
                let Ok(mut map) = global_tls_sessions().lock() else {
                    return 5;
                };
                map.insert(tok, Arc::new(Mutex::new(sess)));
                0
            }
            Err(e) => e as i32,
        }
    }
}

/// # Safety
/// `fd` must be a valid open stream socket owned by the caller for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_tls_accept(tok: u64, fd: i32) -> i32 {
    #[cfg(not(unix))]
    {
        let _ = (tok, fd);
        return 38;
    }
    #[cfg(unix)]
    {
        if fd < 0 {
            return 9;
        }
        let sc = match load_tls_server_cfg() {
            Ok(c) => c,
            Err(e) => return e,
        };
        let mut sess = match tls::TlsSession::server(&sc) {
            Ok(s) => s,
            Err(e) => return e as i32,
        };
        let res = unsafe {
            with_borrowed_stream(fd, |stream| {
                let r = sess.handshake(stream);
                if r.is_err() {
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                }
                r
            })
        };
        match res {
            Ok(()) => {
                let Ok(mut map) = global_tls_sessions().lock() else {
                    return 5;
                };
                map.insert(tok, Arc::new(Mutex::new(sess)));
                0
            }
            Err(e) => e as i32,
        }
    }
}

/// # Safety
/// `fd` must be a valid open stream socket owned by the caller for the duration of the call;
/// `out_ptr` and `out_len` must be valid, writable non-null pointers.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_tls_read(
    tok: u64,
    fd: i32,
    max_len: i64,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    #[cfg(not(unix))]
    {
        let _ = (tok, fd, max_len, out_ptr, out_len);
        return 38;
    }
    #[cfg(unix)]
    {
        if max_len < 0 {
            return 22;
        }
        if fd < 0 {
            return 9;
        }
        let handle = {
            let Ok(map) = global_tls_sessions().lock() else {
                return 5;
            };
            let Some(h) = map.get(&tok) else {
                return 9;
            };
            Arc::clone(h)
        };
        let Ok(mut sess) = handle.lock() else {
            return 5;
        };
        let cap = (max_len as usize).min(16 * 1024 * 1024);
        match unsafe { with_borrowed_stream(fd, |stream| sess.read(stream, cap)) } {
            Ok(buf) => unsafe { write_out_buf(&buf, out_ptr, out_len) },
            Err(e) => e as i32,
        }
    }
}

/// # Safety
/// `fd` must be a valid open stream socket owned by the caller for the duration of the call;
/// `data_ptr` must be valid for `data_len` bytes when `data_len > 0`; `out_written` may be null.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_tls_write(
    tok: u64,
    fd: i32,
    data_ptr: *const u8,
    data_len: usize,
    out_written: *mut i64,
) -> i32 {
    #[cfg(not(unix))]
    {
        let _ = (tok, fd, data_ptr, data_len, out_written);
        return 38;
    }
    #[cfg(unix)]
    {
        if fd < 0 {
            return 9;
        }
        let data = unsafe { bytes_from_raw(data_ptr, data_len) };
        let handle = {
            let Ok(map) = global_tls_sessions().lock() else {
                return 5;
            };
            let Some(h) = map.get(&tok) else {
                return 9;
            };
            Arc::clone(h)
        };
        let Ok(mut sess) = handle.lock() else {
            return 5;
        };
        match unsafe { with_borrowed_stream(fd, |stream| sess.write(stream, data)) } {
            Ok(n) => {
                if !out_written.is_null() {
                    unsafe {
                        *out_written = n as i64;
                    }
                }
                0
            }
            Err(e) => e as i32,
        }
    }
}

/// # Safety
/// If `fd >= 0`, `fd` must be a valid open stream socket owned by the caller for the duration of
/// the call.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_tls_close(tok: u64, fd: i32) -> i32 {
    #[cfg(not(unix))]
    {
        let _ = (tok, fd);
        return 38;
    }
    #[cfg(unix)]
    {
        let handle = {
            let Ok(mut map) = global_tls_sessions().lock() else {
                return 5;
            };
            let Some(h) = map.remove(&tok) else {
                return 9;
            };
            h
        };
        if fd >= 0 {
            if let Ok(mut sess) = handle.lock() {
                unsafe {
                    with_borrowed_stream(fd, |stream| sess.close(stream));
                }
            }
        }
        0
    }
}

#[no_mangle]
pub extern "C" fn binaric_rt_tls_abort(tok: u64) {
    if let Ok(mut map) = global_tls_sessions().lock() {
        map.remove(&tok);
    }
}
