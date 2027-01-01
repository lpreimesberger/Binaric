// Copyright (c) 2026 Creative Artistic Technology Camp

pub mod deadline;
pub mod os_errno;
#[cfg(windows)]
pub mod os_private;
pub mod tls;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ed25519_dalek::{Signature as EdSig, Signer as _, SigningKey as EdSk, VerifyingKey as EdPk};
use fips203::ml_kem_1024;
use fips203::traits::{Decaps as _, Encaps as _, KeyGen as _, SerDes as _};
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use hmac::{Hmac, Mac};
use p384::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p384::ecdsa::{Signature as P384Sig, SigningKey as P384Sk, VerifyingKey as P384Pk};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::collections::{BTreeMap, HashMap};
use std::ptr;
use std::slice;
use std::sync::{Arc, Mutex, OnceLock};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

mod keystore;
pub mod tpm2;
mod tpm2_sess;
pub use keystore::{
    key_alg_from_name, parse_key_material, seed_len_range, valid_slot_name, KeyAssuranceTier,
    KeyFlags, KeyOrigin, KeyPolicyFile, KeyPolicySlot, KeyProvider, KeySlotConfig, KeyStore,
    NativeHmac, OpenedKey, P384Signer, SoftwareKeyProvider, UnavailableKeyProvider,
    MAX_KEY_FILE_BYTES,
};

pub const ALG_ED25519: u16 = 1;
pub const ALG_ML_DSA_87: u16 = 2;

pub const KEY_ALG_ML_DSA_87: u16 = 0;
pub const KEY_ALG_ED25519: u16 = 1;
pub const KEY_ALG_AES_256_GCM: u16 = 2;
pub const KEY_ALG_HMAC_SHA256: u16 = 3;
pub const KEY_ALG_HMAC_SHA384: u16 = 4;
pub const KEY_ALG_HMAC_SHA512: u16 = 5;
pub const KEY_ALG_ML_KEM_1024: u16 = 6;
pub const KEY_ALG_KDF_SECRET: u16 = 7;
/// v0.20a: ECDSA over NIST P-384 / SHA-384 (`ES384`).
pub const KEY_ALG_ECDSA_P384: u16 = 8;

/// ML-KEM-1024 (FIPS 203) encapsulation key / ciphertext length in bytes.
pub const ML_KEM_1024_EK_LEN: usize = ml_kem_1024::EK_LEN;
pub const ML_KEM_1024_CT_LEN: usize = ml_kem_1024::CT_LEN;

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

/// ML-KEM-1024 key pair from the 64-byte FIPS 203 seed `d || z`: `(ek, dk)`. Deterministic.
pub fn mlkem1024_keygen_from_seed(seed: &[u8; 64]) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    d.copy_from_slice(&seed[..32]);
    z.copy_from_slice(&seed[32..]);
    let (ek, dk) = ml_kem_1024::KG::keygen_from_seed(d, z);
    d.zeroize();
    z.zeroize();
    (
        ek.into_bytes().to_vec(),
        Zeroizing::new(dk.into_bytes().to_vec()),
    )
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

// ---- v0.25 host-side KEM / AEAD helpers (`binaric msg`) -------------------------------------
// These operate on caller-held key bytes, unlike the handle-based `KeyVault` API that guest
// programs use. Secret outputs are returned in `Zeroizing` buffers.

/// ML-KEM-1024 decapsulation key length in bytes (FIPS 203 `dk`).
pub const ML_KEM_1024_DK_LEN: usize = ml_kem_1024::DK_LEN;

/// Fills `buf` from the OS RNG.
pub fn os_random(buf: &mut [u8]) -> Result<(), String> {
    OsRng
        .try_fill_bytes(buf)
        .map_err(|e| format!("OS random generator failed: {e}"))
}

/// Fresh ML-KEM-1024 key pair `(ek, dk)`.
pub fn mlkem1024_keygen() -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    let (ek, dk) = ml_kem_1024::KG::try_keygen().map_err(|e| e.to_string())?;
    let dk = Zeroizing::new(dk.into_bytes().to_vec());
    Ok((ek.into_bytes().to_vec(), dk))
}

/// The encapsulation key embedded in a decapsulation key (`dk = dk_pke || ek || H(ek) || z`,
/// FIPS 203 algorithm 16). `None` when `dk` has the wrong length.
pub fn mlkem1024_ek_from_dk(dk: &[u8]) -> Option<&[u8]> {
    const DK_PKE_LEN: usize = 384 * 4;
    if dk.len() != ML_KEM_1024_DK_LEN {
        return None;
    }
    dk.get(DK_PKE_LEN..DK_PKE_LEN + ML_KEM_1024_EK_LEN)
}

/// Encapsulates to `ek`: `(ciphertext, 32-byte shared secret)`.
pub fn mlkem1024_encap_raw(ek: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    let ek = <[u8; ml_kem_1024::EK_LEN]>::try_from(ek)
        .map_err(|_| "invalid ML-KEM-1024 encapsulation key length".to_string())?;
    let ek = ml_kem_1024::EncapsKey::try_from_bytes(ek).map_err(|e| e.to_string())?;
    let (ssk, ct) = ek.try_encaps().map_err(|e| e.to_string())?;
    let secret = Zeroizing::new(ssk.into_bytes().to_vec());
    Ok((ct.into_bytes().to_vec(), secret))
}

/// Decapsulates `ct` with `dk`. A forged ciphertext of the right length yields FIPS 203
/// implicit rejection (a pseudorandom secret, no error): authenticate with an AEAD.
pub fn mlkem1024_decap_raw(dk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    if dk.len() != ml_kem_1024::DK_LEN {
        return Err("invalid ML-KEM-1024 decapsulation key length".to_string());
    }
    let ct = <[u8; ml_kem_1024::CT_LEN]>::try_from(ct)
        .map_err(|_| "invalid ML-KEM-1024 ciphertext length".to_string())?;
    let mut dk_arr = Zeroizing::new([0u8; ml_kem_1024::DK_LEN]);
    dk_arr.copy_from_slice(dk);
    let dk = ml_kem_1024::DecapsKey::try_from_bytes(*dk_arr).map_err(|e| e.to_string())?;
    let ct = ml_kem_1024::CipherText::try_from_bytes(ct).map_err(|e| e.to_string())?;
    let ssk = dk.try_decaps(&ct).map_err(|e| e.to_string())?;
    Ok(Zeroizing::new(ssk.into_bytes().to_vec()))
}

/// AES-256-GCM with a caller-chosen 96-bit nonce; returns `ciphertext || 16-byte tag`.
/// The caller MUST NOT reuse a `(key, nonce)` pair.
pub fn aes256_gcm_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    Aes256Gcm::new(key.into())
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| "AES-256-GCM seal failed".to_string())
}

/// Inverse of [`aes256_gcm_seal`]; fails on any tag mismatch.
pub fn aes256_gcm_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    Aes256Gcm::new(key.into())
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| "AES-256-GCM open failed".to_string())
}

// ---- v0.20a ECDSA P-384 (ES384) ----------------------------------------------------------

pub const ECDSA_P384_SCALAR_LEN: usize = 48;
/// Uncompressed SEC1: `0x04 || x(48 BE) || y(48 BE)`.
pub const ECDSA_P384_PUBKEY_LEN: usize = 97;
/// Raw `r(48 BE) || s(48 BE)` (the RFC 7515 `ES384` JWS signature form).
pub const ECDSA_P384_SIG_LEN: usize = 96;

/// The 97-byte uncompressed SEC1 public key of `scalar`; `EINVAL` unless the scalar lies in
/// `1..n-1`.
pub fn ecdsa_p384_pubkey_from_scalar(scalar: &[u8; 48]) -> Result<Vec<u8>, i64> {
    let sk = P384Sk::from_slice(scalar).map_err(|_| 22i64)?;
    Ok(sk
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec())
}

/// A fresh key: `(97-byte public key, 48-byte scalar)`. The scalar is drawn from the OS RNG
/// and rejection-sampled into `1..n-1`.
pub fn ecdsa_p384_keygen() -> Result<(Vec<u8>, Zeroizing<[u8; 48]>), i64> {
    let mut scalar = Zeroizing::new([0u8; 48]);
    for _ in 0..64 {
        OsRng.try_fill_bytes(&mut *scalar).map_err(|_| 5i64)?;
        if let Ok(pk) = ecdsa_p384_pubkey_from_scalar(&scalar) {
            return Ok((pk, scalar));
        }
    }
    Err(5)
}

/// ECDSA over a precomputed SHA-384 `digest`. Deterministic (RFC 6979, HMAC-SHA-384 DRBG). The
/// `p384`/`ecdsa` 0.16 signer does NOT low-S normalize: `s` is whatever the algorithm yields
/// (JWS / WebPKI do not require low-S). 96-byte raw `r || s`.
pub fn ecdsa_p384_sign_digest(scalar: &[u8; 48], digest: &[u8; 48]) -> Result<Vec<u8>, i64> {
    let sk = P384Sk::from_slice(scalar).map_err(|_| 22i64)?;
    let sig: P384Sig = sk.sign_prehash(digest).map_err(|_| 5i64)?;
    Ok(sig.to_bytes().to_vec())
}

/// `ES384`: ECDSA over `SHA-384(msg)`, 96-byte raw `r || s`.
pub fn ecdsa_p384_sign(scalar: &[u8; 48], msg: &[u8]) -> Result<Vec<u8>, i64> {
    ecdsa_p384_sign_digest(scalar, &sha384_digest(msg))
}

/// Verifies a 96-byte raw `r || s` over `SHA-384(msg)` against a 97-byte uncompressed SEC1 key.
/// Total: any malformed length, tag, off-curve point, or `r` / `s` outside `1..n-1` is `false`.
/// High-S signatures are accepted (not malleability-hardened; JWS does not require low-S).
pub fn ecdsa_p384_verify(pk_bytes: &[u8], msg: &[u8], sig_bytes: &[u8]) -> bool {
    if pk_bytes.len() != ECDSA_P384_PUBKEY_LEN
        || pk_bytes[0] != 0x04
        || sig_bytes.len() != ECDSA_P384_SIG_LEN
    {
        return false;
    }
    let Ok(pk) = P384Pk::from_sec1_bytes(pk_bytes) else {
        return false;
    };
    let Ok(sig) = P384Sig::from_slice(sig_bytes) else {
        return false;
    };
    pk.verify_prehash(&sha384_digest(msg), &sig).is_ok()
}

/// A software ECDSA P-384 signer holding its own zeroizing copy of the scalar (used by the TLS
/// path; the copy dies with the last reference).
pub struct SoftEcdsaP384 {
    scalar: Zeroizing<[u8; 48]>,
    public_key: Vec<u8>,
}

impl SoftEcdsaP384 {
    pub fn new(scalar: &[u8; 48]) -> Result<Self, i64> {
        let public_key = ecdsa_p384_pubkey_from_scalar(scalar)?;
        Ok(Self {
            scalar: Zeroizing::new(*scalar),
            public_key,
        })
    }
}

impl P384Signer for SoftEcdsaP384 {
    fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }
    fn sign_digest(&self, digest: &[u8; 48]) -> Result<Vec<u8>, i64> {
        ecdsa_p384_sign_digest(&self.scalar, digest)
    }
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

pub fn sha384_digest(msg: &[u8]) -> [u8; 48] {
    let digest = Sha384::digest(msg);
    let mut out = [0u8; 48];
    out.copy_from_slice(&digest);
    out
}

pub fn sha512_digest(msg: &[u8]) -> [u8; 64] {
    let digest = Sha512::digest(msg);
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    out
}

/// HMAC-SHA384 of `msg` under `key` (any key length, RFC 2104).
pub fn hmac_sha384_tag(key: &[u8], msg: &[u8]) -> Result<Vec<u8>, i64> {
    let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(key).map_err(|_| 22i64)?;
    mac.update(msg);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// HMAC-SHA512 of `msg` under `key` (any key length, RFC 2104).
pub fn hmac_sha512_tag(key: &[u8], msg: &[u8]) -> Result<Vec<u8>, i64> {
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(key).map_err(|_| 22i64)?;
    mac.update(msg);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Overwrite `v` with zeros (volatile, so the stores are not elided) and then `forget` it.
///
/// Soundness of wipe-then-forget for `hmac::Hmac<D>`: in hmac 0.12.1 / digest 0.10.7 /
/// block-buffer 0.10.4 / sha2 0.10.9, `Hmac<D>` is `CoreWrapper<HmacCore<D>>`, which is
/// `{ core: HmacCore<D>, buffer: BlockBuffer<BlockSize, Eager> }`; `HmacCore<D>` is
/// `{ digest, opad_digest, (reset feature) ipad_digest }` of `Sha{384,512}VarCore`
/// (`{ state: [u64; 8], block_len: u128 }`), and `BlockBuffer` is
/// `{ buffer: GenericArray<u8, BlockSize>, pos: u8, PhantomData }`. It is all inline plain
/// data: no heap pointers, no `Drop` impl anywhere in the chain, so skipping the destructor
/// leaks nothing, and all-zero bytes are never observed again because the value is forgotten.
/// The HMAC core state (ipad/opad digests) is derived from, and equivalent to, the key.
fn wipe_forget<T>(v: &mut T) {
    // Wipe in place (not by value) so no moved-from copy is left behind in the caller's frame.
    let p = v as *mut T as *mut u8;
    for i in 0..core::mem::size_of::<T>() {
        unsafe { core::ptr::write_volatile(p.add(i), 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// RFC 5869 extract-then-expand on a concrete HMAC. Keeps the PRK, every T(i) block and every
/// PRK/IKM-keyed HMAC state in wiped memory (the `hkdf` crate leaves them behind).
fn hkdf_hmac<M>(ikm: &[u8], salt: &[u8], info: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>, i64>
where
    M: Mac + hmac::digest::KeyInit + hmac::digest::FixedOutputReset,
{
    let hash_len = <M as hmac::digest::OutputSizeUser>::output_size();
    if len > 255 * hash_len {
        return Err(22);
    }
    // Extract: PRK = HMAC(salt or HashLen zeros, IKM).
    let zero_salt = vec![0u8; hash_len];
    let salt = if salt.is_empty() {
        &zero_salt[..]
    } else {
        salt
    };
    let mut mac = <M as Mac>::new_from_slice(salt).map_err(|_| 22i64)?;
    Mac::update(&mut mac, ikm);
    let mut out = mac.finalize_reset().into_bytes();
    wipe_forget(&mut mac); // its buffered block holds IKM bytes
    core::mem::forget(mac);
    let mut prk = Zeroizing::new(vec![0u8; hash_len]);
    prk.copy_from_slice(&out);
    zeroize::Zeroize::zeroize(out.as_mut_slice());

    // Expand: T(i) = HMAC(PRK, T(i-1) | info | i).
    let mut okm = Zeroizing::new(Vec::with_capacity(len + hash_len));
    let mut t = Zeroizing::new(Vec::with_capacity(hash_len));
    let mut mac = <M as Mac>::new_from_slice(&prk).map_err(|_| 22i64)?;
    let mut i: u8 = 1;
    while okm.len() < len {
        Mac::update(&mut mac, &t);
        Mac::update(&mut mac, info);
        Mac::update(&mut mac, &[i]);
        let mut block = mac.finalize_reset().into_bytes();
        t.clear();
        t.extend_from_slice(&block);
        okm.extend_from_slice(&block);
        zeroize::Zeroize::zeroize(block.as_mut_slice());
        i = i.wrapping_add(1);
    }
    wipe_forget(&mut mac);
    core::mem::forget(mac);
    okm.truncate(len);
    Ok(okm)
}

/// RFC 5869 HKDF (extract-then-expand) with SHA-256, SHA-384 (`hash_bits` 384) or SHA-512.
/// `Err(22)` for an unknown hash or when `len` exceeds `255 * HashLen`. An empty `salt` is the
/// RFC's all-zero salt of `HashLen` bytes.
pub fn hkdf_derive(
    hash_bits: u32,
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    len: usize,
) -> Result<Zeroizing<Vec<u8>>, i64> {
    match hash_bits {
        256 => hkdf_hmac::<Hmac<Sha256>>(ikm, salt, info, len),
        384 => hkdf_hmac::<Hmac<Sha384>>(ikm, salt, info, len),
        512 => hkdf_hmac::<Hmac<Sha512>>(ikm, salt, info, len),
        _ => Err(22),
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
enum VaultKey {
    MlDsa87(Zeroizing<Vec<u8>>),
    Ed25519(Zeroizing<[u8; 32]>),
    Aes256Gcm(Zeroizing<[u8; 32]>),
    HmacSha256(Zeroizing<[u8; 32]>),
    HmacSha384(Zeroizing<[u8; 48]>),
    HmacSha512(Zeroizing<[u8; 64]>),
    /// ML-KEM-1024 decapsulation key bytes (3168 B, FIPS 203 `dk`).
    MlKem1024(Zeroizing<Vec<u8>>),
    /// Opaque sealed IKM / PRK: an ML-KEM shared secret or an HKDF output.
    KdfSecret(Zeroizing<Vec<u8>>),
    /// v0.20a: 48-byte big-endian ECDSA P-384 private scalar, in `1..n-1`.
    EcdsaP384(Zeroizing<[u8; 48]>),
    /// v0.20a: a hardware-resident ECDSA P-384 key (TPM native): no scalar in RAM; dropping the
    /// last reference flushes the hardware handle.
    NativeEcdsaP384(#[zeroize(skip)] Arc<dyn P384Signer>),
    /// A hardware-resident HMAC key (v0.19c TPM native): no key bytes in RAM; dropping it
    /// flushes the hardware handle.
    Native(#[zeroize(skip)] Box<dyn NativeHmac>),
}

impl VaultKey {
    fn alg_code(&self) -> u16 {
        match self {
            VaultKey::MlDsa87(_) => KEY_ALG_ML_DSA_87,
            VaultKey::Ed25519(_) => KEY_ALG_ED25519,
            VaultKey::Aes256Gcm(_) => KEY_ALG_AES_256_GCM,
            VaultKey::HmacSha256(_) => KEY_ALG_HMAC_SHA256,
            VaultKey::HmacSha384(_) => KEY_ALG_HMAC_SHA384,
            VaultKey::HmacSha512(_) => KEY_ALG_HMAC_SHA512,
            VaultKey::MlKem1024(_) => KEY_ALG_ML_KEM_1024,
            VaultKey::KdfSecret(_) => KEY_ALG_KDF_SECRET,
            VaultKey::EcdsaP384(_) | VaultKey::NativeEcdsaP384(_) => KEY_ALG_ECDSA_P384,
            VaultKey::Native(n) => n.alg(),
        }
    }
}

#[derive(Default)]
pub struct KeyVault {
    keys: BTreeMap<u64, VaultKey>,
    nonces: BTreeMap<u64, ([u8; 4], u64)>,
    /// Handles minted by `key_open_*`, by token, with the slot they were opened from. A token
    /// absent here is [`KeyOrigin::Ephemeral`]. Moves with its key through `split_off`/`absorb`.
    persistent: BTreeMap<u64, String>,
    /// Slot table, assurance floor and providers, shared by every vault forked from this one.
    store: Arc<Mutex<KeyStore>>,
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
        let slots: Vec<String> = self.persistent.values().cloned().collect();
        self.persistent.clear();
        for slot in slots {
            self.flush_slot(&slot);
        }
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
        out.store = Arc::clone(&self.store);
        for t in key_toks {
            if let Some(k) = self.keys.remove(t) {
                out.keys.insert(*t, k);
                if let Some(slot) = self.persistent.remove(t) {
                    out.persistent.insert(*t, slot);
                }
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
        self.persistent.append(&mut other.persistent);
    }

    // ---- v0.19b key store -------------------------------------------------------------

    /// Runs `f` on the shared key store (slot table, floor, providers).
    pub fn with_store<R>(&self, f: impl FnOnce(&mut KeyStore) -> R) -> R {
        let mut guard = self.store.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard)
    }

    /// `--key-slot <name>=<uri>`: binds a slot and grants the keystore. `EINVAL` bad name or
    /// URI (including an unknown scheme), `EEXIST` duplicate name.
    pub fn configure_slot(&mut self, name: &str, uri: &str) -> Result<(), i64> {
        self.with_store(|s| s.configure_slot(name, uri, None, KeyAssuranceTier::Software))
    }

    /// `--min-key-tier`: raises the assurance floor (never lowers it).
    pub fn set_min_tier(&mut self, tier: KeyAssuranceTier) {
        self.with_store(|s| s.raise_min_tier(tier));
    }

    /// `--allow-keystore`: grants `Cap<KeyStore>` with no slots configured.
    pub fn allow_keystore(&mut self) {
        self.with_store(|s| s.allow());
    }

    /// `--key-policy <path.json>`.
    pub fn load_policy_file(&mut self, path: &str) -> Result<(), String> {
        self.with_store(|s| s.load_policy_file(path))
    }

    /// Whether a `key_open_*` can reach the store at all (some keystore flag was given).
    pub fn keystore_granted(&self) -> bool {
        self.with_store(|s| s.is_granted())
    }

    /// The origin of the live handle `tok` (`None` when no such handle).
    pub fn key_origin(&self, tok: u64) -> Option<KeyOrigin> {
        if !self.keys.contains_key(&tok) {
            return None;
        }
        Some(match self.persistent.get(&tok) {
            Some(slot) => KeyOrigin::Persistent { slot: slot.clone() },
            None => KeyOrigin::Ephemeral,
        })
    }

    fn flush_slot(&self, slot: &str) {
        self.with_store(|s| s.flush(slot));
    }

    /// `key_open_<alg>`: opens `slot` as algorithm `alg` into the new handle `new_tok` and
    /// returns the public key (empty for symmetric algorithms). Every repeated open mints a
    /// fresh handle onto the same key. Errors per SEALED_KEYS_v0.19.md section 3.2.
    pub fn key_open(&mut self, new_tok: u64, alg: u16, slot: &str) -> Result<Vec<u8>, i64> {
        if self.keys.contains_key(&new_tok) {
            return Err(17);
        }
        let opened = self.with_store(|s| s.open(slot, alg))?;
        // A provider must hand back what was asked for; anything else is a provider bug.
        if opened.key.alg_code() != alg {
            return Err(5);
        }
        self.keys.insert(new_tok, opened.key);
        self.persistent.insert(new_tok, slot.to_string());
        Ok(opened.public_key)
    }

    /// Removes the handle `tok` from the vault (zeroizing its RAM copy on drop) and tells the
    /// provider if it was persistent. Returns what was removed.
    fn remove_handle(&mut self, tok: u64) -> Option<(VaultKey, Option<String>)> {
        let key = self.keys.remove(&tok)?;
        let slot = self.persistent.remove(&tok);
        if let Some(s) = &slot {
            self.flush_slot(s);
        }
        Some((key, slot))
    }

    /// `key_release_<alg>/2`: flushes the session handle and zeroizes the RAM copy. A
    /// persistent slot stays intact (reopenable); an ephemeral key is simply freed. `EINVAL` on
    /// an algorithm mismatch, `EBADF` for an unknown handle; the handle is gone either way.
    pub fn release_key(&mut self, tok: u64, expected_alg: u16) -> Result<(), i64> {
        match self.remove_handle(tok) {
            Some((k, _)) if k.alg_code() == expected_alg => Ok(()),
            Some(_) => Err(22),
            None => Err(9),
        }
    }

    /// Unconditionally drops the handle `tok` (engine reclaim of a leaked or abandoned cap).
    pub fn flush_key(&mut self, tok: u64) {
        drop(self.remove_handle(tok));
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
        self.sign_mldsa87_ctx(tok, msg, RUNTIME_CRYPTO_CTX)
    }

    /// Signs under a caller-supplied FIPS 204 context. `22` when `ctx` is longer than 255 bytes,
    /// `9` when `tok` is not a live ML-DSA-87 key.
    pub fn sign_mldsa87_ctx(&self, tok: u64, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, i64> {
        if ctx.len() > 255 {
            return Err(22);
        }
        let Some(VaultKey::MlDsa87(sk)) = self.keys.get(&tok) else {
            return Err(9);
        };
        mldsa87_sign(sk, msg, ctx).map_err(|_| 5i64)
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

    /// v0.20a `keygen_ecdsa_p384`: a fresh key under `tok`; returns the 97-byte public key.
    pub fn keygen_ecdsa_p384(&mut self, tok: u64) -> Result<Vec<u8>, i64> {
        if self.keys.contains_key(&tok) {
            return Err(17);
        }
        let (pk, scalar) = ecdsa_p384_keygen()?;
        self.keys.insert(tok, VaultKey::EcdsaP384(scalar));
        Ok(pk)
    }

    /// v0.20a `sign_ecdsa_p384`: 96-byte raw `r || s` over `SHA-384(msg)`. `EBADF` for an
    /// unknown handle or one of another algorithm.
    pub fn sign_ecdsa_p384(&self, tok: u64, msg: &[u8]) -> Result<Vec<u8>, i64> {
        match self.keys.get(&tok) {
            Some(VaultKey::EcdsaP384(scalar)) => ecdsa_p384_sign(scalar, msg),
            Some(VaultKey::NativeEcdsaP384(n)) => n.sign_digest(&sha384_digest(msg)),
            _ => Err(9),
        }
    }

    pub fn verify_ecdsa_p384(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        ecdsa_p384_verify(pk, msg, sig)
    }

    /// v0.20a `tls_accept_with_key`: a signing handle onto the live key `tok`, with its public
    /// key. A software key is copied into a fresh zeroizing signer; a hardware key is shared.
    /// The caller revokes the handle when the handshake ends. `EBADF` (9) unless `tok` is a
    /// live ECDSA P-384 key.
    pub fn ecdsa_p384_signer(&self, tok: u64) -> Result<(Vec<u8>, Arc<dyn P384Signer>), i64> {
        match self.keys.get(&tok) {
            Some(VaultKey::EcdsaP384(scalar)) => {
                let s = SoftEcdsaP384::new(scalar)?;
                Ok((s.public_key(), Arc::new(s)))
            }
            Some(VaultKey::NativeEcdsaP384(n)) => Ok((n.public_key(), Arc::clone(n))),
            _ => Err(9),
        }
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
        if let Some(VaultKey::Native(n)) = self.keys.get(&key_tok) {
            return native_tag(&**n, KEY_ALG_HMAC_SHA256, msg);
        }
        let Some(VaultKey::HmacSha256(key_bytes)) = self.keys.get(&key_tok) else {
            return Err(9);
        };
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&**key_bytes).map_err(|_| 22i64)?;
        mac.update(msg);
        Ok(mac.finalize().into_bytes().to_vec())
    }

    pub fn hmac_sha256_verify(&self, key_tok: u64, msg: &[u8], tag: &[u8]) -> bool {
        if let Some(VaultKey::Native(n)) = self.keys.get(&key_tok) {
            return native_tag(&**n, KEY_ALG_HMAC_SHA256, msg).is_ok_and(|t| ct_eq(&t, tag));
        }
        let Some(VaultKey::HmacSha256(key_bytes)) = self.keys.get(&key_tok) else {
            return false;
        };
        let Ok(mut mac) = <Hmac<Sha256> as Mac>::new_from_slice(&**key_bytes) else {
            return false;
        };
        mac.update(msg);
        mac.verify_slice(tag).is_ok()
    }

    pub fn sha384(&self, data: &[u8]) -> Vec<u8> {
        sha384_digest(data).to_vec()
    }

    pub fn sha512(&self, data: &[u8]) -> Vec<u8> {
        sha512_digest(data).to_vec()
    }

    pub fn keygen_hmac_sha384(&mut self, tok: u64) -> Result<(), i64> {
        if self.keys.contains_key(&tok) {
            return Err(17);
        }
        let mut raw = Zeroizing::new([0u8; 48]);
        OsRng.try_fill_bytes(&mut *raw).map_err(|_| 5i64)?;
        self.keys.insert(tok, VaultKey::HmacSha384(raw));
        Ok(())
    }

    pub fn hmac_sha384_sign(&self, key_tok: u64, msg: &[u8]) -> Result<Vec<u8>, i64> {
        if let Some(VaultKey::Native(n)) = self.keys.get(&key_tok) {
            return native_tag(&**n, KEY_ALG_HMAC_SHA384, msg);
        }
        let Some(VaultKey::HmacSha384(key_bytes)) = self.keys.get(&key_tok) else {
            return Err(9);
        };
        hmac_sha384_tag(&**key_bytes, msg)
    }

    /// Constant-time tag comparison (`Mac::verify_slice`).
    pub fn hmac_sha384_verify(&self, key_tok: u64, msg: &[u8], tag: &[u8]) -> bool {
        if let Some(VaultKey::Native(n)) = self.keys.get(&key_tok) {
            return native_tag(&**n, KEY_ALG_HMAC_SHA384, msg).is_ok_and(|t| ct_eq(&t, tag));
        }
        let Some(VaultKey::HmacSha384(key_bytes)) = self.keys.get(&key_tok) else {
            return false;
        };
        let Ok(mut mac) = <Hmac<Sha384> as Mac>::new_from_slice(&**key_bytes) else {
            return false;
        };
        mac.update(msg);
        mac.verify_slice(tag).is_ok()
    }

    pub fn keygen_hmac_sha512(&mut self, tok: u64) -> Result<(), i64> {
        if self.keys.contains_key(&tok) {
            return Err(17);
        }
        let mut raw = Zeroizing::new([0u8; 64]);
        OsRng.try_fill_bytes(&mut *raw).map_err(|_| 5i64)?;
        self.keys.insert(tok, VaultKey::HmacSha512(raw));
        Ok(())
    }

    pub fn hmac_sha512_sign(&self, key_tok: u64, msg: &[u8]) -> Result<Vec<u8>, i64> {
        if let Some(VaultKey::Native(n)) = self.keys.get(&key_tok) {
            return native_tag(&**n, KEY_ALG_HMAC_SHA512, msg);
        }
        let Some(VaultKey::HmacSha512(key_bytes)) = self.keys.get(&key_tok) else {
            return Err(9);
        };
        hmac_sha512_tag(&**key_bytes, msg)
    }

    /// Constant-time tag comparison (`Mac::verify_slice`).
    pub fn hmac_sha512_verify(&self, key_tok: u64, msg: &[u8], tag: &[u8]) -> bool {
        if let Some(VaultKey::Native(n)) = self.keys.get(&key_tok) {
            return native_tag(&**n, KEY_ALG_HMAC_SHA512, msg).is_ok_and(|t| ct_eq(&t, tag));
        }
        let Some(VaultKey::HmacSha512(key_bytes)) = self.keys.get(&key_tok) else {
            return false;
        };
        let Ok(mut mac) = <Hmac<Sha512> as Mac>::new_from_slice(&**key_bytes) else {
            return false;
        };
        mac.update(msg);
        mac.verify_slice(tag).is_ok()
    }

    /// ML-KEM-1024 keygen: the decapsulation key stays in the vault under `tok`; only the
    /// (public) 1568-byte encapsulation key is returned.
    pub fn keygen_mlkem1024(&mut self, tok: u64) -> Result<Vec<u8>, i64> {
        if self.keys.contains_key(&tok) {
            return Err(17);
        }
        let (ek, dk) = ml_kem_1024::KG::try_keygen().map_err(|_| 5i64)?;
        let dk_bytes = Zeroizing::new(dk.into_bytes().to_vec());
        let ek_bytes = ek.into_bytes().to_vec();
        self.keys.insert(tok, VaultKey::MlKem1024(dk_bytes));
        Ok(ek_bytes)
    }

    /// ML-KEM-1024 encapsulation to `ek`: returns the public ciphertext; the 32-byte shared
    /// secret is stored as a `KdfSecret` under `new_tok` and never returned. A malformed `ek`
    /// (wrong length or failed FIPS 203 modulus check) is `EINVAL`.
    pub fn mlkem1024_encap(&mut self, new_tok: u64, ek: &[u8]) -> Result<Vec<u8>, i64> {
        if self.keys.contains_key(&new_tok) {
            return Err(17);
        }
        let Ok(ek_arr) = <[u8; ml_kem_1024::EK_LEN]>::try_from(ek) else {
            return Err(22);
        };
        let ek = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr).map_err(|_| 22i64)?;
        let (ssk, ct) = ek.try_encaps().map_err(|_| 5i64)?;
        let secret = Zeroizing::new(ssk.into_bytes().to_vec());
        self.keys.insert(new_tok, VaultKey::KdfSecret(secret));
        Ok(ct.into_bytes().to_vec())
    }

    /// ML-KEM-1024 decapsulation: the shared secret is stored as a `KdfSecret` under
    /// `new_tok`. `ct` of the wrong length is `EINVAL`; a valid-length forged ciphertext
    /// yields FIPS 203 implicit rejection (a pseudorandom secret, no error).
    pub fn mlkem1024_decap(&mut self, key_tok: u64, new_tok: u64, ct: &[u8]) -> Result<(), i64> {
        if self.keys.contains_key(&new_tok) {
            return Err(17);
        }
        let Some(VaultKey::MlKem1024(dk_bytes)) = self.keys.get(&key_tok) else {
            return Err(9);
        };
        let Ok(ct_arr) = <[u8; ml_kem_1024::CT_LEN]>::try_from(ct) else {
            return Err(22);
        };
        let mut dk_arr = Zeroizing::new([0u8; ml_kem_1024::DK_LEN]);
        if dk_bytes.len() != ml_kem_1024::DK_LEN {
            return Err(22);
        }
        dk_arr.copy_from_slice(dk_bytes);
        let dk = ml_kem_1024::DecapsKey::try_from_bytes(*dk_arr).map_err(|_| 22i64)?;
        let ct = ml_kem_1024::CipherText::try_from_bytes(ct_arr).map_err(|_| 22i64)?;
        let ssk = dk.try_decaps(&ct).map_err(|_| 5i64)?;
        let secret = Zeroizing::new(ssk.into_bytes().to_vec());
        self.keys.insert(new_tok, VaultKey::KdfSecret(secret));
        Ok(())
    }

    /// HKDF expand of the `KdfSecret` behind `src_tok` into `len` bytes. `EBADF` for an
    /// unknown handle or one that is not a `KdfSecret`.
    fn hkdf_okm(
        &self,
        src_tok: u64,
        sha512: bool,
        salt: &[u8],
        info: &[u8],
        len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, i64> {
        let Some(VaultKey::KdfSecret(ikm)) = self.keys.get(&src_tok) else {
            return Err(9);
        };
        hkdf_derive(if sha512 { 512 } else { 384 }, ikm, salt, info, len)
    }

    fn hkdf_mint(
        &mut self,
        src_tok: u64,
        new_tok: u64,
        sha512: bool,
        salt: &[u8],
        info: &[u8],
        out_alg: u16,
    ) -> Result<(), i64> {
        if self.keys.contains_key(&new_tok) {
            return Err(17);
        }
        let len = match out_alg {
            KEY_ALG_AES_256_GCM => 32,
            KEY_ALG_HMAC_SHA384 | KEY_ALG_KDF_SECRET => 48,
            KEY_ALG_HMAC_SHA512 => 64,
            _ => return Err(22),
        };
        let okm = self.hkdf_okm(src_tok, sha512, salt, info, len)?;
        let key = match out_alg {
            KEY_ALG_AES_256_GCM => {
                let mut k = Zeroizing::new([0u8; 32]);
                k.copy_from_slice(&okm);
                VaultKey::Aes256Gcm(k)
            }
            KEY_ALG_HMAC_SHA384 => {
                let mut k = Zeroizing::new([0u8; 48]);
                k.copy_from_slice(&okm);
                VaultKey::HmacSha384(k)
            }
            KEY_ALG_HMAC_SHA512 => {
                let mut k = Zeroizing::new([0u8; 64]);
                k.copy_from_slice(&okm);
                VaultKey::HmacSha512(k)
            }
            _ => VaultKey::KdfSecret(okm),
        };
        self.keys.insert(new_tok, key);
        Ok(())
    }

    /// `hkdf_sha384_derive_aes256gcm`: 32-byte OKM becomes an AES-256-GCM key.
    pub fn hkdf_sha384_derive_aes256gcm(
        &mut self,
        src_tok: u64,
        new_tok: u64,
        salt: &[u8],
        info: &[u8],
    ) -> Result<(), i64> {
        self.hkdf_mint(src_tok, new_tok, false, salt, info, KEY_ALG_AES_256_GCM)
    }

    /// `hkdf_sha384_derive_hmac_sha384`: 48-byte OKM becomes an HMAC-SHA384 key.
    pub fn hkdf_sha384_derive_hmac_sha384(
        &mut self,
        src_tok: u64,
        new_tok: u64,
        salt: &[u8],
        info: &[u8],
    ) -> Result<(), i64> {
        self.hkdf_mint(src_tok, new_tok, false, salt, info, KEY_ALG_HMAC_SHA384)
    }

    /// `hkdf_sha512_derive_hmac_sha512`: 64-byte OKM becomes an HMAC-SHA512 key.
    pub fn hkdf_sha512_derive_hmac_sha512(
        &mut self,
        src_tok: u64,
        new_tok: u64,
        salt: &[u8],
        info: &[u8],
    ) -> Result<(), i64> {
        self.hkdf_mint(src_tok, new_tok, true, salt, info, KEY_ALG_HMAC_SHA512)
    }

    /// `hkdf_sha384_derive_kdf_secret`: 48-byte OKM becomes a new `KdfSecret`.
    pub fn hkdf_sha384_derive_kdf_secret(
        &mut self,
        src_tok: u64,
        new_tok: u64,
        salt: &[u8],
        info: &[u8],
    ) -> Result<(), i64> {
        self.hkdf_mint(src_tok, new_tok, false, salt, info, KEY_ALG_KDF_SECRET)
    }

    /// Legacy `key_destroy_*/1`: on success the key is gone; on failure the cap is handed back
    /// with the key untouched. A persistent handle cannot be destroyed (`EPERM`, nothing flushed:
    /// the cap is still live and `key_release_*` is the way to let go of it).
    pub fn destroy_key(&mut self, key_tok: u64, expected_alg: u16) -> Result<(), i64> {
        match self.keys.get(&key_tok) {
            Some(k) if k.alg_code() == expected_alg => {
                if self.persistent.contains_key(&key_tok) {
                    return Err(keystore::EPERM);
                }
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
    ///
    /// v0.19b: on a persistent handle the session handle is still flushed and the RAM copy
    /// zeroized (a handle is never leaked), but the slot is never erased: `EPERM` (1).
    pub fn destroy_key_total(&mut self, key_tok: u64, expected_alg: u16) -> Result<(), i64> {
        match self.remove_handle(key_tok) {
            Some((k, _)) if k.alg_code() != expected_alg => Err(22),
            Some((_, Some(_))) => Err(keystore::EPERM),
            Some((_, None)) => Ok(()),
            None => Err(9),
        }
    }
}

/// Tag from a hardware-resident key (`EBADF` 9 when the handle serves another algorithm).
fn native_tag(n: &dyn NativeHmac, alg: u16, msg: &[u8]) -> Result<Vec<u8>, i64> {
    if n.alg() != alg {
        return Err(9);
    }
    n.tag(msg)
}

/// Constant-time equality for tags (length is public).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b) {
        acc |= x ^ y;
    }
    std::hint::black_box(acc) == 0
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

/// v0.24 `inflate_raw`: `(ok, data, err)` for one raw DEFLATE stream (RFC 1951: no zlib or gzip
/// wrapper, so no checksum), as a ZIP method-8 member holds it. The limits and errors are those
/// of [`gzip_decompress`]: `max_out` outside `0..=GZIP_MAX_OUT`, a corrupt or truncated stream,
/// or bytes after the final block are `EINVAL` (22); output over `max_out` is `EFBIG` (27).
pub fn inflate_raw(data: &[u8], max_out: i64) -> (bool, Vec<u8>, i64) {
    use flate2::bufread::DeflateDecoder;
    use std::io::Read;
    if !(0..=GZIP_MAX_OUT).contains(&max_out) {
        return (false, Vec::new(), 22);
    }
    let mut dec = DeflateDecoder::new(data);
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

/// v0.25 `crc32`: unsigned IEEE 802.3 / ZIP / PNG / GZIP CRC-32 (`0xEDB88320`).
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(data);
    crc.sum()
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
/// As [`binaric_rt_gzip_compress`].
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_inflate_raw(
    in_ptr: *const u8,
    in_len: usize,
    max_out: i64,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let data = unsafe { bytes_from_raw(in_ptr, in_len) };
    match inflate_raw(data, max_out) {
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
                for path in raw
                    .split(if cfg!(windows) { ';' } else { ':' })
                    .filter(|s| !s.is_empty())
                {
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

/// A handshake that fails leaves the stream unusable, so the socket is shut down.
#[cfg(any(unix, windows))]
fn handshake_or_shutdown(
    sess: &mut tls::TlsSession,
    stream: &mut std::net::TcpStream,
    deadline: Option<std::time::Instant>,
) -> Result<(), i64> {
    let r = sess.handshake(&mut deadline::DeadlineStream::new(stream, deadline));
    if r.is_err() {
        let _ = stream.shutdown(std::net::Shutdown::Both);
    }
    r
}

/// Runs `f` on the caller's socket and its `conn_set_deadline`. `left_ns` is the time the C shim
/// has left on that deadline: negative for none, `0` once it has passed.
#[cfg(any(unix, windows))]
unsafe fn with_borrowed_stream<R>(
    fd: i32,
    left_ns: i64,
    f: impl FnOnce(&mut std::net::TcpStream, Option<std::time::Instant>) -> R,
) -> R {
    let deadline = u64::try_from(left_ns)
        .ok()
        .map(|ns| std::time::Instant::now() + std::time::Duration::from_nanos(ns));
    use std::mem::ManuallyDrop;
    #[cfg(unix)]
    let stream = {
        use std::os::unix::io::FromRawFd;
        unsafe { std::net::TcpStream::from_raw_fd(fd) }
    };
    // Handles have 32 significant bits, so the C shim passes the SOCKET itself as `fd`.
    #[cfg(windows)]
    let stream = {
        use std::os::windows::io::FromRawSocket;
        unsafe { std::net::TcpStream::from_raw_socket(fd as u32 as _) }
    };
    let mut stream = ManuallyDrop::new(stream);
    f(&mut stream, deadline)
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

/// ML-DSA-87 sign with a caller-supplied FIPS 204 context. Returns `22` when `ctx` is longer
/// than 255 bytes.
///
/// # Safety
/// `msg_ptr` and `ctx_ptr` must be valid for their lengths when non-zero; `sig_out_ptr` and `sig_out_len` must be writable.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_sign_mldsa87_ctx(
    tok: u64,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_out_ptr: *mut *mut u8,
    sig_out_len: *mut usize,
) -> i32 {
    let msg = unsafe { bytes_from_raw(msg_ptr, msg_len) };
    let ctx = unsafe { bytes_from_raw(ctx_ptr, ctx_len) };
    let Ok(guard) = global_vault().lock() else {
        return 5;
    };
    match guard.sign_mldsa87_ctx(tok, msg, ctx) {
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

/// ML-DSA-87 verify with a caller-supplied FIPS 204 context.
/// Returns `0` when `ctx` is longer than 255 bytes or the key/signature is invalid.
///
/// # Safety
/// Each pointer must be valid for its length when that length is non-zero.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_verify_mldsa87_ctx(
    pk_ptr: *const u8,
    pk_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
) -> u8 {
    let ctx = unsafe { bytes_from_raw(ctx_ptr, ctx_len) };
    if ctx.len() > 255 {
        return 0;
    }
    let pk = unsafe { bytes_from_raw(pk_ptr, pk_len) };
    let msg = unsafe { bytes_from_raw(msg_ptr, msg_len) };
    let sig = unsafe { bytes_from_raw(sig_ptr, sig_len) };
    u8::from(mldsa87_verify(pk, msg, sig, ctx))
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

/// v0.20a: new ECDSA P-384 key under `tok`; the 97-byte public key comes back through the out
/// pair.
///
/// # Safety
/// `pk_out_ptr` and `pk_out_len` must be valid, writable non-null pointers.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_keygen_ecdsa_p384(
    tok: u64,
    pk_out_ptr: *mut *mut u8,
    pk_out_len: *mut usize,
) -> i32 {
    let Ok(mut guard) = global_vault().lock() else {
        return 5;
    };
    match guard.keygen_ecdsa_p384(tok) {
        Ok(pk) => unsafe { write_out_buf(&pk, pk_out_ptr, pk_out_len) },
        Err(e) => e as i32,
    }
}

/// v0.20a: 96-byte raw `r || s` over `SHA-384(msg)`.
///
/// # Safety
/// `msg_ptr` must be valid for `msg_len` bytes when `msg_len > 0`; `sig_out_ptr` and `sig_out_len` must be writable.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_sign_ecdsa_p384(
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
    match guard.sign_ecdsa_p384(tok, msg) {
        Ok(sig) => unsafe { write_out_buf(&sig, sig_out_ptr, sig_out_len) },
        Err(e) => e as i32,
    }
}

/// # Safety
/// `pk_ptr`, `msg_ptr`, and `sig_ptr` must be valid for their respective lengths when non-zero.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_verify_ecdsa_p384(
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
    i64::from(ecdsa_p384_verify(pk, msg, sig))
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

/// # Safety
/// `in_ptr` must be valid for `in_len` bytes when `in_len > 0`; `out_ptr` and `out_len` must be writable.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_sha384(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let data = unsafe { bytes_from_raw(in_ptr, in_len) };
    let digest = sha384_digest(data);
    unsafe { write_out_buf(&digest, out_ptr, out_len) }
}

/// # Safety
/// As [`binaric_rt_sha384`].
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_sha512(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let data = unsafe { bytes_from_raw(in_ptr, in_len) };
    let digest = sha512_digest(data);
    unsafe { write_out_buf(&digest, out_ptr, out_len) }
}

#[no_mangle]
pub extern "C" fn binaric_rt_keygen_hmac_sha384(tok: u64) -> i32 {
    let Ok(mut guard) = global_vault().lock() else {
        return 5;
    };
    match guard.keygen_hmac_sha384(tok) {
        Ok(()) => 0,
        Err(e) => e as i32,
    }
}

/// # Safety
/// `msg_ptr` must be valid for `msg_len` bytes when `msg_len > 0`; `out_ptr` and `out_len` must be writable.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_hmac_sha384_sign(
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
    match guard.hmac_sha384_sign(key_tok, msg) {
        Ok(tag) => unsafe { write_out_buf(&tag, out_ptr, out_len) },
        Err(e) => e as i32,
    }
}

/// # Safety
/// `msg_ptr` and `tag_ptr` must be valid for their respective lengths when non-zero.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_hmac_sha384_verify(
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
    i64::from(guard.hmac_sha384_verify(key_tok, msg, tag))
}

#[no_mangle]
pub extern "C" fn binaric_rt_keygen_hmac_sha512(tok: u64) -> i32 {
    let Ok(mut guard) = global_vault().lock() else {
        return 5;
    };
    match guard.keygen_hmac_sha512(tok) {
        Ok(()) => 0,
        Err(e) => e as i32,
    }
}

/// # Safety
/// `msg_ptr` must be valid for `msg_len` bytes when `msg_len > 0`; `out_ptr` and `out_len` must be writable.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_hmac_sha512_sign(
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
    match guard.hmac_sha512_sign(key_tok, msg) {
        Ok(tag) => unsafe { write_out_buf(&tag, out_ptr, out_len) },
        Err(e) => e as i32,
    }
}

/// # Safety
/// `msg_ptr` and `tag_ptr` must be valid for their respective lengths when non-zero.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_hmac_sha512_verify(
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
    i64::from(guard.hmac_sha512_verify(key_tok, msg, tag))
}

/// # Safety
/// `ek_out_ptr` and `ek_out_len` must be valid, writable non-null pointers.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_keygen_mlkem1024(
    tok: u64,
    ek_out_ptr: *mut *mut u8,
    ek_out_len: *mut usize,
) -> i32 {
    let Ok(mut guard) = global_vault().lock() else {
        return 5;
    };
    match guard.keygen_mlkem1024(tok) {
        Ok(ek) => unsafe { write_out_buf(&ek, ek_out_ptr, ek_out_len) },
        Err(e) => e as i32,
    }
}

/// Encapsulates to `ek`; the shared secret becomes a `KdfSecret` under `new_tok`.
///
/// # Safety
/// `ek_ptr` must be valid for `ek_len` bytes when `ek_len > 0`; `ct_out_ptr` and `ct_out_len` must be writable.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_mlkem1024_encap(
    new_tok: u64,
    ek_ptr: *const u8,
    ek_len: usize,
    ct_out_ptr: *mut *mut u8,
    ct_out_len: *mut usize,
) -> i32 {
    let ek = unsafe { bytes_from_raw(ek_ptr, ek_len) };
    let Ok(mut guard) = global_vault().lock() else {
        return 5;
    };
    match guard.mlkem1024_encap(new_tok, ek) {
        Ok(ct) => unsafe { write_out_buf(&ct, ct_out_ptr, ct_out_len) },
        Err(e) => e as i32,
    }
}

/// Decapsulates `ct` with the key `key_tok`; the shared secret becomes a `KdfSecret` under `new_tok`.
///
/// # Safety
/// `ct_ptr` must be valid for `ct_len` bytes when `ct_len > 0`.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_mlkem1024_decap(
    key_tok: u64,
    new_tok: u64,
    ct_ptr: *const u8,
    ct_len: usize,
) -> i32 {
    let ct = unsafe { bytes_from_raw(ct_ptr, ct_len) };
    let Ok(mut guard) = global_vault().lock() else {
        return 5;
    };
    match guard.mlkem1024_decap(key_tok, new_tok, ct) {
        Ok(()) => 0,
        Err(e) => e as i32,
    }
}

/// HKDF derivation of a new key from the `KdfSecret` `src_tok`. `kind`: 0 = SHA-384 to
/// AES-256-GCM, 1 = SHA-384 to HMAC-SHA384, 2 = SHA-512 to HMAC-SHA512, 3 = SHA-384 to KdfSecret.
///
/// # Safety
/// `salt_ptr` and `info_ptr` must be valid for their respective lengths when non-zero.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_hkdf_derive(
    kind: u32,
    src_tok: u64,
    new_tok: u64,
    salt_ptr: *const u8,
    salt_len: usize,
    info_ptr: *const u8,
    info_len: usize,
) -> i32 {
    let salt = unsafe { bytes_from_raw(salt_ptr, salt_len) };
    let info = unsafe { bytes_from_raw(info_ptr, info_len) };
    let Ok(mut guard) = global_vault().lock() else {
        return 5;
    };
    let r = match kind {
        0 => guard.hkdf_sha384_derive_aes256gcm(src_tok, new_tok, salt, info),
        1 => guard.hkdf_sha384_derive_hmac_sha384(src_tok, new_tok, salt, info),
        2 => guard.hkdf_sha512_derive_hmac_sha512(src_tok, new_tok, salt, info),
        3 => guard.hkdf_sha384_derive_kdf_secret(src_tok, new_tok, salt, info),
        _ => Err(22),
    };
    match r {
        Ok(()) => 0,
        Err(e) => e as i32,
    }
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

/// v0.19b `key_release_<alg>/2`: flushes the handle and zeroizes its RAM copy on every path; a
/// persistent slot stays intact. Returns 0 or an errno (`EINVAL` algorithm mismatch, `EBADF`).
#[no_mangle]
pub extern "C" fn binaric_rt_key_release(key_tok: u64, expected_alg: u16) -> i32 {
    let Ok(mut guard) = global_vault().lock() else {
        return 5;
    };
    match guard.release_key(key_tok, expected_alg) {
        Ok(()) => 0,
        Err(e) => e as i32,
    }
}

/// v0.19b `--key-slot <name>=<uri>` for the native ELF: binds a slot (and grants the keystore).
/// Returns 0 or an errno (`EINVAL` bad name / URI / unknown scheme, `EEXIST` duplicate).
///
/// # Safety
/// Each pointer must be valid for its length when the length is non-zero.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_key_configure_slot(
    name_ptr: *const u8,
    name_len: usize,
    uri_ptr: *const u8,
    uri_len: usize,
) -> i32 {
    let (name, uri) = unsafe {
        (
            bytes_from_raw(name_ptr, name_len),
            bytes_from_raw(uri_ptr, uri_len),
        )
    };
    let (Ok(name), Ok(uri)) = (std::str::from_utf8(name), std::str::from_utf8(uri)) else {
        return 22;
    };
    let Ok(mut guard) = global_vault().lock() else {
        return 5;
    };
    match guard.configure_slot(name, uri) {
        Ok(()) => 0,
        Err(e) => e as i32,
    }
}

/// v0.19b `--min-key-tier`: `0` software, `1` hw-sealed, `2` hw-native. Raises the floor only.
#[no_mangle]
pub extern "C" fn binaric_rt_key_set_min_tier(tier: u32) -> i32 {
    let Some(t) = KeyAssuranceTier::from_u32(tier) else {
        return 22;
    };
    let Ok(mut guard) = global_vault().lock() else {
        return 5;
    };
    guard.set_min_tier(t);
    0
}

/// v0.19b `--allow-keystore`.
#[no_mangle]
pub extern "C" fn binaric_rt_key_allow_keystore() -> i32 {
    let Ok(mut guard) = global_vault().lock() else {
        return 5;
    };
    guard.allow_keystore();
    0
}

/// v0.19b `--key-policy <path.json>` for the native ELF. 0 on success; otherwise `EINVAL` and a
/// diagnostic in `msg_out` / `msg_len` (free with [`binaric_rt_free`]).
///
/// # Safety
/// `path_ptr` valid for `path_len` bytes; `msg_out` / `msg_len` writable.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_key_load_policy(
    path_ptr: *const u8,
    path_len: usize,
    msg_out: *mut *mut u8,
    msg_len: *mut usize,
) -> i32 {
    let path = unsafe { bytes_from_raw(path_ptr, path_len) };
    let Ok(path) = std::str::from_utf8(path) else {
        return 22;
    };
    let Ok(mut guard) = global_vault().lock() else {
        return 5;
    };
    match guard.load_policy_file(path) {
        Ok(()) => 0,
        Err(msg) => {
            unsafe { write_out_buf(msg.as_bytes(), msg_out, msg_len) };
            22
        }
    }
}

/// v0.19b `key_open_<alg>`: opens slot `slot` as algorithm `alg` into the new handle `tok`.
/// The public key (asymmetric algorithms) is returned through `pk_out` / `pk_len`. Returns 0 or
/// an errno (2 unknown slot, 5 I/O, 13 denied, 22 malformed, 38 backend unavailable).
///
/// # Safety
/// `slot_ptr` valid for `slot_len` bytes; `pk_out` / `pk_len` writable.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_key_open(
    alg: u16,
    tok: u64,
    slot_ptr: *const u8,
    slot_len: usize,
    pk_out: *mut *mut u8,
    pk_len: *mut usize,
) -> i32 {
    let slot = unsafe { bytes_from_raw(slot_ptr, slot_len) };
    let Ok(slot) = std::str::from_utf8(slot) else {
        return 22;
    };
    let Ok(mut guard) = global_vault().lock() else {
        return 5;
    };
    match guard.key_open(tok, alg, slot) {
        Ok(pk) => unsafe { write_out_buf(&pk, pk_out, pk_len) },
        Err(e) => e as i32,
    }
}

/// # Safety
/// `fd` must be a valid open stream socket (on Windows, the SOCKET value) owned by the caller for the duration of the call;
/// `sni_ptr` must be valid for `sni_len` bytes when `sni_len > 0`.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_tls_connect(
    tok: u64,
    fd: i32,
    left_ns: i64,
    sni_ptr: *const u8,
    sni_len: usize,
) -> i32 {
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (tok, fd, left_ns, sni_ptr, sni_len);
        return 38;
    }
    #[cfg(any(unix, windows))]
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
            with_borrowed_stream(fd, left_ns, |stream, deadline| {
                handshake_or_shutdown(&mut sess, stream, deadline)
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
/// `fd` must be a valid open stream socket (on Windows, the SOCKET value) owned by the caller for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_tls_accept(tok: u64, fd: i32, left_ns: i64) -> i32 {
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (tok, fd, left_ns);
        return 38;
    }
    #[cfg(any(unix, windows))]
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
            with_borrowed_stream(fd, left_ns, |stream, deadline| {
                handshake_or_shutdown(&mut sess, stream, deadline)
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

/// v0.20a `tls_accept_with_key`: server handshake over `fd` with the vault key `key_tok` and
/// the PEM certificate chain `pem`. Returns 0 or an errno (22 empty / invalid PEM or the leaf's
/// public key is not the key's, 9 unknown key, handshake errnos as `tls_accept`). The signing
/// handle is revoked as soon as the handshake ends.
///
/// # Safety
/// `fd` must be a valid open stream socket (on Windows, the SOCKET value) owned by the caller for the duration of the call;
/// `pem_ptr` must be valid for `pem_len` bytes when `pem_len > 0`.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_tls_accept_with_key(
    tok: u64,
    fd: i32,
    left_ns: i64,
    key_tok: u64,
    pem_ptr: *const u8,
    pem_len: usize,
) -> i32 {
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (tok, fd, left_ns, key_tok, pem_ptr, pem_len);
        return 38;
    }
    #[cfg(any(unix, windows))]
    {
        if fd < 0 {
            return 9;
        }
        let pem = unsafe { bytes_from_raw(pem_ptr, pem_len) };
        let signer = {
            let Ok(guard) = global_vault().lock() else {
                return 5;
            };
            match guard.ecdsa_p384_signer(key_tok) {
                Ok((_, s)) => s,
                Err(e) => return e as i32,
            }
        };
        let ident = match tls::SealedP384Identity::new(pem, signer) {
            Ok(i) => i,
            Err(e) => return e as i32,
        };
        let mut sess = match tls::TlsSession::server(ident.config()) {
            Ok(s) => s,
            Err(e) => return e as i32,
        };
        let res = unsafe {
            with_borrowed_stream(fd, left_ns, |stream, deadline| {
                handshake_or_shutdown(&mut sess, stream, deadline)
            })
        };
        ident.revoke();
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
/// `fd` must be a valid open stream socket (on Windows, the SOCKET value) owned by the caller for the duration of the call;
/// `out_ptr` and `out_len` must be valid, writable non-null pointers.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_tls_read(
    tok: u64,
    fd: i32,
    left_ns: i64,
    max_len: i64,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (tok, fd, left_ns, max_len, out_ptr, out_len);
        return 38;
    }
    #[cfg(any(unix, windows))]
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
        match unsafe {
            with_borrowed_stream(fd, left_ns, |stream, deadline| {
                sess.read_by(stream, deadline, cap)
            })
        } {
            Ok(buf) => unsafe { write_out_buf(&buf, out_ptr, out_len) },
            Err(e) => e as i32,
        }
    }
}

/// # Safety
/// `fd` must be a valid open stream socket (on Windows, the SOCKET value) owned by the caller for the duration of the call;
/// `data_ptr` must be valid for `data_len` bytes when `data_len > 0`; `out_written` may be null.
#[no_mangle]
pub unsafe extern "C" fn binaric_rt_tls_write(
    tok: u64,
    fd: i32,
    left_ns: i64,
    data_ptr: *const u8,
    data_len: usize,
    out_written: *mut i64,
) -> i32 {
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (tok, fd, left_ns, data_ptr, data_len, out_written);
        return 38;
    }
    #[cfg(any(unix, windows))]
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
        match unsafe {
            with_borrowed_stream(fd, left_ns, |stream, deadline| {
                sess.write_by(stream, deadline, data)
            })
        } {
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
pub unsafe extern "C" fn binaric_rt_tls_close(tok: u64, fd: i32, left_ns: i64) -> i32 {
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (tok, fd, left_ns);
        return 38;
    }
    #[cfg(any(unix, windows))]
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
                    with_borrowed_stream(fd, left_ns, |stream, deadline| {
                        sess.close(&mut deadline::DeadlineStream::new(stream, deadline));
                    });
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

#[cfg(test)]
mod v020a_tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 6979 Appendix A.2.6 (ECDSA, 384 Bits (Prime Field), message "sample", SHA-384).
    #[test]
    fn rfc6979_a_2_6_p384_sha384_known_answer() {
        let x = unhex(
            "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5",
        );
        let ux = unhex(
            "ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13",
        );
        let uy = unhex(
            "8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720",
        );
        let r = unhex(
            "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46",
        );
        let s = unhex(
            "99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8",
        );
        let scalar: [u8; 48] = x.as_slice().try_into().unwrap();
        let pk = ecdsa_p384_pubkey_from_scalar(&scalar).unwrap();
        assert_eq!(pk.len(), 97);
        assert_eq!(pk[0], 0x04);
        assert_eq!(&pk[1..49], ux.as_slice());
        assert_eq!(&pk[49..], uy.as_slice());
        let sig = ecdsa_p384_sign(&scalar, b"sample").unwrap();
        assert_eq!(&sig[..48], r.as_slice());
        assert_eq!(&sig[48..], s.as_slice());
        assert!(ecdsa_p384_verify(&pk, b"sample", &sig));
        // Deterministic: signing twice gives identical bytes.
        assert_eq!(sig, ecdsa_p384_sign(&scalar, b"sample").unwrap());
    }

    #[test]
    fn ecdsa_p384_total_verify_and_scalar_bounds() {
        let (pk, sk) = ecdsa_p384_keygen().unwrap();
        let sig = ecdsa_p384_sign(&sk, b"m").unwrap();
        assert!(ecdsa_p384_verify(&pk, b"m", &sig));
        assert!(!ecdsa_p384_verify(&pk, b"n", &sig));
        assert!(!ecdsa_p384_verify(&pk[..96], b"m", &sig));
        assert!(!ecdsa_p384_verify(&pk, b"m", &sig[..95]));
        let mut compressed = pk[..49].to_vec();
        compressed[0] = 0x02 | (pk[96] & 1);
        assert!(!ecdsa_p384_verify(&compressed, b"m", &sig));
        let mut off = pk.clone();
        off[96] ^= 1;
        assert!(!ecdsa_p384_verify(&off, b"m", &sig));
        let mut zero_r = sig.clone();
        zero_r[..48].fill(0);
        assert!(!ecdsa_p384_verify(&pk, b"m", &zero_r));
        let mut zero_s = sig.clone();
        zero_s[48..].fill(0);
        assert!(!ecdsa_p384_verify(&pk, b"m", &zero_s));
        let mut big_s = sig.clone();
        big_s[48..].fill(0xff);
        assert!(!ecdsa_p384_verify(&pk, b"m", &big_s));
        assert!(ecdsa_p384_pubkey_from_scalar(&[0u8; 48]).is_err());
        assert!(ecdsa_p384_pubkey_from_scalar(&[0xffu8; 48]).is_err());
        let mut one = [0u8; 48];
        one[47] = 1;
        assert!(ecdsa_p384_pubkey_from_scalar(&one).is_ok());
    }
}

#[cfg(test)]
mod v019a_tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn sha384_sha512_fips_180_4_vectors() {
        let two_block = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        assert_eq!(hex(&sha384_digest(b"")), "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b");
        assert_eq!(hex(&sha384_digest(b"abc")), "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
        assert_eq!(hex(&sha384_digest(two_block)), "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039");
        assert_eq!(hex(&sha512_digest(b"")), "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e");
        assert_eq!(hex(&sha512_digest(b"abc")), "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
        assert_eq!(hex(&sha512_digest(two_block)), "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909");
    }

    /// RFC 4231 test cases 1-3 (HMAC-SHA384 / HMAC-SHA512).
    #[test]
    fn hmac_sha384_sha512_rfc4231_vectors() {
        let cases: [(Vec<u8>, Vec<u8>, &str, &str); 3] = [
            (
                vec![0x0b; 20],
                b"Hi There".to_vec(),
                "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
                "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
            ),
            (
                b"Jefe".to_vec(),
                b"what do ya want for nothing?".to_vec(),
                "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
                "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
            ),
            (
                vec![0xaa; 20],
                vec![0xdd; 50],
                "88062608d3e6ad8a0aa2ace014c8a86f0aa635d947ac9febe83ef4e55966144b2a5ab39dc13814b94e3ab6e101a34f27",
                "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb",
            ),
        ];
        for (key, msg, t384, t512) in cases {
            assert_eq!(hex(&hmac_sha384_tag(&key, &msg).unwrap()), t384);
            assert_eq!(hex(&hmac_sha512_tag(&key, &msg).unwrap()), t512);
        }
    }

    /// RFC 5869 Appendix A.1-A.3 (SHA-256 cases, verbatim from the RFC).
    #[test]
    fn hkdf_sha256_rfc5869_vectors() {
        let okm = hkdf_derive(
            256,
            &[0x0b; 22],
            &(0..13u8).collect::<Vec<_>>(),
            &(0xf0..0xfau8).collect::<Vec<_>>(),
            42,
        )
        .unwrap();
        assert_eq!(
            hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
        let okm = hkdf_derive(
            256,
            &(0..0x50u8).collect::<Vec<_>>(),
            &(0x60..0xb0u8).collect::<Vec<_>>(),
            &(0xb0..=0xffu8).collect::<Vec<_>>(),
            82,
        )
        .unwrap();
        assert_eq!(
            hex(&okm),
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"
        );
        let okm = hkdf_derive(256, &[0x0b; 22], &[], &[], 42).unwrap();
        assert_eq!(
            hex(&okm),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        );
    }

    /// RFC 5869 defines no SHA-384/512 vectors. Cross-check: (a) the RFC 5869 A.1 and A.3 inputs
    /// against values computed with Python's stdlib `hmac`/`hashlib` following the RFC 5869 section 2
    /// construction (the same independent HMAC the RFC 4231 vectors above validate), and (b) a
    /// from-scratch extract/expand over this crate's RFC 4231-validated HMAC helpers.
    #[test]
    fn hkdf_sha384_sha512_cross_checks() {
        let salt: Vec<u8> = (0..13u8).collect();
        let info: Vec<u8> = (0xf0..0xfau8).collect();
        let a1_384 = hkdf_derive(384, &[0x0b; 22], &salt, &info, 42).unwrap();
        assert_eq!(
            hex(&a1_384),
            "9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f748b6457763e4f0204fc5"
        );
        let a1_512 = hkdf_derive(512, &[0x0b; 22], &salt, &info, 42).unwrap();
        assert_eq!(
            hex(&a1_512),
            "832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cb"
        );
        let a3_384 = hkdf_derive(384, &[0x0b; 22], &[], &[], 42).unwrap();
        assert_eq!(
            hex(&a3_384),
            "c8c96e710f89b0d7990bca68bcdec8cf854062e54c73a7abc743fade9b242daacc1cea5670415b52849c"
        );
        let a3_512 = hkdf_derive(512, &[0x0b; 22], &[], &[], 42).unwrap();
        assert_eq!(
            hex(&a3_512),
            "f5fa02b18298a72a8c23898a8703472c6eb179dc204c03425c970e3b164bf90fff22d04836d0e2343bac"
        );

        type TagFn = fn(&[u8], &[u8]) -> Result<Vec<u8>, i64>;
        // From-scratch RFC 5869 section 2 over the HMAC helpers, several lengths.
        fn manual(
            tag: TagFn,
            hash_len: usize,
            ikm: &[u8],
            salt: &[u8],
            info: &[u8],
            len: usize,
        ) -> Vec<u8> {
            let salt = if salt.is_empty() {
                vec![0u8; hash_len]
            } else {
                salt.to_vec()
            };
            let prk = tag(&salt, ikm).unwrap();
            let (mut t, mut okm, mut i) = (Vec::new(), Vec::new(), 1u8);
            while okm.len() < len {
                let mut m = t.clone();
                m.extend_from_slice(info);
                m.push(i);
                t = tag(&prk, &m).unwrap();
                okm.extend_from_slice(&t);
                i += 1;
            }
            okm.truncate(len);
            okm
        }
        for len in [1usize, 32, 48, 64, 100, 255] {
            let got = hkdf_derive(384, b"ikm-bytes", b"salt", b"info", len).unwrap();
            assert_eq!(
                &**got,
                &manual(hmac_sha384_tag, 48, b"ikm-bytes", b"salt", b"info", len)[..]
            );
            let got = hkdf_derive(512, b"ikm-bytes", b"", b"info", len).unwrap();
            assert_eq!(
                &**got,
                &manual(hmac_sha512_tag, 64, b"ikm-bytes", b"", b"info", len)[..]
            );
        }
        // Over-long output is EINVAL (255 * HashLen limit).
        assert_eq!(
            hkdf_derive(384, b"k", b"", b"", 255 * 48 + 1).err(),
            Some(22)
        );
    }

    #[test]
    fn hkdf_matches_hkdf_crate() {
        use hkdf::Hkdf;
        let mut rng = OsRng;
        for round in 0..24usize {
            let mut ikm = vec![0u8; 1 + round * 7];
            let mut salt = vec![0u8; (round % 4) * 40];
            let mut info = vec![0u8; round * 3];
            for b in [&mut ikm, &mut salt, &mut info] {
                rng.fill_bytes(b);
            }
            let len = [1usize, 32, 48, 64, 65, 200, 500][round % 7];
            let mut want = vec![0u8; len];
            Hkdf::<Sha384>::new(Some(&salt), &ikm)
                .expand(&info, &mut want)
                .unwrap();
            assert_eq!(
                &**hkdf_derive(384, &ikm, &salt, &info, len).unwrap(),
                &want[..]
            );
            Hkdf::<Sha512>::new(Some(&salt), &ikm)
                .expand(&info, &mut want)
                .unwrap();
            assert_eq!(
                &**hkdf_derive(512, &ikm, &salt, &info, len).unwrap(),
                &want[..]
            );
            Hkdf::<Sha256>::new(Some(&salt), &ikm)
                .expand(&info, &mut want)
                .unwrap();
            assert_eq!(
                &**hkdf_derive(256, &ikm, &salt, &info, len).unwrap(),
                &want[..]
            );
        }
    }

    #[test]
    fn vault_hmac_384_512_sign_verify_destroy() {
        let mut v = KeyVault::new();
        v.keygen_hmac_sha384(1).unwrap();
        v.keygen_hmac_sha512(2).unwrap();
        assert_eq!(v.keygen_hmac_sha384(1), Err(17));
        let t384 = v.hmac_sha384_sign(1, b"msg").unwrap();
        let t512 = v.hmac_sha512_sign(2, b"msg").unwrap();
        assert_eq!((t384.len(), t512.len()), (48, 64));
        assert!(v.hmac_sha384_verify(1, b"msg", &t384));
        assert!(v.hmac_sha512_verify(2, b"msg", &t512));
        assert!(!v.hmac_sha384_verify(1, b"msG", &t384));
        let mut bad = t512.clone();
        bad[0] ^= 1;
        assert!(!v.hmac_sha512_verify(2, b"msg", &bad));
        assert!(!v.hmac_sha512_verify(2, b"msg", &t512[..63]));
        // Wrong algorithm for the handle is EBADF / false.
        assert_eq!(v.hmac_sha384_sign(2, b"x"), Err(9));
        assert!(!v.hmac_sha384_verify(2, b"msg", &t384));
        // Total destroy releases even on algorithm mismatch.
        assert_eq!(v.destroy_key_total(1, KEY_ALG_HMAC_SHA512), Err(22));
        assert_eq!(v.key_count(), 1);
        assert_eq!(v.destroy_key_total(2, KEY_ALG_HMAC_SHA512), Ok(()));
        assert_eq!(v.key_count(), 0);
        assert_eq!(v.destroy_key_total(2, KEY_ALG_HMAC_SHA512), Err(9));
    }

    #[test]
    fn vault_mlkem_roundtrip_and_failures() {
        let mut v = KeyVault::new();
        let ek = v.keygen_mlkem1024(1).unwrap();
        assert_eq!(ek.len(), ML_KEM_1024_EK_LEN);
        let ct = v.mlkem1024_encap(2, &ek).unwrap();
        assert_eq!(ct.len(), ML_KEM_1024_CT_LEN);
        v.mlkem1024_decap(1, 3, &ct).unwrap();
        // Both sides derive the same HMAC key from the shared secret.
        v.hkdf_sha384_derive_hmac_sha384(2, 4, b"s", b"i").unwrap();
        v.hkdf_sha384_derive_hmac_sha384(3, 5, b"s", b"i").unwrap();
        let tag = v.hmac_sha384_sign(4, b"m").unwrap();
        assert!(v.hmac_sha384_verify(5, b"m", &tag));
        // Different info -> different key.
        v.hkdf_sha384_derive_hmac_sha384(3, 6, b"s", b"other")
            .unwrap();
        assert!(!v.hmac_sha384_verify(6, b"m", &tag));
        // Implicit rejection: tampered valid-length ct succeeds with a different secret.
        let mut bad = ct.clone();
        bad[10] ^= 0x55;
        v.mlkem1024_decap(1, 7, &bad).unwrap();
        v.hkdf_sha384_derive_hmac_sha384(7, 8, b"s", b"i").unwrap();
        assert!(!v.hmac_sha384_verify(8, b"m", &tag));
        // Malformed inputs.
        assert_eq!(v.mlkem1024_encap(9, &ek[..100]), Err(22));
        assert_eq!(v.mlkem1024_encap(9, &[0xff; ML_KEM_1024_EK_LEN]), Err(22));
        assert_eq!(v.mlkem1024_decap(1, 9, &ct[..10]), Err(22));
        assert_eq!(v.mlkem1024_decap(2, 9, &ct), Err(9));
        assert_eq!(v.mlkem1024_decap(1, 3, &ct), Err(17));
        assert_eq!(v.key_count(), 8);
    }

    #[test]
    fn vault_hkdf_matches_pure_derivation() {
        let mut v = KeyVault::new();
        v.keys
            .insert(1, VaultKey::KdfSecret(Zeroizing::new(vec![0x0b; 22])));
        v.hkdf_sha384_derive_hmac_sha384(1, 2, b"salt", b"info")
            .unwrap();
        let okm = hkdf_derive(384, &[0x0b; 22], b"salt", b"info", 48).unwrap();
        assert_eq!(
            v.hmac_sha384_sign(2, b"m").unwrap(),
            hmac_sha384_tag(&okm, b"m").unwrap()
        );
        v.hkdf_sha512_derive_hmac_sha512(1, 3, b"salt", b"info")
            .unwrap();
        let okm = hkdf_derive(512, &[0x0b; 22], b"salt", b"info", 64).unwrap();
        assert_eq!(
            v.hmac_sha512_sign(3, b"m").unwrap(),
            hmac_sha512_tag(&okm, b"m").unwrap()
        );
        // AES-256-GCM derived key opens what the pure-derived key sealed.
        v.hkdf_sha384_derive_aes256gcm(1, 4, b"salt", b"info")
            .unwrap();
        let okm = hkdf_derive(384, &[0x0b; 22], b"salt", b"info", 32).unwrap();
        v.keys.insert(
            5,
            VaultKey::Aes256Gcm({
                let mut k = Zeroizing::new([0u8; 32]);
                k.copy_from_slice(&okm);
                k
            }),
        );
        let sealed = v.aead_seal(5, 99, b"aad", b"secret").unwrap();
        assert_eq!(v.aead_open(4, b"aad", &sealed).unwrap(), b"secret");
        // Chained kdf_secret: 48-byte OKM re-derivable.
        v.hkdf_sha384_derive_kdf_secret(1, 6, b"salt", b"info")
            .unwrap();
        v.hkdf_sha384_derive_hmac_sha384(6, 7, b"", b"").unwrap();
        let prk2 = hkdf_derive(384, &[0x0b; 22], b"salt", b"info", 48).unwrap();
        let okm2 = hkdf_derive(384, &prk2, b"", b"", 48).unwrap();
        assert_eq!(
            v.hmac_sha384_sign(7, b"m").unwrap(),
            hmac_sha384_tag(&okm2, b"m").unwrap()
        );
        // Source must be a KdfSecret; duplicate target token is EEXIST.
        assert_eq!(v.hkdf_sha384_derive_hmac_sha384(2, 20, b"", b""), Err(9));
        assert_eq!(v.hkdf_sha384_derive_hmac_sha384(1, 2, b"", b""), Err(17));
        // Destroying a KdfSecret with the wrong alg code still releases it.
        assert_eq!(v.destroy_key_total(6, KEY_ALG_ML_KEM_1024), Err(22));
        assert_eq!(v.destroy_key_total(6, KEY_ALG_KDF_SECRET), Err(9));
    }
}

#[cfg(test)]
mod inflate_tests {
    use super::{inflate_raw, GZIP_MAX_OUT};
    use std::io::Write;

    fn deflate(data: &[u8], level: u32) -> Vec<u8> {
        let mut enc =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::new(level));
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    /// Text-like bytes: enough symbol skew for a dynamic Huffman block.
    fn prose(n: usize) -> Vec<u8> {
        let mut x = 7u32;
        (0..n)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
                b"etaoin shrdlu, etaoin e e t a"[(x >> 16) as usize % 29]
            })
            .collect()
    }

    /// The first block's `BTYPE`: 0 stored, 1 fixed, 2 dynamic.
    fn block_type(stream: &[u8]) -> u8 {
        (stream[0] >> 1) & 3
    }

    #[test]
    fn every_block_type_decodes_and_every_cut_is_refused() {
        let text = prose(6000);
        let cases: [(u8, Vec<u8>, Vec<u8>); 3] = [
            (0, deflate(&text[..300], 0), text[..300].to_vec()),
            // zlib's own output for "hello".
            (
                1,
                vec![0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00],
                b"hello".to_vec(),
            ),
            (2, deflate(&text, 9), text.clone()),
        ];
        for (kind, stream, want) in cases {
            assert_eq!(block_type(&stream), kind);
            assert_eq!(inflate_raw(&stream, 1 << 20), (true, want.clone(), 0));
            for cut in 0..stream.len() {
                assert_eq!(
                    inflate_raw(&stream[..cut], 1 << 20),
                    (false, Vec::new(), 22),
                    "type {kind} cut at {cut}"
                );
            }
            let mut trailing = stream.clone();
            trailing.push(0);
            assert_eq!(inflate_raw(&trailing, 1 << 20), (false, Vec::new(), 22));
            let n = want.len() as i64;
            assert_eq!(inflate_raw(&stream, n), (true, want, 0), "exact cap");
            assert_eq!(inflate_raw(&stream, n - 1), (false, Vec::new(), 27));
        }
    }

    #[test]
    fn empty_stream_caps_and_corruption() {
        // An empty fixed block and an empty stored block both decode to nothing.
        for empty in [&[0x03, 0x00][..], &[0x01, 0, 0, 0xff, 0xff]] {
            assert_eq!(inflate_raw(empty, 0), (true, Vec::new(), 0));
        }
        for cap in [-1, i64::MIN, GZIP_MAX_OUT + 1, i64::MAX] {
            assert_eq!(inflate_raw(&[0x03, 0x00], cap), (false, Vec::new(), 22));
        }
        assert!(inflate_raw(&[0x03, 0x00], GZIP_MAX_OUT).0);
        // Reserved block type, a bad stored length, and a zlib wrapper.
        for bad in [
            &[0x07, 0x00][..],
            &[0x01, 1, 0, 0, 0, 9],
            &[0x78, 0x9c, 0x03, 0x00, 0, 0, 0, 1],
        ] {
            assert_eq!(inflate_raw(bad, 100), (false, Vec::new(), 22), "{bad:?}");
        }
        // A bomb stops at the cap.
        let bomb = deflate(&vec![0; 8 << 20], 9);
        assert!(bomb.len() < 16384);
        assert_eq!(inflate_raw(&bomb, 4096), (false, Vec::new(), 27));
    }
}

#[cfg(test)]
mod v025_host_helper_tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// McGrew & Viega GCM specification, AES-256 test cases 14 and 16.
    #[test]
    fn aes256_gcm_known_answers() {
        let out = aes256_gcm_seal(&[0u8; 32], &[0u8; 12], b"", &[0u8; 16]).unwrap();
        assert_eq!(
            out,
            unhex("cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919")
        );

        let key: [u8; 32] =
            unhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = unhex("cafebabefacedbaddecaf888").try_into().unwrap();
        let aad = unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let pt = unhex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let want = unhex(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f66276fc6ece0f4e1768cddf8853bb2d551b",
        );
        let out = aes256_gcm_seal(&key, &nonce, &aad, &pt).unwrap();
        assert_eq!(out, want);
        assert_eq!(aes256_gcm_open(&key, &nonce, &aad, &out).unwrap(), pt);
        assert!(aes256_gcm_open(&key, &nonce, b"other", &out).is_err());
    }

    /// RFC 5869 Appendix A.1.
    #[test]
    fn hkdf_sha256_rfc5869_case_1() {
        let salt = unhex("000102030405060708090a0b0c");
        let info = unhex("f0f1f2f3f4f5f6f7f8f9");
        let okm = hkdf_derive(256, &[0x0b; 22], &salt, &info, 42).unwrap();
        assert_eq!(
            okm.as_slice(),
            unhex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
        );
    }

    #[test]
    fn mlkem1024_raw_round_trip() {
        let (ek, dk) = mlkem1024_keygen().unwrap();
        assert_eq!(mlkem1024_ek_from_dk(&dk).unwrap(), ek.as_slice());
        let (ct, ss) = mlkem1024_encap_raw(&ek).unwrap();
        assert_eq!(*mlkem1024_decap_raw(&dk, &ct).unwrap(), *ss);
        assert!(mlkem1024_encap_raw(&ek[1..]).is_err());
        assert!(mlkem1024_decap_raw(&dk, &ct[1..]).is_err());
    }
}
