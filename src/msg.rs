// Copyright (c) 2026 Creative Artistic Technology Camp

//! `binaric-msg-v1` signed envelopes and `binaric-msg-sealed-v1` sealed wrappers (v0.25).
//!
//! # Signed envelope
//!
//! A JSON object ([`Envelope`]) carrying a typed payload and its signer's public key. The JSON
//! text is never signed; the signature covers [`Envelope::signed_bytes`]:
//!
//! ```text
//! "binaric-msg-v1" 0x00
//! lp(format)          UTF-8 "binaric-msg-v1"
//! lp(kind)            UTF-8, [a-z0-9_]{1,32}
//! lp(payload_blake3)  32 raw bytes, BLAKE3(payload)
//! lp(signer_alg)      UTF-8 "ml-dsa-87" | "ed25519"
//! lp(signer_pubkey)   raw bytes (2592 | 32)
//! lp(seq)             8 bytes, u64 big-endian
//! ```
//!
//! where `lp(x)` is `u32 big-endian length of x || x`. ML-DSA-87 signs these bytes with the
//! FIPS 204 context [`MSG_SIG_CTX`]; Ed25519 signs them directly (the leading tag is its domain
//! separator). `signer_fingerprint_sha256` is `sha256(signer_pubkey)`, the `pubkey_sha256`
//! convention of `.bpub.json` and of [`TrustRing`].
//!
//! [`Envelope::verify`] proves only that the envelope is self-consistent: anyone can make a key.
//! Use [`verify_trusted`] (or [`check_trust`]) to decide whether the signer counts.
//!
//! # Sealed wrapper
//!
//! [`seal`] encrypts arbitrary bytes (typically a signed `.bmsg.json`) to an ML-KEM-1024 key:
//!
//! ```text
//! (kem_ct, ss) = ML-KEM-1024.Encaps(ek)
//! key          = HKDF-SHA256(ikm  = ss,
//!                            salt = SHA-256(sha256(ek) || kem_ct),
//!                            info = "binaric-msg-sealed-v1-aead", L = 32)
//! aad          = "binaric-msg-sealed-v1" 0x00
//!                lp(format) lp(kem_alg) lp(sha256(ek)) lp(kem_ct)
//! ciphertext   = AES-256-GCM(key, nonce = 12 random bytes, aad, plaintext)   (tag appended)
//! ```
//!
//! The JSON `aad` field is the fixed domain tag `binaric-msg-sealed-v1`; the bytes actually
//! authenticated are the `aad` above. Sealing does not authenticate the sender: sign first.
//!
//! All hex fields are strict lowercase and both JSON objects reject unknown and duplicate
//! fields.

use crate::bundle::{
    decode_hex_bytes, encode_hex_bytes, BundleKeyFile, BundlePubKeyFile, DISCLOSURE_KEM_ALG,
    SIG_ALG_ED25519, SIG_ALG_ML_DSA_87,
};
use crate::trust::{TrustEntry, TrustRing, ED25519_PK_LEN, ML_DSA_87_PK_LEN};
use binaric_crypto_rt::{
    aes256_gcm_open, aes256_gcm_seal, alg_name, ed25519_sign, ed25519_verify, hkdf_derive,
    mldsa87_sign, mldsa87_verify, mlkem1024_decap_raw, mlkem1024_ek_from_dk, mlkem1024_encap_raw,
    os_random, sha256_digest, ML_KEM_1024_CT_LEN, ML_KEM_1024_EK_LEN,
};
use serde::{Deserialize, Serialize};
use std::io::{Read as _, Write as _};
use std::path::Path;
use zeroize::Zeroizing;

/// `format` of a signed envelope.
pub const MSG_FORMAT: &str = "binaric-msg-v1";
/// FIPS 204 context string of envelope signatures.
pub const MSG_SIG_CTX: &[u8] = b"binaric-msg-v1";
/// `format` (and `aad` field) of a sealed wrapper.
pub const SEALED_FORMAT: &str = "binaric-msg-sealed-v1";
/// HKDF `info` of the sealed AEAD key.
pub const SEALED_KDF_INFO: &[u8] = b"binaric-msg-sealed-v1-aead";

/// Largest envelope payload.
pub const MAX_PAYLOAD_LEN: usize = 16 * 1024 * 1024;
/// Largest envelope JSON document.
pub const MAX_ENVELOPE_JSON_LEN: usize = 2 * MAX_PAYLOAD_LEN + 64 * 1024;
/// Largest sealed plaintext: any envelope fits.
pub const MAX_SEALED_PLAINTEXT_LEN: usize = MAX_ENVELOPE_JSON_LEN;
/// Largest sealed JSON document.
pub const MAX_SEALED_JSON_LEN: usize = 2 * MAX_SEALED_PLAINTEXT_LEN + 64 * 1024;

const GCM_TAG_LEN: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum MsgError {
    #[error("malformed message: {0}")]
    Malformed(String),
    #[error("invalid kind (expected [a-z0-9_]{{1,32}})")]
    InvalidKind,
    #[error("{what} exceeds {max} bytes")]
    TooLarge { what: &'static str, max: usize },
    #[error("payload_blake3 does not match the payload")]
    PayloadHashMismatch,
    #[error("signer_fingerprint_sha256 does not match sha256(signer_pubkey)")]
    FingerprintMismatch,
    #[error("signature verification failed")]
    BadSignature,
    #[error("signer {0} is not in the trust ring")]
    Untrusted(String),
    #[error("signer {fingerprint} is trusted but lacks the '{role}' role")]
    MissingRole { fingerprint: String, role: String },
    #[error("unknown role '{0}' (expected author, catalog, or auditor)")]
    UnknownRole(String),
    #[error("key error: {0}")]
    Key(String),
    /// Deliberately carries no detail.
    #[error("cannot open sealed message")]
    CannotOpen,
    #[error("I/O error: {0}")]
    Io(String),
}

// ---- signing keys ---------------------------------------------------------------------------

/// A signing key taken from a `.bkey.json` file.
pub struct SigningKey {
    alg: u16,
    pubkey: Vec<u8>,
    seckey: Zeroizing<Vec<u8>>,
}

impl SigningKey {
    pub fn from_key_file(file: &BundleKeyFile) -> Result<Self, MsgError> {
        let (alg, pubkey, seckey) = file
            .decoded_keys()
            .map_err(|e| MsgError::Key(e.to_string()))?;
        if alg_name(alg) != Some(file.alg.as_str()) {
            return Err(MsgError::Key("alg does not match alg_id".to_string()));
        }
        if pubkey_len(alg) != Some(pubkey.len()) {
            return Err(MsgError::Key("wrong public key length".to_string()));
        }
        Ok(Self {
            alg,
            pubkey,
            seckey,
        })
    }

    pub fn pubkey(&self) -> &[u8] {
        &self.pubkey
    }
}

fn pubkey_len(alg: u16) -> Option<usize> {
    match alg {
        SIG_ALG_ED25519 => Some(ED25519_PK_LEN),
        SIG_ALG_ML_DSA_87 => Some(ML_DSA_87_PK_LEN),
        _ => None,
    }
}

// ---- signed envelope ------------------------------------------------------------------------

/// The `binaric-msg-v1` JSON document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub format: String,
    pub kind: String,
    pub payload_hex: String,
    pub payload_blake3: String,
    pub signer_alg: String,
    pub signer_pubkey_hex: String,
    pub signer_fingerprint_sha256: String,
    pub seq: u64,
    pub sig_hex: String,
}

/// What [`Envelope::verify`] established. `signer` is authentic for `payload`, `kind` and `seq`;
/// it is NOT thereby trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub kind: String,
    pub seq: u64,
    pub payload: Vec<u8>,
    pub alg: u16,
    pub pubkey: Vec<u8>,
    pub fingerprint: [u8; 32],
    /// BLAKE3 of the signed bytes: a stable identifier that does not depend on the (possibly
    /// randomized) signature encoding.
    pub message_id: [u8; 32],
}

impl Verified {
    pub fn fingerprint_hex(&self) -> String {
        encode_hex_bytes(&self.fingerprint)
    }

    pub fn message_id_hex(&self) -> String {
        encode_hex_bytes(&self.message_id)
    }
}

/// Signs `payload` as a `kind` message with sequence number `seq`.
pub fn sign_envelope(
    kind: &str,
    payload: &[u8],
    key: &SigningKey,
    seq: u64,
) -> Result<Envelope, MsgError> {
    check_kind(kind)?;
    check_len("payload", payload.len(), MAX_PAYLOAD_LEN)?;
    let alg = alg_name(key.alg).ok_or_else(|| MsgError::Key("unsupported alg".to_string()))?;
    let digest = *blake3::hash(payload).as_bytes();
    let msg = signed_bytes(kind, &digest, alg, &key.pubkey, seq);
    let sig = match key.alg {
        SIG_ALG_ML_DSA_87 => mldsa87_sign(&key.seckey, &msg, MSG_SIG_CTX),
        _ => ed25519_sign(&key.seckey, &msg),
    }
    .map_err(MsgError::Key)?;
    // Catches a key file whose public and secret halves do not belong together.
    if !verify_sig(key.alg, &key.pubkey, &msg, &sig) {
        return Err(MsgError::Key(
            "public key does not match secret key".to_string(),
        ));
    }
    Ok(Envelope {
        format: MSG_FORMAT.to_string(),
        kind: kind.to_string(),
        payload_hex: encode_hex_bytes(payload),
        payload_blake3: encode_hex_bytes(&digest),
        signer_alg: alg.to_string(),
        signer_pubkey_hex: encode_hex_bytes(&key.pubkey),
        signer_fingerprint_sha256: encode_hex_bytes(&sha256_digest(&key.pubkey)),
        seq,
        sig_hex: encode_hex_bytes(&sig),
    })
}

impl Envelope {
    /// Parses (strictly) but does not verify.
    pub fn from_json(json: &[u8]) -> Result<Self, MsgError> {
        check_len("envelope", json.len(), MAX_ENVELOPE_JSON_LEN)?;
        serde_json::from_slice(json).map_err(|e| MsgError::Malformed(e.to_string()))
    }

    /// Reads and parses `path`, without verifying.
    pub fn load(path: &Path) -> Result<Self, MsgError> {
        Self::from_json(&read_bounded(path, MAX_ENVELOPE_JSON_LEN)?)
    }

    pub fn to_json(&self) -> Result<String, MsgError> {
        serde_json::to_string_pretty(self).map_err(|e| MsgError::Malformed(e.to_string()))
    }

    /// The exact bytes `sig_hex` covers (see the module documentation).
    pub fn signed_bytes(&self) -> Result<Vec<u8>, MsgError> {
        check_kind(&self.kind)?;
        let digest: [u8; 32] = unhex_array(&self.payload_blake3, "payload_blake3")?;
        let pubkey = unhex(&self.signer_pubkey_hex, "signer_pubkey_hex")?;
        Ok(signed_bytes(
            &self.kind,
            &digest,
            &self.signer_alg,
            &pubkey,
            self.seq,
        ))
    }

    /// Checks format, kind, payload hash, key and fingerprint consistency and the signature.
    /// Says nothing about trust.
    pub fn verify(&self) -> Result<Verified, MsgError> {
        if self.format != MSG_FORMAT {
            return Err(MsgError::Malformed("unexpected format".to_string()));
        }
        check_kind(&self.kind)?;
        let alg = match self.signer_alg.as_str() {
            "ml-dsa-87" => SIG_ALG_ML_DSA_87,
            "ed25519" => SIG_ALG_ED25519,
            _ => return Err(MsgError::Malformed("unknown signer_alg".to_string())),
        };
        check_len("payload", self.payload_hex.len() / 2, MAX_PAYLOAD_LEN)?;
        let payload = unhex(&self.payload_hex, "payload_hex")?;
        let digest = *blake3::hash(&payload).as_bytes();
        if unhex_array::<32>(&self.payload_blake3, "payload_blake3")? != digest {
            return Err(MsgError::PayloadHashMismatch);
        }
        let pubkey = unhex(&self.signer_pubkey_hex, "signer_pubkey_hex")?;
        if pubkey_len(alg) != Some(pubkey.len()) {
            return Err(MsgError::Malformed("wrong public key length".to_string()));
        }
        let fingerprint = sha256_digest(&pubkey);
        if unhex_array::<32>(&self.signer_fingerprint_sha256, "signer_fingerprint_sha256")?
            != fingerprint
        {
            return Err(MsgError::FingerprintMismatch);
        }
        let sig = unhex(&self.sig_hex, "sig_hex")?;
        let msg = signed_bytes(&self.kind, &digest, &self.signer_alg, &pubkey, self.seq);
        if !verify_sig(alg, &pubkey, &msg, &sig) {
            return Err(MsgError::BadSignature);
        }
        Ok(Verified {
            kind: self.kind.clone(),
            seq: self.seq,
            payload,
            alg,
            pubkey,
            fingerprint,
            message_id: *blake3::hash(&msg).as_bytes(),
        })
    }
}

fn signed_bytes(kind: &str, digest: &[u8; 32], alg: &str, pubkey: &[u8], seq: u64) -> Vec<u8> {
    let mut out = MSG_SIG_CTX.to_vec();
    out.push(0);
    for field in [
        MSG_FORMAT.as_bytes(),
        kind.as_bytes(),
        digest,
        alg.as_bytes(),
        pubkey,
        &seq.to_be_bytes(),
    ] {
        push_lp(&mut out, field);
    }
    out
}

fn push_lp(out: &mut Vec<u8>, field: &[u8]) {
    // Every field is bounded far below u32::MAX.
    out.extend_from_slice(&(field.len() as u32).to_be_bytes());
    out.extend_from_slice(field);
}

fn verify_sig(alg: u16, pubkey: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    match alg {
        SIG_ALG_ML_DSA_87 => mldsa87_verify(pubkey, msg, sig, MSG_SIG_CTX),
        SIG_ALG_ED25519 => ed25519_verify(pubkey, msg, sig),
        _ => false,
    }
}

// ---- trust ----------------------------------------------------------------------------------

/// The ring entry of a verified signer, which must also hold `required_role` when given
/// (`author`, `catalog` or `auditor`).
pub fn check_trust<'r>(
    verified: &Verified,
    ring: &'r TrustRing,
    required_role: Option<&str>,
) -> Result<&'r TrustEntry, MsgError> {
    if let Some(role) = required_role {
        check_role(role)?;
    }
    let entry = ring
        .lookup(&verified.fingerprint)
        .filter(|e| e.alg == verified.alg && e.pubkey == verified.pubkey)
        .ok_or_else(|| MsgError::Untrusted(verified.fingerprint_hex()))?;
    if let Some(role) = required_role {
        if !entry.roles.iter().any(|r| r == role) {
            return Err(MsgError::MissingRole {
                fingerprint: verified.fingerprint_hex(),
                role: role.to_string(),
            });
        }
    }
    Ok(entry)
}

/// Rejects anything but `author`, `catalog` or `auditor`.
pub fn check_role(role: &str) -> Result<(), MsgError> {
    match role {
        "author" | "catalog" | "auditor" => Ok(()),
        other => Err(MsgError::UnknownRole(other.to_string())),
    }
}

/// [`Envelope::verify`] followed by [`check_trust`].
pub fn verify_trusted(
    envelope: &Envelope,
    ring: &TrustRing,
    required_role: Option<&str>,
) -> Result<(Verified, TrustEntry), MsgError> {
    let verified = envelope.verify()?;
    let entry = check_trust(&verified, ring, required_role)?.clone();
    Ok((verified, entry))
}

// ---- sealed wrapper -------------------------------------------------------------------------

/// A recipient's ML-KEM-1024 encapsulation key.
#[derive(Debug, Clone)]
pub struct RecipientKemPub {
    ek: Vec<u8>,
}

impl RecipientKemPub {
    /// The disclosure KEM key of a `.bpub.json`; an error when it has none.
    pub fn from_pubkey_file(file: &BundlePubKeyFile) -> Result<Self, MsgError> {
        let ek = file
            .disclosure_kem_pubkey()
            .map_err(|e| MsgError::Key(e.to_string()))?
            .ok_or_else(|| {
                MsgError::Key(
                    "public key file has no disclosure KEM key (generate one with \
                     'binaric bundle keygen --with-disclosure-kem')"
                        .to_string(),
                )
            })?;
        Ok(Self { ek })
    }

    /// `sha256(ek)`, the `recipient_kem_sha256` of messages sealed to this key.
    pub fn sha256_hex(&self) -> String {
        encode_hex_bytes(&sha256_digest(&self.ek))
    }
}

/// A recipient's ML-KEM-1024 decapsulation key.
pub struct RecipientKemSecret {
    dk: Zeroizing<Vec<u8>>,
}

impl RecipientKemSecret {
    /// The disclosure KEM key of a `.bkey.json`; an error when it has none.
    pub fn from_key_file(file: &BundleKeyFile) -> Result<Self, MsgError> {
        let dk = file
            .disclosure_kem_seckey()
            .map_err(|e| MsgError::Key(e.to_string()))?
            .ok_or_else(|| MsgError::Key("key file has no disclosure KEM key".to_string()))?;
        Ok(Self { dk })
    }
}

/// The `binaric-msg-sealed-v1` JSON document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sealed {
    pub format: String,
    pub kem_alg: String,
    pub recipient_kem_sha256: String,
    pub kem_ct_hex: String,
    pub nonce_hex: String,
    pub aad: String,
    pub ciphertext_hex: String,
}

impl Sealed {
    pub fn from_json(json: &[u8]) -> Result<Self, MsgError> {
        check_len("sealed message", json.len(), MAX_SEALED_JSON_LEN)?;
        serde_json::from_slice(json).map_err(|_| MsgError::CannotOpen)
    }

    /// Reads and parses `path`.
    pub fn load(path: &Path) -> Result<Self, MsgError> {
        Self::from_json(&read_bounded(path, MAX_SEALED_JSON_LEN)?)
    }

    pub fn to_json(&self) -> Result<String, MsgError> {
        serde_json::to_string_pretty(self).map_err(|e| MsgError::Malformed(e.to_string()))
    }
}

/// Encrypts `plaintext` to `recipient`.
pub fn seal(plaintext: &[u8], recipient: &RecipientKemPub) -> Result<Sealed, MsgError> {
    check_len("plaintext", plaintext.len(), MAX_SEALED_PLAINTEXT_LEN)?;
    if recipient.ek.len() != ML_KEM_1024_EK_LEN {
        return Err(MsgError::Key("wrong KEM public key length".to_string()));
    }
    let (kem_ct, ss) = mlkem1024_encap_raw(&recipient.ek).map_err(MsgError::Key)?;
    let ek_hash = sha256_digest(&recipient.ek);
    let key = sealed_key(&ss, &ek_hash, &kem_ct)?;
    let mut nonce = [0u8; 12];
    os_random(&mut nonce).map_err(MsgError::Io)?;
    let aad = sealed_aad(&ek_hash, &kem_ct);
    let ciphertext = aes256_gcm_seal(&key, &nonce, &aad, plaintext).map_err(MsgError::Key)?;
    Ok(Sealed {
        format: SEALED_FORMAT.to_string(),
        kem_alg: DISCLOSURE_KEM_ALG.to_string(),
        recipient_kem_sha256: encode_hex_bytes(&ek_hash),
        kem_ct_hex: encode_hex_bytes(&kem_ct),
        nonce_hex: encode_hex_bytes(&nonce),
        aad: SEALED_FORMAT.to_string(),
        ciphertext_hex: encode_hex_bytes(&ciphertext),
    })
}

/// Decrypts `sealed`. Every failure is [`MsgError::CannotOpen`].
pub fn open(sealed: &Sealed, secret: &RecipientKemSecret) -> Result<Vec<u8>, MsgError> {
    open_inner(sealed, secret).map_err(|_| MsgError::CannotOpen)
}

fn open_inner(sealed: &Sealed, secret: &RecipientKemSecret) -> Result<Vec<u8>, MsgError> {
    let fail = || MsgError::CannotOpen;
    if sealed.format != SEALED_FORMAT
        || sealed.aad != SEALED_FORMAT
        || sealed.kem_alg != DISCLOSURE_KEM_ALG
        || sealed.ciphertext_hex.len() / 2 > MAX_SEALED_PLAINTEXT_LEN + GCM_TAG_LEN
    {
        return Err(fail());
    }
    let ek_hash = sha256_digest(mlkem1024_ek_from_dk(&secret.dk).ok_or_else(fail)?);
    if unhex_array::<32>(&sealed.recipient_kem_sha256, "recipient_kem_sha256")? != ek_hash {
        return Err(fail());
    }
    let kem_ct: [u8; ML_KEM_1024_CT_LEN] = unhex_array(&sealed.kem_ct_hex, "kem_ct_hex")?;
    let nonce: [u8; 12] = unhex_array(&sealed.nonce_hex, "nonce_hex")?;
    let ciphertext = unhex(&sealed.ciphertext_hex, "ciphertext_hex")?;
    let ss = mlkem1024_decap_raw(&secret.dk, &kem_ct).map_err(|_| fail())?;
    let key = sealed_key(&ss, &ek_hash, &kem_ct)?;
    let aad = sealed_aad(&ek_hash, &kem_ct);
    aes256_gcm_open(&key, &nonce, &aad, &ciphertext).map_err(|_| fail())
}

fn sealed_key(
    ss: &[u8],
    ek_hash: &[u8; 32],
    kem_ct: &[u8],
) -> Result<Zeroizing<[u8; 32]>, MsgError> {
    let salt = sha256_digest(&[ek_hash.as_slice(), kem_ct].concat());
    let okm = hkdf_derive(256, ss, &salt, SEALED_KDF_INFO, 32)
        .map_err(|_| MsgError::Key("key derivation failed".to_string()))?;
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&okm);
    Ok(key)
}

fn sealed_aad(ek_hash: &[u8; 32], kem_ct: &[u8]) -> Vec<u8> {
    let mut out = SEALED_FORMAT.as_bytes().to_vec();
    out.push(0);
    for field in [
        SEALED_FORMAT.as_bytes(),
        DISCLOSURE_KEM_ALG.as_bytes(),
        ek_hash,
        kem_ct,
    ] {
        push_lp(&mut out, field);
    }
    out
}

// ---- helpers --------------------------------------------------------------------------------

fn check_kind(kind: &str) -> Result<(), MsgError> {
    let ok = (1..=32).contains(&kind.len())
        && kind
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    ok.then_some(()).ok_or(MsgError::InvalidKind)
}

fn check_len(what: &'static str, len: usize, max: usize) -> Result<(), MsgError> {
    if len > max {
        return Err(MsgError::TooLarge { what, max });
    }
    Ok(())
}

/// Strict lowercase hex ([`decode_hex_bytes`] also takes uppercase, `+` and outer whitespace).
fn unhex(hex: &str, field: &str) -> Result<Vec<u8>, MsgError> {
    if !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(MsgError::Malformed(format!("{field}: not lowercase hex")));
    }
    decode_hex_bytes(hex).map_err(|e| MsgError::Malformed(format!("{field}: {e}")))
}

fn unhex_array<const N: usize>(hex: &str, field: &str) -> Result<[u8; N], MsgError> {
    if hex.len() != 2 * N {
        return Err(MsgError::Malformed(format!("{field}: wrong length")));
    }
    unhex(hex, field)?
        .try_into()
        .map_err(|_| MsgError::Malformed(format!("{field}: wrong length")))
}

/// Reads at most `max` bytes of `path`; a longer file is an error.
pub fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>, MsgError> {
    let io = |e: std::io::Error| MsgError::Io(format!("'{}': {e}", path.display()));
    let mut out = Vec::new();
    std::fs::File::open(path)
        .map_err(io)?
        .take(max as u64 + 1)
        .read_to_end(&mut out)
        .map_err(io)?;
    check_len("input file", out.len(), max)?;
    Ok(out)
}

/// Writes decrypted data, readable by its owner only.
pub fn write_private(path: &Path, data: &[u8]) -> Result<(), MsgError> {
    let io = |e: std::io::Error| MsgError::Io(format!("'{}': {e}", path.display()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        // An existing file keeps its mode through `open`; tighten it before writing.
        if file.metadata().map_err(io)?.is_file() {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(io)?;
        }
    }
    #[cfg(windows)]
    if file.metadata().map_err(io)?.is_file() {
        binaric_crypto_rt::os_private::restrict_to_user(path).map_err(io)?;
    }
    file.write_all(data).map_err(io)
}
