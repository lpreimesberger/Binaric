// Copyright (c) 2026 Creative Artistic Technology Camp

//! Binaric package & catalog format (v0.1 spec: `PACKAGE_FORMAT_v0.1.md`).
//!
//! This module implements the canonical signed preimages, the on-disk JSON schemas, the
//! local client state under `.binaric/`, and the `binaric pkg ...` CLI. It does NOT touch
//! the IR, `HASH_FORMAT_VERSION`, the `.bnr` container, the BIRC VM, or the effect lattice.

use crate::advisory::{Enforcement, EntryRoot, Retraction, Severity, TrustOpts};
use crate::bundle::{
    decode_hex_bytes, encode_hex_bytes, load_key_file, load_pubkey_file, Bundle, BundlePubKeyFile,
    RootImports, TrustedPubKey,
};
use crate::cloud::format_effect_names;
use crate::hash::HASH_FORMAT_VERSION;
use crate::ir::{EffectMask, SubgraphHash};
use crate::sexpr::format_type;
use crate::store::{decode_history_name, encode_history_name, Store};
use binaric_crypto_rt::tls::TlsConfig;
use binaric_crypto_rt::{
    alg_name, sha256_digest, sign_domain_digest, verify_domain_digest, PKG_RECORD_CTX,
    PKG_SNAPSHOT_CTX,
};
use serde::de::Deserializer;
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Internal BLAKE3 hash domain for the sorted snapshot record list (see §3.2).
pub const PKG_RECORDS_LIST_CTX: &[u8] = b"binaric-pkg-records-v1";

const PKG_RECORD_CTX_STR: &str = "binaric-pkg-record-v1";
const PKG_SNAPSHOT_CTX_STR: &str = "binaric-pkg-snapshot-v1";

const PKG_RECORD_FORMAT: &str = "binaric-pkg-record/1";
const PKG_HEAD_FORMAT: &str = "binaric-pkg-head/1";
const PKG_SNAPSHOT_FORMAT: &str = "binaric-pkg-snapshot/1";
const PKG_PROVENANCE_FORMAT: &str = "binaric-pkg-provenance/1";
const PKG_MIRRORS_FORMAT: &str = "binaric-pkg-mirrors/1";
const PKG_HEADS_FORMAT: &str = "binaric-pkg-heads/1";
const PKG_CONFIG_FORMAT: &str = "binaric-pkg-config/1";

pub const DEFAULT_DIRECTORY_URL: &str = "https://thatcatcamp.github.io/binaric-directory";
const DIRECTORY_CELLS_FORMAT: &str = "binaric-directory-cells/1";

const MAX_NAME_BYTES: usize = 128;
const MAX_SUMMARY_BYTES: usize = 4096;
const MAX_BUNDLE_BYTES: usize = 16 * 1024 * 1024;
const MAX_HEAD_BYTES: usize = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum PkgError {
    #[error("{0}")]
    Msg(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("bundle error: {0}")]
    Bundle(#[from] crate::bundle::BundleError),
    #[error("store error: {0}")]
    Store(#[from] crate::store::StoreError),
}

impl PkgError {
    fn msg(m: impl Into<String>) -> Self {
        PkgError::Msg(m.into())
    }
}

// ---------------------------------------------------------------------------
// Canonical binary encoders (little-endian, matching `src/hash.rs`).
// ---------------------------------------------------------------------------

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn push_bytes_lp(out: &mut Vec<u8>, b: &[u8]) {
    push_u32(out, b.len() as u32);
    out.extend_from_slice(b);
}
fn push_str_lp(out: &mut Vec<u8>, s: &str) {
    push_bytes_lp(out, s.as_bytes());
}
fn push_hash32(out: &mut Vec<u8>, h: &[u8; 32]) {
    out.extend_from_slice(h);
}
fn push_opt_hash32(out: &mut Vec<u8>, opt: &Option<[u8; 32]>) {
    match opt {
        None => out.push(0),
        Some(h) => {
            out.push(1);
            push_hash32(out, h);
        }
    }
}

/// Strict lowercase 64-hex parse (uppercase or wrong length is a parse error, per §2).
fn parse_hex32_lower(s: &str) -> Result<[u8; 32], String> {
    if s.len() != 64 {
        return Err(format!("expected 64 lowercase hex chars, got {}", s.len()));
    }
    let bytes = s.as_bytes();
    if !bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err("hex string must be strictly lowercase".to_string());
    }
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(bytes.chunks(2)) {
        let hi = (pair[0] as char).to_digit(16).unwrap();
        let lo = (pair[1] as char).to_digit(16).unwrap();
        *slot = ((hi << 4) | lo) as u8;
    }
    Ok(out)
}

fn hex32_lower(h: &[u8; 32]) -> String {
    encode_hex_bytes(h)
}

fn parse_lower_hex(s: &str) -> Result<Vec<u8>, String> {
    if s.is_empty() || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err("hex string must be non-empty and strictly lowercase".to_string());
    }
    decode_hex_bytes(s)
}

fn validate_package_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_NAME_BYTES {
        return Err(format!(
            "package name must be 1..={MAX_NAME_BYTES} bytes, got {}",
            name.len()
        ));
    }
    if name
        .chars()
        .any(|c| c.is_ascii_whitespace() || c.is_control())
    {
        return Err("package name must not contain whitespace or control characters".to_string());
    }
    if name.starts_with('/') || name.ends_with('/') {
        return Err("package name must not have leading/trailing '/'".to_string());
    }
    if name
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err("package name must not contain empty, '.', or '..' path segments".to_string());
    }
    if encode_history_name(name).len() + 5 > 255 {
        return Err("encoded package name exceeds the 255-byte filename cap".to_string());
    }
    Ok(())
}

fn effect_name_bit(name: &str) -> Option<u64> {
    Some(match name {
        "io" => EffectMask::IO.0,
        "kv" => EffectMask::KV.0,
        "secret" => EffectMask::SECRET.0,
        "clock" => EffectMask::CLOCK.0,
        "http" => EffectMask::HTTP.0,
        "fs" => EffectMask::FS.0,
        "net" => EffectMask::NET.0,
        "crypto" => EffectMask::CRYPTO.0,
        "hw" => EffectMask::HW.0,
        "raw" => EffectMask::RAW.0,
        "sched" => EffectMask::SCHED.0,
        "proc" => EffectMask::PROC.0,
        "env" => EffectMask::ENV.0,
        "ui" => EffectMask::UI.0,
        "clipboard" => EffectMask::CLIPBOARD.0,
        "trust" => EffectMask::TRUST.0,
        _ => return None,
    })
}

fn effect_names_to_mask(names: &[String]) -> Result<EffectMask, String> {
    let mut bits = 0u64;
    for n in names {
        let bit = effect_name_bit(n).ok_or_else(|| format!("unknown effect name '{n}'"))?;
        if bits & bit != 0 {
            return Err(format!("duplicate effect name '{n}'"));
        }
        bits |= bit;
    }
    Ok(EffectMask(bits))
}

fn alg_name_strict(alg_id: u16) -> Result<&'static str, String> {
    alg_name(alg_id).ok_or_else(|| format!("unsupported algorithm id {alg_id}"))
}

// ---------------------------------------------------------------------------
// Canonical (in-memory) model.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorKey {
    pub alg_id: u16,
    pub pubkey: Vec<u8>,
}

impl AuthorKey {
    pub fn pubkey_sha256(&self) -> String {
        encode_hex_bytes(&sha256_digest(&self.pubkey))
    }
    pub fn alg_name(&self) -> String {
        alg_name_strict(self.alg_id)
            .unwrap_or("unknown")
            .to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkgSignature {
    pub alg_id: u16,
    pub sig: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootSignature {
    pub args: Vec<String>,
    pub results: Vec<String>,
    pub declared_effects: EffectMask,
    pub derived_effects: EffectMask,
    pub entry_caps: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPackageRecord {
    pub author: AuthorKey,
    pub name: String,
    pub seq: u64,
    pub bundle_id: [u8; 32],
    pub hash_version: u32,
    pub root_hashes: BTreeMap<String, [u8; 32]>,
    pub effects: EffectMask,
    pub entry_caps: Vec<String>,
    pub root_signatures: BTreeMap<String, RootSignature>,
    pub summary: String,
    pub license: String,
    pub copyright: Vec<String>,
    /// BLAKE3 of the exact `.bnr` file. `bundle_id` covers only the ROOTS section, so without this
    /// anyone could change other sections. `None` for records made before v0.33.
    pub bundle_file_blake3: Option<[u8; 32]>,
    pub signature: PkgSignature,
    pub mirrors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogHead {
    pub seq: u64,
    pub prev_snapshot: Option<[u8; 32]>,
    pub records_digest: [u8; 32],
    pub record_count: u32,
    pub snapshot_hash: [u8; 32],
    pub signer: AuthorKey,
    pub signature: PkgSignature,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogSnapshot {
    pub head: CatalogHead,
    pub records: Vec<SignedPackageRecord>,
}

// ---------------------------------------------------------------------------
// Raw JSON DTOs (validate on conversion, never sign pretty-printed JSON).
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct RawAuthor {
    alg: String,
    alg_id: u16,
    pubkey_hex: String,
    pubkey_sha256: String,
}

#[derive(Serialize, Deserialize)]
struct RawPkgSignature {
    alg: String,
    alg_id: u16,
    domain: String,
    sig_hex: String,
}

#[derive(Serialize, Deserialize, Clone)]
struct RawRootSignature {
    args: Vec<String>,
    results: Vec<String>,
    #[serde(default)]
    declared_effects: Vec<String>,
    #[serde(default)]
    derived_effects: Vec<String>,
    #[serde(default)]
    entry_caps: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct RawSignedPackageRecord {
    format: String,
    author: RawAuthor,
    name: String,
    seq: u64,
    bundle_id: String,
    hash_version: u32,
    root_hashes: BTreeMap<String, String>,
    #[serde(default)]
    effects: Vec<String>,
    #[serde(default)]
    entry_caps: Vec<String>,
    root_signatures: BTreeMap<String, RawRootSignature>,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    license: String,
    #[serde(default)]
    copyright: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bundle_file_blake3: Option<String>,
    signature: RawPkgSignature,
    #[serde(default)]
    mirrors: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct RawCatalogHead {
    format: String,
    seq: u64,
    prev_snapshot: Option<String>,
    records_digest: String,
    record_count: u32,
    snapshot_hash: String,
    signer: RawAuthor,
    signature: RawPkgSignature,
}

#[derive(Serialize, Deserialize)]
struct RawCatalogSnapshot {
    format: String,
    head: RawCatalogHead,
    records: Vec<RawSignedPackageRecord>,
}

fn raw_author(a: &AuthorKey) -> RawAuthor {
    RawAuthor {
        alg: a.alg_name(),
        alg_id: a.alg_id,
        pubkey_hex: encode_hex_bytes(&a.pubkey),
        pubkey_sha256: a.pubkey_sha256(),
    }
}

fn try_author(raw: RawAuthor) -> Result<AuthorKey, String> {
    let expected_alg = alg_name_strict(raw.alg_id)?;
    if raw.alg != expected_alg {
        return Err(format!(
            "author alg '{}' disagrees with alg_id {} (expected '{}')",
            raw.alg, raw.alg_id, expected_alg
        ));
    }
    let pubkey = parse_lower_hex(&raw.pubkey_hex)?;
    let fp = encode_hex_bytes(&sha256_digest(&pubkey));
    if raw.pubkey_sha256 != fp {
        return Err(format!(
            "author pubkey_sha256 '{}' disagrees with embedded public key bytes ('{fp}')",
            raw.pubkey_sha256
        ));
    }
    Ok(AuthorKey {
        alg_id: raw.alg_id,
        pubkey,
    })
}

fn raw_signature(sig: &PkgSignature, domain: &'static str) -> RawPkgSignature {
    RawPkgSignature {
        alg: alg_name_strict(sig.alg_id).unwrap_or("unknown").to_string(),
        alg_id: sig.alg_id,
        domain: domain.to_string(),
        sig_hex: encode_hex_bytes(&sig.sig),
    }
}

fn try_signature(raw: RawPkgSignature, domain: &'static str) -> Result<PkgSignature, String> {
    let expected_alg = alg_name_strict(raw.alg_id)?;
    if raw.alg != expected_alg {
        return Err(format!(
            "signature alg '{}' disagrees with alg_id {} (expected '{}')",
            raw.alg, raw.alg_id, expected_alg
        ));
    }
    if raw.domain != domain {
        return Err(format!(
            "signature domain '{}' does not match required '{domain}'",
            raw.domain
        ));
    }
    let sig = parse_lower_hex(&raw.sig_hex)?;
    Ok(PkgSignature {
        alg_id: raw.alg_id,
        sig,
    })
}

fn raw_root_signature(sig: &RootSignature) -> RawRootSignature {
    RawRootSignature {
        args: sig.args.clone(),
        results: sig.results.clone(),
        declared_effects: format_effect_names(sig.declared_effects),
        derived_effects: format_effect_names(sig.derived_effects),
        entry_caps: sig.entry_caps.clone(),
    }
}

fn try_root_signature(raw: RawRootSignature) -> Result<RootSignature, String> {
    Ok(RootSignature {
        args: raw.args,
        results: raw.results,
        declared_effects: effect_names_to_mask(&raw.declared_effects)?,
        derived_effects: effect_names_to_mask(&raw.derived_effects)?,
        entry_caps: raw.entry_caps,
    })
}

impl SignedPackageRecord {
    fn to_raw(&self) -> RawSignedPackageRecord {
        let root_hashes = self
            .root_hashes
            .iter()
            .map(|(k, v)| (k.clone(), hex32_lower(v)))
            .collect();
        let root_signatures = self
            .root_signatures
            .iter()
            .map(|(k, v)| (k.clone(), raw_root_signature(v)))
            .collect();
        RawSignedPackageRecord {
            format: PKG_RECORD_FORMAT.to_string(),
            author: raw_author(&self.author),
            name: self.name.clone(),
            seq: self.seq,
            bundle_id: hex32_lower(&self.bundle_id),
            hash_version: self.hash_version,
            root_hashes,
            effects: format_effect_names(self.effects),
            entry_caps: self.entry_caps.clone(),
            root_signatures,
            summary: self.summary.clone(),
            license: self.license.clone(),
            copyright: self.copyright.clone(),
            bundle_file_blake3: self.bundle_file_blake3.as_ref().map(hex32_lower),
            signature: raw_signature(&self.signature, PKG_RECORD_CTX_STR),
            mirrors: self.mirrors.clone(),
        }
    }

    fn try_from_raw(raw: RawSignedPackageRecord) -> Result<Self, String> {
        if raw.format != PKG_RECORD_FORMAT {
            return Err(format!(
                "unexpected record format '{}' (expected '{PKG_RECORD_FORMAT}')",
                raw.format
            ));
        }
        let author = try_author(raw.author)?;
        validate_package_name(&raw.name)?;
        if raw.seq == 0 {
            return Err("package record seq must be >= 1".to_string());
        }
        if raw.summary.len() > MAX_SUMMARY_BYTES {
            return Err(format!(
                "summary exceeds {MAX_SUMMARY_BYTES} bytes ({} bytes)",
                raw.summary.len()
            ));
        }
        let bundle_id = parse_hex32_lower(&raw.bundle_id)?;
        let bundle_file_blake3 = raw
            .bundle_file_blake3
            .as_deref()
            .map(parse_hex32_lower)
            .transpose()?;
        let mut root_hashes = BTreeMap::new();
        for (k, v) in &raw.root_hashes {
            root_hashes.insert(k.clone(), parse_hex32_lower(v)?);
        }
        if root_hashes.is_empty() {
            return Err("record must expose at least one root".to_string());
        }
        let mut root_signatures = BTreeMap::new();
        for (k, v) in &raw.root_signatures {
            root_signatures.insert(k.clone(), try_root_signature(v.clone())?);
        }
        if root_hashes.keys().collect::<BTreeSet<_>>()
            != root_signatures.keys().collect::<BTreeSet<_>>()
        {
            return Err("root_hashes and root_signatures must have identical key sets".to_string());
        }
        let signature = try_signature(raw.signature, PKG_RECORD_CTX_STR)?;
        if signature.alg_id != author.alg_id {
            return Err("record signature alg_id must match author alg_id".to_string());
        }
        let license = crate::license::validate_spdx_license(&raw.license)?;
        crate::license::validate_copyright(&raw.copyright)?;
        Ok(SignedPackageRecord {
            author,
            name: raw.name,
            seq: raw.seq,
            bundle_id,
            hash_version: raw.hash_version,
            root_hashes,
            effects: effect_names_to_mask(&raw.effects)?,
            entry_caps: raw.entry_caps,
            root_signatures,
            summary: raw.summary,
            license: license.to_string(),
            copyright: raw.copyright,
            bundle_file_blake3,
            signature,
            mirrors: raw.mirrors,
        })
    }
}

impl Serialize for SignedPackageRecord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_raw().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SignedPackageRecord {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawSignedPackageRecord::deserialize(deserializer)?;
        Self::try_from_raw(raw).map_err(serde::de::Error::custom)
    }
}

impl CatalogHead {
    fn to_raw(&self) -> RawCatalogHead {
        RawCatalogHead {
            format: PKG_HEAD_FORMAT.to_string(),
            seq: self.seq,
            prev_snapshot: self.prev_snapshot.as_ref().map(hex32_lower),
            records_digest: hex32_lower(&self.records_digest),
            record_count: self.record_count,
            snapshot_hash: hex32_lower(&self.snapshot_hash),
            signer: raw_author(&self.signer),
            signature: raw_signature(&self.signature, PKG_SNAPSHOT_CTX_STR),
        }
    }

    fn try_from_raw(raw: RawCatalogHead) -> Result<Self, String> {
        if raw.format != PKG_HEAD_FORMAT {
            return Err(format!(
                "unexpected head format '{}' (expected '{PKG_HEAD_FORMAT}')",
                raw.format
            ));
        }
        if raw.seq == 0 {
            return Err("catalog head seq must be >= 1".to_string());
        }
        let prev_snapshot = raw
            .prev_snapshot
            .as_deref()
            .map(parse_hex32_lower)
            .transpose()?;
        if (raw.seq == 1) != prev_snapshot.is_none() {
            return Err(
                "prev_snapshot must be None iff seq == 1 (and Some(hash) when seq > 1)".to_string(),
            );
        }
        let signer = try_author(raw.signer)?;
        let signature = try_signature(raw.signature, PKG_SNAPSHOT_CTX_STR)?;
        if signature.alg_id != signer.alg_id {
            return Err("head signature alg_id must match signer alg_id".to_string());
        }
        Ok(CatalogHead {
            seq: raw.seq,
            prev_snapshot,
            records_digest: parse_hex32_lower(&raw.records_digest)?,
            record_count: raw.record_count,
            snapshot_hash: parse_hex32_lower(&raw.snapshot_hash)?,
            signer,
            signature,
        })
    }
}

impl Serialize for CatalogHead {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_raw().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CatalogHead {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawCatalogHead::deserialize(deserializer)?;
        Self::try_from_raw(raw).map_err(serde::de::Error::custom)
    }
}

impl CatalogSnapshot {
    fn to_raw(&self) -> RawCatalogSnapshot {
        RawCatalogSnapshot {
            format: PKG_SNAPSHOT_FORMAT.to_string(),
            head: self.head.to_raw(),
            records: self.records.iter().map(|r| r.to_raw()).collect(),
        }
    }

    fn try_from_raw(raw: RawCatalogSnapshot) -> Result<Self, String> {
        if raw.format != PKG_SNAPSHOT_FORMAT {
            return Err(format!(
                "unexpected snapshot format '{}' (expected '{PKG_SNAPSHOT_FORMAT}')",
                raw.format
            ));
        }
        let head = CatalogHead::try_from_raw(raw.head)?;
        let records = raw
            .records
            .into_iter()
            .map(SignedPackageRecord::try_from_raw)
            .collect::<Result<Vec<_>, _>>()?;
        let snapshot = CatalogSnapshot { head, records };
        snapshot.verify_self().map_err(|e| e.to_string())?;
        Ok(snapshot)
    }
}

impl Serialize for CatalogSnapshot {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_raw().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CatalogSnapshot {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawCatalogSnapshot::deserialize(deserializer)?;
        Self::try_from_raw(raw).map_err(serde::de::Error::custom)
    }
}

// ---------------------------------------------------------------------------
// Canonical signed preimages (§3).
// ---------------------------------------------------------------------------

/// Validate structural invariants that the canonical encoding relies on.
fn validate_record_claims(rec: &SignedPackageRecord) -> Result<(), PkgError> {
    validate_package_name(&rec.name).map_err(PkgError::msg)?;
    if rec.seq == 0 {
        return Err(PkgError::msg("package record seq must be >= 1"));
    }
    if rec.summary.len() > MAX_SUMMARY_BYTES {
        return Err(PkgError::msg(format!(
            "summary exceeds {MAX_SUMMARY_BYTES} bytes"
        )));
    }
    crate::license::validate_spdx_license(&rec.license).map_err(PkgError::msg)?;
    crate::license::validate_copyright(&rec.copyright).map_err(PkgError::msg)?;
    if rec.root_hashes.is_empty() {
        return Err(PkgError::msg("record must expose at least one root"));
    }
    if rec.root_hashes.keys().collect::<BTreeSet<_>>()
        != rec.root_signatures.keys().collect::<BTreeSet<_>>()
    {
        return Err(PkgError::msg(
            "root_hashes and root_signatures must have identical key sets",
        ));
    }
    Ok(())
}

pub fn canonical_record_bytes(rec: &SignedPackageRecord) -> Result<Vec<u8>, PkgError> {
    validate_record_claims(rec)?;
    let mut out = Vec::new();
    push_u16(&mut out, rec.author.alg_id);
    push_bytes_lp(&mut out, &rec.author.pubkey);
    push_str_lp(&mut out, &rec.name);
    push_u64(&mut out, rec.seq);
    push_hash32(&mut out, &rec.bundle_id);
    push_u32(&mut out, rec.hash_version);

    push_u32(&mut out, rec.root_hashes.len() as u32);
    for (name, hash) in &rec.root_hashes {
        push_str_lp(&mut out, name);
        push_hash32(&mut out, hash);
    }

    push_u64(&mut out, rec.effects.bits());

    push_u32(&mut out, rec.entry_caps.len() as u32);
    for cap in &rec.entry_caps {
        push_str_lp(&mut out, cap);
    }

    push_u32(&mut out, rec.root_signatures.len() as u32);
    for (name, sig) in &rec.root_signatures {
        push_str_lp(&mut out, name);
        push_u32(&mut out, sig.args.len() as u32);
        for ty in &sig.args {
            push_str_lp(&mut out, ty);
        }
        push_u32(&mut out, sig.results.len() as u32);
        for ty in &sig.results {
            push_str_lp(&mut out, ty);
        }
        push_u64(&mut out, sig.declared_effects.bits());
        push_u64(&mut out, sig.derived_effects.bits());
        push_u32(&mut out, sig.entry_caps.len() as u32);
        for cap in &sig.entry_caps {
            push_str_lp(&mut out, cap);
        }
    }

    push_str_lp(&mut out, &rec.summary);
    push_str_lp(&mut out, &rec.license);

    push_u32(&mut out, rec.copyright.len() as u32);
    for notice in &rec.copyright {
        push_str_lp(&mut out, notice);
    }

    // Appended only when present, so older records keep their exact bytes and signatures.
    if let Some(file_hash) = &rec.bundle_file_blake3 {
        out.extend_from_slice(b"bundle_file_blake3\0");
        push_hash32(&mut out, file_hash);
    }

    Ok(out)
}

pub fn record_digest(rec: &SignedPackageRecord) -> Result<[u8; 32], PkgError> {
    let bytes = canonical_record_bytes(rec)?;
    let mut pre = Vec::with_capacity(PKG_RECORD_CTX.len() + 1 + bytes.len());
    pre.extend_from_slice(PKG_RECORD_CTX);
    pre.push(0);
    pre.extend_from_slice(&bytes);
    Ok(*blake3::hash(&pre).as_bytes())
}

/// Sorts records strictly by `(author_pubkey_sha256, name, seq, bundle_id)` and rejects
/// duplicate `(author_pubkey_sha256, name, seq)` tuples within a single snapshot (§3.2).
fn sort_records(records: &[SignedPackageRecord]) -> Result<Vec<&SignedPackageRecord>, PkgError> {
    let mut seen: BTreeSet<(String, String, u64)> = BTreeSet::new();
    for r in records {
        let key = (r.author.pubkey_sha256(), r.name.clone(), r.seq);
        if !seen.insert(key) {
            return Err(PkgError::msg(format!(
                "duplicate (author, name, seq) tuple for '{}' seq {} inside snapshot",
                r.name, r.seq
            )));
        }
    }
    let mut sorted: Vec<&SignedPackageRecord> = records.iter().collect();
    sorted.sort_by(|a, b| {
        (
            a.author.pubkey_sha256(),
            a.name.as_str(),
            a.seq,
            a.bundle_id,
        )
            .cmp(&(
                b.author.pubkey_sha256(),
                b.name.as_str(),
                b.seq,
                b.bundle_id,
            ))
    });
    Ok(sorted)
}

pub fn records_digest(records: &[SignedPackageRecord]) -> Result<[u8; 32], PkgError> {
    let sorted = sort_records(records)?;
    let mut pre = Vec::new();
    pre.extend_from_slice(PKG_RECORDS_LIST_CTX);
    pre.push(0);
    push_u32(&mut pre, sorted.len() as u32);
    for rec in sorted {
        pre.extend_from_slice(&record_digest(rec)?);
        push_u16(&mut pre, rec.author.alg_id);
        push_bytes_lp(&mut pre, &rec.signature.sig);
    }
    Ok(*blake3::hash(&pre).as_bytes())
}

pub fn canonical_snapshot_header_bytes(head: &CatalogHead) -> Result<Vec<u8>, PkgError> {
    if head.seq == 0 {
        return Err(PkgError::msg("catalog head seq must be >= 1"));
    }
    if (head.seq == 1) != head.prev_snapshot.is_none() {
        return Err(PkgError::msg("prev_snapshot must be None iff seq == 1"));
    }
    let mut out = Vec::new();
    push_u64(&mut out, head.seq);
    push_opt_hash32(&mut out, &head.prev_snapshot);
    push_hash32(&mut out, &head.records_digest);
    push_u32(&mut out, head.record_count);
    Ok(out)
}

pub fn snapshot_hash(head: &CatalogHead) -> Result<[u8; 32], PkgError> {
    let header = canonical_snapshot_header_bytes(head)?;
    let mut pre = Vec::with_capacity(PKG_SNAPSHOT_CTX.len() + 1 + header.len());
    pre.extend_from_slice(PKG_SNAPSHOT_CTX);
    pre.push(0);
    pre.extend_from_slice(&header);
    Ok(*blake3::hash(&pre).as_bytes())
}

impl CatalogSnapshot {
    /// Recomputes and cross-checks `records_digest`, `record_count`, and `snapshot_hash`
    /// against `head`; then verifies the catalog signature over `PKG_SNAPSHOT_CTX`.
    pub fn verify_self(&self) -> Result<(), PkgError> {
        let digest = records_digest(&self.records)?;
        if digest != self.head.records_digest {
            return Err(PkgError::msg("records_digest mismatch in catalog snapshot"));
        }
        if self.records.len() as u32 != self.head.record_count {
            return Err(PkgError::msg("record_count mismatch in catalog snapshot"));
        }
        let recomputed = snapshot_hash(&self.head)?;
        if recomputed != self.head.snapshot_hash {
            return Err(PkgError::msg("snapshot_hash mismatch in catalog head"));
        }
        if verify_domain_digest(
            self.head.signature.alg_id,
            &self.head.signer.pubkey,
            PKG_SNAPSHOT_CTX,
            &self.head.snapshot_hash,
            &self.head.signature.sig,
        ) != Some(true)
        {
            return Err(PkgError::msg("catalog snapshot signature is invalid"));
        }
        for rec in &self.records {
            if !verify_record(rec)? {
                return Err(PkgError::msg(format!(
                    "record for '{}' seq {} has an invalid author signature",
                    rec.name, rec.seq
                )));
            }
        }
        Ok(())
    }
}

/// Verifies the author signature over `record_digest` under `PKG_RECORD_CTX`.
pub fn verify_record(rec: &SignedPackageRecord) -> Result<bool, PkgError> {
    if rec.signature.alg_id != rec.author.alg_id {
        return Err(PkgError::msg(
            "record signature alg_id must match author alg_id",
        ));
    }
    let digest = record_digest(rec)?;
    Ok(verify_domain_digest(
        rec.signature.alg_id,
        &rec.author.pubkey,
        PKG_RECORD_CTX,
        &digest,
        &rec.signature.sig,
    ) == Some(true))
}

// ---------------------------------------------------------------------------
// Deriving a record from a decoded bundle (producer side, §6.1).
// ---------------------------------------------------------------------------

fn root_imports_for<'a>(bundle: &'a Bundle, root_name: &str) -> Option<&'a RootImports> {
    bundle
        .imports
        .iter()
        .find(|(n, _)| n == root_name)
        .map(|(_, i)| i)
}

#[allow(clippy::too_many_arguments)]
fn derive_record(
    bundle: &Bundle,
    author: &AuthorKey,
    name: &str,
    seq: u64,
    summary: &str,
    license: &str,
    copyright: &[String],
    mirrors: &[String],
    signature: PkgSignature,
) -> Result<SignedPackageRecord, PkgError> {
    if bundle.roots.is_empty() {
        return Err(PkgError::msg("bundle has no roots to package"));
    }
    let mut root_hashes = BTreeMap::new();
    let mut root_signatures = BTreeMap::new();
    let mut effects = EffectMask::PURE;
    let mut entry_caps = Vec::new();

    for root in &bundle.roots {
        let prog = bundle
            .objects
            .get(&root.hash)
            .ok_or_else(|| PkgError::msg(format!("missing root object #{}", root.hash.to_hex())))?;
        let imports = root_imports_for(bundle, &root.name)
            .ok_or_else(|| PkgError::msg(format!("missing imports for root '{}'", root.name)))?;
        let body = &prog.program.regions[&prog.program.body];
        let args: Vec<String> = body.args.iter().map(format_type).collect();
        let results: Vec<String> = body.results.iter().map(format_type).collect();
        let sig = RootSignature {
            args,
            results,
            declared_effects: prog.program.declared_effects,
            derived_effects: imports.effects,
            entry_caps: imports.entry_caps.clone(),
        };
        effects = effects.union(imports.effects);
        entry_caps.extend(imports.entry_caps.clone());
        root_hashes.insert(root.name.clone(), root.hash.0);
        root_signatures.insert(root.name.clone(), sig);
    }

    Ok(SignedPackageRecord {
        author: author.clone(),
        name: name.to_string(),
        seq,
        bundle_id: bundle.bundle_id,
        hash_version: bundle.hash_version,
        root_hashes,
        effects,
        entry_caps,
        root_signatures,
        summary: summary.to_string(),
        license: license.to_string(),
        copyright: copyright.to_vec(),
        bundle_file_blake3: Some(bundle.raw_blake3),
        signature,
        mirrors: mirrors.to_vec(),
    })
}

// ---------------------------------------------------------------------------
// Local client state (§5).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvenanceConflict {
    pub bundle_id: String,
    pub snapshot_hash: String,
    pub catalog_fingerprint: String,
    pub mirror_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvenanceEntry {
    pub format: String,
    pub local_name: String,
    pub author_fingerprint: String,
    pub package_name: String,
    pub seq: u64,
    pub bundle_id: String,
    #[serde(default)]
    pub snapshot_hash: Option<String>,
    pub mirror_url: String,
    pub root_hashes: BTreeMap<String, String>,
    pub imported_root: String,
    pub target_hash: String,
    #[serde(default)]
    pub license: String,
    #[serde(default)]
    pub copyright: Vec<String>,
    #[serde(default)]
    pub conflicts: Vec<ProvenanceConflict>,
    /// The full signed record that was applied, retained so `pkg check-update` can evaluate the
    /// per-root update gate (§6.4) against the exact record that was previously accepted.
    #[serde(default)]
    pub record: Option<SignedPackageRecord>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MirrorCounters {
    #[serde(default)]
    pub verified: u64,
    #[serde(default)]
    pub missing: u64,
    #[serde(default)]
    pub bad_bytes: u64,
    #[serde(default)]
    pub stale_head: u64,
    /// Heads whose `prev_snapshot` chain does not reach any retained head (§6.2 fork).
    #[serde(default)]
    pub fork_detected: u64,
    #[serde(default)]
    pub signer_mismatch: u64,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub last_seen_seq: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MirrorsState {
    pub format: String,
    #[serde(default)]
    pub mirrors: BTreeMap<String, MirrorCounters>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordFingerprint {
    pub author_fingerprint: String,
    pub package_name: String,
    pub seq: u64,
    pub bundle_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcceptedCatalogHead {
    pub seq: u64,
    pub snapshot_hash: String,
    pub records_digest: String,
    pub record_count: u32,
    pub prev_snapshot: Option<String>,
    pub signer_fp: String,
    /// Fingerprints of every record in this head's snapshot, retained so cross-head
    /// equivocation can be detected against persisted state (never re-fetched).
    #[serde(default)]
    pub records: Vec<RecordFingerprint>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EquivocationCandidate {
    pub bundle_id: String,
    pub snapshot_hash: String,
    pub catalog_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EquivocationRecord {
    pub author_fingerprint: String,
    pub package_name: String,
    pub seq: u64,
    pub candidates: Vec<EquivocationCandidate>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HeadsState {
    pub format: String,
    #[serde(default)]
    pub catalog_heads: BTreeMap<String, Vec<AcceptedCatalogHead>>,
    #[serde(default)]
    pub equivocations: Vec<EquivocationRecord>,
    #[serde(default)]
    pub accepted_seq: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PkgConfig {
    pub format: String,
    #[serde(default)]
    pub directory: Option<String>,
    #[serde(default)]
    pub indexes: Vec<String>,
    #[serde(default)]
    pub mirrors: Vec<String>,
    #[serde(default)]
    pub catalog_trust: Vec<String>,
    #[serde(default)]
    pub author_trust: Vec<String>,
}

fn store_state_dir(store: &Store) -> PathBuf {
    store.root().join("provenance")
}

fn provenance_path(store: &Store, local_name: &str) -> PathBuf {
    store_state_dir(store).join(format!("{}.json", encode_history_name(local_name)))
}

fn mirrors_path(store: &Store) -> PathBuf {
    store.root().join("mirrors.json")
}

fn heads_path(store: &Store) -> PathBuf {
    store.root().join("pkg-heads.json")
}

fn load_mirrors(store: &Store) -> Result<MirrorsState, PkgError> {
    let path = mirrors_path(store);
    if !path.exists() {
        return Ok(MirrorsState {
            format: PKG_MIRRORS_FORMAT.to_string(),
            mirrors: BTreeMap::new(),
        });
    }
    let raw = std::fs::read(&path)?;
    let state: MirrorsState = serde_json::from_slice(&raw)?;
    if state.format != PKG_MIRRORS_FORMAT {
        return Err(PkgError::msg("unexpected mirrors.json format"));
    }
    Ok(state)
}

fn save_mirrors(store: &Store, state: &MirrorsState) -> Result<(), PkgError> {
    let path = mirrors_path(store);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(state)?;
    std::fs::write(&path, json)?;
    Ok(())
}

fn load_heads(store: &Store) -> Result<HeadsState, PkgError> {
    let path = heads_path(store);
    if !path.exists() {
        return Ok(HeadsState {
            format: PKG_HEADS_FORMAT.to_string(),
            ..Default::default()
        });
    }
    let raw = std::fs::read(&path)?;
    let state: HeadsState = serde_json::from_slice(&raw)?;
    if state.format != PKG_HEADS_FORMAT {
        return Err(PkgError::msg("unexpected pkg-heads.json format"));
    }
    Ok(state)
}

fn save_heads(store: &Store, state: &HeadsState) -> Result<(), PkgError> {
    let path = heads_path(store);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(state)?;
    std::fs::write(&path, json)?;
    Ok(())
}

fn load_provenance(store: &Store, local_name: &str) -> Result<Option<ProvenanceEntry>, PkgError> {
    let path = provenance_path(store, local_name);
    if !path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read(&path)?;
    let entry: ProvenanceEntry = serde_json::from_slice(&raw)?;
    if entry.format != PKG_PROVENANCE_FORMAT {
        return Err(PkgError::msg("unexpected provenance file format"));
    }
    Ok(Some(entry))
}

fn save_provenance(store: &Store, entry: &ProvenanceEntry) -> Result<(), PkgError> {
    let path = provenance_path(store, &entry.local_name);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(entry)?;
    std::fs::write(&path, json)?;
    Ok(())
}

/// Load every provenance entry under `.binaric/provenance/` (used by `project sbom`
/// to join the transitive call closure against imported package records).
pub fn load_all_provenance(store: &Store) -> Result<Vec<ProvenanceEntry>, PkgError> {
    let prov_dir = store_state_dir(store);
    let mut out = Vec::new();
    if !prov_dir.exists() {
        return Ok(out);
    }
    for entry in std::fs::read_dir(&prov_dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let raw = std::fs::read(&path)?;
        let prov: ProvenanceEntry = serde_json::from_slice(&raw)?;
        if prov.format != PKG_PROVENANCE_FORMAT {
            return Err(PkgError::msg("unexpected provenance file format"));
        }
        out.push(prov);
    }
    Ok(out)
}

fn load_provenance_by_package(
    store: &Store,
    author_fingerprint: &str,
    package_name: &str,
) -> Result<Option<ProvenanceEntry>, String> {
    let prov_dir = store_state_dir(store);
    if !prov_dir.exists() {
        return Ok(None);
    }
    for entry in std::fs::read_dir(&prov_dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let Some(local_name) = decode_history_name(stem) else {
            continue;
        };
        if let Some(p) = load_provenance(store, &local_name).map_err(|e| e.to_string())? {
            if p.author_fingerprint == author_fingerprint && p.package_name == package_name {
                return Ok(Some(p));
            }
        }
    }
    Ok(None)
}

fn load_trusted_keys(paths: &[PathBuf]) -> Result<Vec<TrustedPubKey>, String> {
    let mut out = Vec::new();
    for p in paths {
        let pk = load_pubkey_file(p).map_err(|e| e.to_string())?;
        out.push(pk.to_trusted().map_err(|e| e.to_string())?);
    }
    Ok(out)
}

fn load_config(path: &Path) -> Result<PkgConfig, PkgError> {
    if !path.exists() {
        return Ok(PkgConfig {
            format: PKG_CONFIG_FORMAT.to_string(),
            ..Default::default()
        });
    }
    let raw = std::fs::read_to_string(path)?;
    let cfg: PkgConfig = serde_json::from_str(&raw)?;
    if cfg.format != PKG_CONFIG_FORMAT {
        return Err(PkgError::msg("unexpected pkg-config.json format"));
    }
    // Relative key/trust paths resolve against the config file's directory, not the CWD.
    let base = path.parent().unwrap_or_else(|| Path::new(""));
    let resolve = |v: Vec<String>| -> Vec<String> {
        v.into_iter()
            .map(|p| {
                if Path::new(&p).is_absolute() {
                    p
                } else {
                    base.join(&p).to_string_lossy().into_owned()
                }
            })
            .collect()
    };
    let mut cfg = cfg;
    cfg.directory = cfg.directory.map(|d| {
        if d.contains("://") || Path::new(&d).is_absolute() || d.trim().is_empty() {
            d
        } else {
            base.join(&d).to_string_lossy().into_owned()
        }
    });
    cfg.catalog_trust = resolve(cfg.catalog_trust);
    cfg.author_trust = resolve(cfg.author_trust);
    Ok(cfg)
}

// ---------------------------------------------------------------------------
// Author / catalog key helpers.
// ---------------------------------------------------------------------------

fn load_author_secret(key_path: &Path) -> Result<(AuthorKey, Zeroizing<Vec<u8>>), PkgError> {
    let kf = load_key_file(key_path)?;
    let (alg_id, pubkey, seckey) = kf.decoded_keys()?;
    let author = AuthorKey { alg_id, pubkey };
    let fp = author.pubkey_sha256();
    if kf.pubkey_sha256 != fp {
        return Err(PkgError::msg(format!(
            "key file pubkey_sha256 '{}' disagrees with embedded key ('{fp}')",
            kf.pubkey_sha256
        )));
    }
    Ok((author, seckey))
}

fn sign_record_with(
    rec: &SignedPackageRecord,
    seckey: &[u8],
) -> Result<SignedPackageRecord, PkgError> {
    let digest = record_digest(rec)?;
    let sig = sign_domain_digest(rec.author.alg_id, seckey, PKG_RECORD_CTX, &digest)
        .map_err(PkgError::msg)?;
    let mut signed = rec.clone();
    signed.signature = PkgSignature {
        alg_id: rec.author.alg_id,
        sig,
    };
    Ok(signed)
}

fn sign_head_with(head: &CatalogHead, seckey: &[u8]) -> Result<CatalogHead, PkgError> {
    let sh = snapshot_hash(head)?;
    let sig = sign_domain_digest(head.signer.alg_id, seckey, PKG_SNAPSHOT_CTX, &sh)
        .map_err(PkgError::msg)?;
    let mut signed = head.clone();
    signed.signature = PkgSignature {
        alg_id: head.signer.alg_id,
        sig,
    };
    Ok(signed)
}

// ---------------------------------------------------------------------------
// Producer: `pkg record` (§6.1.1).
// ---------------------------------------------------------------------------

fn cmd_record(args: &[String]) -> Result<(), String> {
    let mut bundle_path: Option<String> = None;
    let mut key_path: Option<String> = None;
    let mut name: Option<String> = None;
    let mut seq: Option<u64> = None;
    let mut summary = String::new();
    let mut license: Option<String> = None;
    let mut copyright: Vec<String> = Vec::new();
    let mut manifest_path: Option<String> = None;
    let mut mirrors: Vec<String> = Vec::new();
    let mut out_path: Option<String> = None;
    let mut allow_unsigned = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--key" => {
                key_path = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--key requires a .bkey.json path".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--name" => {
                name = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--name requires a package name".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--seq" => {
                seq = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--seq requires an integer >= 1".to_string())?
                        .parse()
                        .map_err(|e| format!("invalid --seq: {e}"))?,
                );
                i += 2;
            }
            "--summary" => {
                summary = args
                    .get(i + 1)
                    .ok_or_else(|| "--summary requires text".to_string())?
                    .clone();
                i += 2;
            }
            "--license" => {
                license = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--license requires an SPDX expression".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--copyright" => {
                copyright.push(
                    args.get(i + 1)
                        .ok_or_else(|| "--copyright requires text".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--manifest" => {
                manifest_path = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--manifest requires a binaric.json path".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--mirror" => {
                mirrors.push(
                    args.get(i + 1)
                        .ok_or_else(|| "--mirror requires a URL".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "-o" | "--out" => {
                out_path = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "-o requires an output path".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--allow-unsigned-bundle" => {
                allow_unsigned = true;
                i += 1;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option '{flag}' for pkg record"));
            }
            pos if bundle_path.is_none() => {
                bundle_path = Some(pos.to_string());
                i += 1;
            }
            other => return Err(format!("unexpected argument '{other}' for pkg record")),
        }
    }

    let bundle_path = bundle_path.ok_or("usage: binaric pkg record <bundle.bnr> --key <author.bkey.json> --name <pkg> --seq <n> -o <record.pkg.json>")?;
    let key_path = key_path.ok_or("pkg record requires --key <author.bkey.json>")?;
    let name = name.ok_or("pkg record requires --name <pkg>")?;
    let seq = seq.ok_or("pkg record requires --seq <n>")?;
    let out_path = out_path.ok_or("pkg record requires -o <record.pkg.json>")?;

    validate_package_name(&name)?;
    if seq == 0 {
        return Err("--seq must be >= 1".to_string());
    }
    if summary.len() > MAX_SUMMARY_BYTES {
        return Err(format!("summary exceeds {MAX_SUMMARY_BYTES} bytes"));
    }

    // Pull `license` / `copyright` defaults from `--manifest`, or auto-load
    // `./binaric.json` when `--manifest` is omitted and fields are missing;
    // explicit CLI flags always win.
    let mut manifest_license: Option<String> = None;
    let mut manifest_copyright: Vec<String> = Vec::new();
    let effective_manifest = match &manifest_path {
        Some(mpath) => Some(Path::new(mpath.as_str())),
        None if (license.is_none() || copyright.is_empty())
            && Path::new("binaric.json").is_file() =>
        {
            Some(Path::new("binaric.json"))
        }
        None => None,
    };
    if let Some(mpath) = effective_manifest {
        let manifest = crate::project::load_manifest(mpath)?;
        manifest_license = manifest.license.clone();
        manifest_copyright = manifest.copyright.clone();
    }
    let license = license.or(manifest_license).ok_or(
        "pkg record requires --license <SPDX> (or \"license\" in ./binaric.json or --manifest <path>)",
    )?;
    let copyright = if copyright.is_empty() {
        manifest_copyright
    } else {
        copyright
    };
    if copyright.is_empty() {
        return Err(
            "pkg record requires at least one --copyright \"<text>\" (or \"copyright\" in ./binaric.json or --manifest <path>)"
                .to_string(),
        );
    }
    crate::license::validate_spdx_license(&license)?;
    crate::license::validate_copyright(&copyright)?;

    let raw =
        std::fs::read(&bundle_path).map_err(|e| format!("failed to read '{bundle_path}': {e}"))?;
    let bundle = Bundle::from_bytes(&raw).map_err(|e| e.to_string())?;

    let (author, seckey) = load_author_secret(Path::new(&key_path)).map_err(|e| e.to_string())?;

    if !allow_unsigned {
        let trusted = vec![TrustedPubKey {
            alg: author.alg_id,
            pubkey: author.pubkey.clone(),
        }];
        bundle.verify_against_trusted(&trusted).map_err(|e| {
            let sign = format!("binaric bundle sign {bundle_path} --key {key_path}");
            if bundle.signatures.is_empty() {
                format!(
                    "bundle '{bundle_path}' is unsigned; pkg record requires it to be signed by the record signing key ({key_path}): run '{sign}' first, or pass --allow-unsigned-bundle"
                )
            } else {
                format!(
                    "pkg record requires bundle '{bundle_path}' to be signed by the record signing key ({key_path}): {e}; run '{sign}' first"
                )
            }
        })?;
    }

    let unsigned = derive_record(
        &bundle,
        &author,
        &name,
        seq,
        &summary,
        &license,
        &copyright,
        &mirrors,
        PkgSignature {
            alg_id: author.alg_id,
            sig: Vec::new(),
        },
    )
    .map_err(|e| e.to_string())?;
    let signed = sign_record_with(&unsigned, &seckey).map_err(|e| e.to_string())?;
    if !verify_record(&signed).map_err(|e| e.to_string())? {
        return Err("newly signed record failed self-verification".to_string());
    }

    let json = serde_json::to_string_pretty(&signed).map_err(|e| e.to_string())?;
    std::fs::write(&out_path, json).map_err(|e| format!("failed to write '{out_path}': {e}"))?;

    #[derive(Serialize)]
    struct RecordOut {
        status: &'static str,
        bundle_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        bundle_file_blake3: Option<String>,
        author_fingerprint: String,
        name: String,
        seq: u64,
        record_digest: String,
        output_path: String,
    }
    let out = RecordOut {
        status: "SIGNED",
        bundle_id: hex32_lower(&signed.bundle_id),
        bundle_file_blake3: signed.bundle_file_blake3.as_ref().map(hex32_lower),
        author_fingerprint: author.pubkey_sha256(),
        name,
        seq,
        record_digest: hex32_lower(&record_digest(&signed).map_err(|e| e.to_string())?),
        output_path: out_path,
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Consumer: `pkg import-local` (§6.3, without a mirror).
// ---------------------------------------------------------------------------

fn cmd_import_local(args: &[String]) -> Result<(), String> {
    let mut bundle_path: Option<String> = None;
    let mut record_path: Option<String> = None;
    let mut trust_paths: Vec<PathBuf> = Vec::new();
    let mut store_dir = PathBuf::from(".binaric");
    let mut namespace: Option<String> = None;
    let mut allow_unsigned = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--bundle" => {
                bundle_path = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--bundle requires a path".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--record" => {
                record_path = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--record requires a path".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--trust" => {
                trust_paths.push(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--trust requires a path".to_string())?,
                ));
                i += 2;
            }
            "--store" => {
                store_dir = PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--store requires a directory".to_string())?,
                );
                i += 2;
            }
            "--namespace" => {
                namespace = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--namespace requires a value".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--allow-unsigned" => {
                allow_unsigned = true;
                i += 1;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option '{flag}' for pkg import-local"));
            }
            other => {
                return Err(format!(
                    "unexpected argument '{other}' for pkg import-local"
                ))
            }
        }
    }

    let bundle_path = bundle_path.ok_or("pkg import-local requires --bundle <bundle.bnr>")?;
    let record_path = record_path.ok_or("pkg import-local requires --record <record.pkg.json>")?;

    let raw =
        std::fs::read(&bundle_path).map_err(|e| format!("failed to read '{bundle_path}': {e}"))?;
    let bundle = Bundle::from_bytes(&raw).map_err(|e| e.to_string())?;
    let record_json = std::fs::read_to_string(&record_path)
        .map_err(|e| format!("failed to read '{record_path}': {e}"))?;
    let record: SignedPackageRecord =
        serde_json::from_str(&record_json).map_err(|e| e.to_string())?;

    import_bundle_with_record(
        &bundle,
        &record,
        &trust_paths,
        &store_dir,
        namespace.as_deref(),
        allow_unsigned,
    )?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "status": "IMPORTED",
            "bundle_id": hex32_lower(&record.bundle_id),
            "package": record.name,
            "seq": record.seq,
        }))
        .map_err(|e| e.to_string())?
    );
    Ok(())
}

/// Recompute the derived summary from a decoded bundle and compare against the signed record
/// (§6.3 step 4). Returns `Err(record signer fault: ...)` on any per-root or bundle-wide
/// mismatch. This is distinct from mirror `bad_bytes`: the bytes themselves are valid, but the
/// signed record's summary does not match what the bytes actually declare.
fn verify_summary_matches_record(
    bundle: &Bundle,
    record: &SignedPackageRecord,
) -> Result<(), String> {
    let mut effects = EffectMask::PURE;
    let mut entry_caps = Vec::new();
    for (root_name, sig) in &record.root_signatures {
        let root = bundle
            .roots
            .iter()
            .find(|r| &r.name == root_name)
            .ok_or_else(|| format!("record root '{root_name}' missing from bundle"))?;
        let prog = bundle
            .objects
            .get(&root.hash)
            .ok_or_else(|| format!("missing root object #{}", root.hash.to_hex()))?;
        let imports = root_imports_for(bundle, root_name)
            .ok_or_else(|| format!("missing imports for root '{root_name}'"))?;
        let body = &prog.program.regions[&prog.program.body];
        let args: Vec<String> = body.args.iter().map(format_type).collect();
        let results: Vec<String> = body.results.iter().map(format_type).collect();
        if args != sig.args {
            return Err(format!(
                "record signer fault: root '{root_name}' args disagree with bundle"
            ));
        }
        if results != sig.results {
            return Err(format!(
                "record signer fault: root '{root_name}' results disagree with bundle"
            ));
        }
        if prog.program.declared_effects != sig.declared_effects {
            return Err(format!(
                "record signer fault: root '{root_name}' declared_effects disagree with bundle"
            ));
        }
        if imports.effects != sig.derived_effects {
            return Err(format!(
                "record signer fault: root '{root_name}' derived_effects disagree with bundle"
            ));
        }
        if imports.entry_caps != sig.entry_caps {
            return Err(format!(
                "record signer fault: root '{root_name}' entry_caps disagree with bundle"
            ));
        }
        effects = effects.union(imports.effects);
        entry_caps.extend(imports.entry_caps.clone());
    }
    if effects != record.effects {
        return Err("record signer fault: bundle-wide effects disagree with bundle".to_string());
    }
    if entry_caps != record.entry_caps {
        return Err("record signer fault: bundle-wide entry_caps disagree with bundle".to_string());
    }
    Ok(())
}

/// Shared verify-and-import choke point (§6.3) for local-only imports (`import-local`).
fn import_bundle_with_record(
    bundle: &Bundle,
    record: &SignedPackageRecord,
    trust_paths: &[PathBuf],
    store_dir: &Path,
    namespace: Option<&str>,
    allow_unsigned: bool,
) -> Result<(), String> {
    import_bundle_with_record_from(
        bundle,
        record,
        trust_paths,
        store_dir,
        namespace,
        allow_unsigned,
        None,
        "local",
    )
}

/// Same as [`import_bundle_with_record`] but records the catalog snapshot and mirror the record
/// came from in the provenance files (§5.1).
#[allow(clippy::too_many_arguments)]
fn import_bundle_with_record_from(
    bundle: &Bundle,
    record: &SignedPackageRecord,
    trust_paths: &[PathBuf],
    store_dir: &Path,
    namespace: Option<&str>,
    allow_unsigned: bool,
    snapshot_hash: Option<[u8; 32]>,
    mirror_url: &str,
) -> Result<(), String> {
    // 1. Record signature must be valid and match the declared author key.
    if !verify_record(record).map_err(|e| e.to_string())? {
        return Err("record author signature is invalid".to_string());
    }
    if record.hash_version != HASH_FORMAT_VERSION {
        return Err(format!(
            "record hash_version {} does not match HASH_FORMAT_VERSION {HASH_FORMAT_VERSION}",
            record.hash_version
        ));
    }
    // 2. Bundle identity must match the record.
    if bundle.bundle_id != record.bundle_id {
        return Err("bundle_id does not match the signed record".to_string());
    }
    if let Some(expected) = record.bundle_file_blake3 {
        if bundle.raw_blake3 != expected {
            return Err("bundle file BLAKE3 does not match the signed record".to_string());
        }
    }
    if bundle.hash_version != record.hash_version {
        return Err("bundle hash_version does not match the signed record".to_string());
    }
    // 3. Recomputed root hashes must match the record.
    let mut recomputed_roots = BTreeMap::new();
    for root in &bundle.roots {
        recomputed_roots.insert(root.name.clone(), root.hash.0);
    }
    if recomputed_roots != record.root_hashes {
        return Err("bundle root hashes do not match the signed record".to_string());
    }
    // 4. Recomputed derived summary must match (signer-fault distinction).
    verify_summary_matches_record(bundle, record)?;
    // 5. Author trust check: the bundle must be signed by record.author specifically.
    if !allow_unsigned {
        let trusted = load_trusted_keys(trust_paths)?;
        let author_trusted = trusted
            .iter()
            .any(|t| t.alg == record.author.alg_id && t.pubkey == record.author.pubkey);
        if !author_trusted {
            return Err(format!(
                "record author {} is not trusted",
                record.author.pubkey_sha256()
            ));
        }
        let author_only = [TrustedPubKey {
            alg: record.author.alg_id,
            pubkey: record.author.pubkey.clone(),
        }];
        bundle
            .verify_against_trusted(&author_only)
            .map_err(|e| format!("bundle is not signed by record author: {e}"))?;
    }
    // 6. Atomic import + provenance.
    let store = Store::open(store_dir).map_err(|e| e.to_string())?;
    let report = bundle
        .import_into_store(&store, namespace)
        .map_err(|e| e.to_string())?;

    // One provenance file per local name bound by this import (§5.1), using the namespaced
    // local name and the hash the name actually maps to.
    let default_ns = bundle.roots[0].name.as_str();
    let root_hashes: BTreeMap<String, String> = record
        .root_hashes
        .iter()
        .map(|(k, v)| (k.clone(), hex32_lower(v)))
        .collect();
    for root in &bundle.roots {
        let orig = root.name.as_str();
        let local_name = if let Some(ns) = namespace {
            format!("{ns}/{orig}")
        } else if let Some((_, cand)) = report.namespaced.iter().find(|(o, _)| o == orig) {
            cand.clone()
        } else {
            let fallback = format!("{default_ns}/{orig}");
            if report.skipped_identical.iter().any(|n| n == orig) {
                orig.to_string()
            } else if report.skipped_identical.contains(&fallback) {
                fallback
            } else {
                orig.to_string()
            }
        };
        let target_hash = report.roots_mapped.get(orig).copied().unwrap_or(root.hash);
        let entry = ProvenanceEntry {
            format: PKG_PROVENANCE_FORMAT.to_string(),
            local_name,
            author_fingerprint: record.author.pubkey_sha256(),
            package_name: record.name.clone(),
            seq: record.seq,
            bundle_id: hex32_lower(&record.bundle_id),
            snapshot_hash: snapshot_hash.as_ref().map(hex32_lower),
            mirror_url: mirror_url.to_string(),
            root_hashes: root_hashes.clone(),
            imported_root: orig.to_string(),
            target_hash: target_hash.to_hex(),
            license: record.license.clone(),
            copyright: record.copyright.clone(),
            conflicts: Vec::new(),
            record: Some(record.clone()),
        };
        save_provenance(&store, &entry).map_err(|e| e.to_string())?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Producer: `pkg catalog-add` (§6.1.2).
// ---------------------------------------------------------------------------

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(format!(".tmp-{}", std::process::id()));
    let tmp = path.with_file_name(tmp_name);
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

fn cmd_catalog_add(args: &[String]) -> Result<(), String> {
    let mut catalog_dir: Option<String> = None;
    let mut record_path: Option<String> = None;
    let mut bundle_path: Option<String> = None;
    let mut catalog_key_path: Option<String> = None;
    let mut author_trust_paths: Vec<PathBuf> = Vec::new();
    let mut seq: Option<u64> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--record" => {
                record_path = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--record requires a path".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--bundle" => {
                bundle_path = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--bundle requires a path".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--catalog-key" => {
                catalog_key_path = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--catalog-key requires a path".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--author-trust" => {
                author_trust_paths
                    .push(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        "--author-trust requires a path".to_string()
                    })?));
                i += 2;
            }
            "--seq" => {
                seq = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--seq requires an integer".to_string())?
                        .parse()
                        .map_err(|e| format!("invalid --seq: {e}"))?,
                );
                i += 2;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option '{flag}' for pkg catalog-add"));
            }
            pos if catalog_dir.is_none() => {
                catalog_dir = Some(pos.to_string());
                i += 1;
            }
            other => return Err(format!("unexpected argument '{other}' for pkg catalog-add")),
        }
    }

    let catalog_dir = catalog_dir.ok_or("pkg catalog-add requires a <catalog_dir>")?;
    let record_path = record_path.ok_or("pkg catalog-add requires --record <record.pkg.json>")?;
    let bundle_path = bundle_path.ok_or("pkg catalog-add requires --bundle <bundle.bnr>")?;
    let catalog_key_path =
        catalog_key_path.ok_or("pkg catalog-add requires --catalog-key <catalog.bkey.json>")?;

    let catalog_dir = Path::new(&catalog_dir);
    std::fs::create_dir_all(catalog_dir.join("catalog"))
        .map_err(|e| format!("failed to create catalog dir: {e}"))?;
    std::fs::create_dir_all(catalog_dir.join("bundles"))
        .map_err(|e| format!("failed to create bundles dir: {e}"))?;
    std::fs::create_dir_all(catalog_dir.join("by-name"))
        .map_err(|e| format!("failed to create by-name dir: {e}"))?;

    let record_json = std::fs::read_to_string(&record_path)
        .map_err(|e| format!("failed to read '{record_path}': {e}"))?;
    let new_record: SignedPackageRecord =
        serde_json::from_str(&record_json).map_err(|e| e.to_string())?;

    if !verify_record(&new_record).map_err(|e| e.to_string())? {
        return Err("record author signature is invalid".to_string());
    }

    let (catalog_key, catalog_seckey) =
        load_author_secret(Path::new(&catalog_key_path)).map_err(|e| e.to_string())?;
    let author_trust = load_trusted_keys(&author_trust_paths)?;
    let author_fp = new_record.author.pubkey_sha256();
    let author_trusted = author_trust
        .iter()
        .any(|t| t.alg == new_record.author.alg_id && t.pubkey == new_record.author.pubkey);
    if !author_trusted {
        return Err(format!("new record author {author_fp} is not trusted"));
    }

    // Load existing head and snapshot (if any).
    let head_path = catalog_dir.join("catalog/head.json");
    let mut records: Vec<SignedPackageRecord> = Vec::new();
    let mut prev_seq: u64 = 0;
    let mut prev_hash: Option<[u8; 32]> = None;
    if head_path.exists() {
        let head_json = std::fs::read_to_string(&head_path)
            .map_err(|e| format!("failed to read '{}': {e}", head_path.display()))?;
        let head: CatalogHead = serde_json::from_str(&head_json).map_err(|e| e.to_string())?;
        if head.signer != catalog_key {
            return Err("catalog head was signed by a different catalog key".to_string());
        }
        let snap_path =
            catalog_dir.join(format!("catalog/{}.json", hex32_lower(&head.snapshot_hash)));
        let snap_json = std::fs::read_to_string(&snap_path)
            .map_err(|e| format!("failed to read '{}': {e}", snap_path.display()))?;
        let snapshot: CatalogSnapshot =
            serde_json::from_str(&snap_json).map_err(|e| e.to_string())?;
        records = snapshot.records;
        prev_seq = head.seq;
        prev_hash = Some(head.snapshot_hash);
    }

    // Reject (author_fp, name, seq) collision with a different bundle_id.
    for existing in &records {
        if existing.author.pubkey_sha256() == author_fp
            && existing.name == new_record.name
            && existing.seq == new_record.seq
        {
            if existing.bundle_id != new_record.bundle_id {
                return Err(format!(
                    "equivocation: '{}' seq {} already present with a different bundle_id",
                    new_record.name, new_record.seq
                ));
            }
            return Err(format!(
                "'{}' seq {} already present in catalog",
                new_record.name, new_record.seq
            ));
        }
    }
    // A new (author, name) must start at seq 1; otherwise it must be > the existing high-water mark.
    let high = records
        .iter()
        .filter(|r| r.author.pubkey_sha256() == author_fp && r.name == new_record.name)
        .map(|r| r.seq)
        .max()
        .unwrap_or(0);
    if high == 0 {
        if new_record.seq != 1 {
            return Err("first package for an (author, name) must be seq 1".to_string());
        }
    } else if new_record.seq <= high {
        return Err(format!(
            "sequence must increase: existing seq {high}, got {}",
            new_record.seq
        ));
    }

    records.push(new_record.clone());
    let next_seq = seq.unwrap_or(prev_seq + 1);
    if next_seq <= prev_seq {
        return Err(format!(
            "--seq {next_seq} must be greater than existing head seq {prev_seq}"
        ));
    }

    let records_digest = records_digest(&records).map_err(|e| e.to_string())?;
    let mut head = CatalogHead {
        seq: next_seq,
        prev_snapshot: prev_hash,
        records_digest,
        record_count: records.len() as u32,
        snapshot_hash: [0u8; 32],
        signer: catalog_key.clone(),
        signature: PkgSignature {
            alg_id: catalog_key.alg_id,
            sig: Vec::new(),
        },
    };
    head.snapshot_hash = snapshot_hash(&head).map_err(|e| e.to_string())?;
    let head = sign_head_with(&head, &catalog_seckey).map_err(|e| e.to_string())?;
    let snapshot = CatalogSnapshot {
        head: head.clone(),
        records,
    };
    snapshot.verify_self().map_err(|e| e.to_string())?;

    // Write bundle + by-name pointer.
    let bundle_bytes =
        std::fs::read(&bundle_path).map_err(|e| format!("failed to read '{bundle_path}': {e}"))?;
    let bundle = Bundle::from_bytes(&bundle_bytes).map_err(|e| e.to_string())?;
    if bundle.bundle_id != new_record.bundle_id {
        return Err("bundle_id does not match the new record".to_string());
    }
    if let Some(expected) = new_record.bundle_file_blake3 {
        if bundle.raw_blake3 != expected {
            return Err("bundle file BLAKE3 does not match the new record".to_string());
        }
    }
    if bundle.hash_version != new_record.hash_version {
        return Err("bundle hash_version does not match the new record".to_string());
    }
    let mut recomputed_roots = BTreeMap::new();
    for root in &bundle.roots {
        recomputed_roots.insert(root.name.clone(), root.hash.0);
    }
    if recomputed_roots != new_record.root_hashes {
        return Err("bundle root hashes do not match the new record".to_string());
    }
    verify_summary_matches_record(&bundle, &new_record)?;
    let author_only = [TrustedPubKey {
        alg: new_record.author.alg_id,
        pubkey: new_record.author.pubkey.clone(),
    }];
    bundle
        .verify_against_trusted(&author_only)
        .map_err(|e| format!("bundle is not signed by record author: {e}"))?;
    std::fs::write(
        catalog_dir.join(format!(
            "bundles/{}.bnr",
            hex32_lower(&new_record.bundle_id)
        )),
        &bundle_bytes,
    )
    .map_err(|e| format!("failed to write bundle: {e}"))?;

    let by_name_dir = catalog_dir.join(format!(
        "by-name/{}/{}",
        author_fp,
        encode_history_name(&new_record.name)
    ));
    std::fs::create_dir_all(&by_name_dir)
        .map_err(|e| format!("failed to create by-name dir: {e}"))?;
    std::fs::write(
        by_name_dir.join(new_record.seq.to_string()),
        format!("{}\n", hex32_lower(&new_record.bundle_id)),
    )
    .map_err(|e| format!("failed to write by-name pointer: {e}"))?;

    // Write snapshot and head atomically.
    let snap_path = catalog_dir.join(format!("catalog/{}.json", hex32_lower(&head.snapshot_hash)));
    let snap_json = serde_json::to_string_pretty(&snapshot).map_err(|e| e.to_string())?;
    let head_json = serde_json::to_string_pretty(&head).map_err(|e| e.to_string())?;
    // Snapshot first (temp + rename), then head, so a reader never sees a head without its snapshot.
    write_atomic(&snap_path, snap_json.as_bytes())
        .map_err(|e| format!("failed to write snapshot: {e}"))?;
    write_atomic(&head_path, head_json.as_bytes())
        .map_err(|e| format!("failed to write head: {e}"))?;

    #[derive(Serialize)]
    struct AddOut {
        status: &'static str,
        seq: u64,
        snapshot_hash: String,
        record_count: u32,
    }
    let out = AddOut {
        status: "ADDED",
        seq: head.seq,
        snapshot_hash: hex32_lower(&head.snapshot_hash),
        record_count: head.record_count,
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Consumer: search / get / status / check-update (§6.2, §6.3, §6.4).
// ---------------------------------------------------------------------------

/// A candidate record matched during search, carrying the source snapshot for provenance.
#[derive(Debug, Clone)]
struct MatchedRecord {
    record: SignedPackageRecord,
    snapshot_hash: Option<[u8; 32]>,
    catalog_fp: Option<String>,
    mirror_url: String,
}

fn is_equivocated(heads: &HeadsState, author_fp: &str, name: &str, seq: u64) -> bool {
    heads
        .equivocations
        .iter()
        .any(|e| e.author_fingerprint == author_fp && e.package_name == name && e.seq == seq)
}

/// Extract the per-record equivocation fingerprint set from a verified snapshot (§6.2).
fn record_fingerprints(snapshot: &CatalogSnapshot) -> Vec<RecordFingerprint> {
    snapshot
        .records
        .iter()
        .map(|r| RecordFingerprint {
            author_fingerprint: r.author.pubkey_sha256(),
            package_name: r.name.clone(),
            seq: r.seq,
            bundle_id: hex32_lower(&r.bundle_id),
        })
        .collect()
}

/// Record a `(author_fp, name, seq)` equivocation candidate into `pkg-heads.json`, de-duplicating
/// identical `(bundle_id, snapshot_hash, catalog_fingerprint)` candidates (§5.3).
fn record_equivocation(
    heads: &mut HeadsState,
    author_fp: &str,
    name: &str,
    seq: u64,
    bundle_id: &str,
    snapshot_hash: &str,
    catalog_fp: &str,
) {
    let entry = heads
        .equivocations
        .iter_mut()
        .find(|e| e.author_fingerprint == author_fp && e.package_name == name && e.seq == seq);
    let candidate = EquivocationCandidate {
        bundle_id: bundle_id.to_string(),
        snapshot_hash: snapshot_hash.to_string(),
        catalog_fingerprint: catalog_fp.to_string(),
    };
    match entry {
        Some(e) => {
            if !e.candidates.iter().any(|c| {
                c.bundle_id == candidate.bundle_id
                    && c.snapshot_hash == candidate.snapshot_hash
                    && c.catalog_fingerprint == candidate.catalog_fingerprint
            }) {
                e.candidates.push(candidate);
            }
        }
        None => heads.equivocations.push(EquivocationRecord {
            author_fingerprint: author_fp.to_string(),
            package_name: name.to_string(),
            seq,
            candidates: vec![candidate],
        }),
    }
}

/// Ingest one verified catalog snapshot into multi-head state (§6.2). On a stale head it only
/// increments `stale_head`; on a fork or advance it retains the new head alongside existing heads
/// and records any cross-head `(author, name, seq)` equivocation. Returns `Ok(())` even for stale
/// and cache-hit heads (they are not errors); the caller persists `heads`/`mirrors` afterward.
fn ingest_catalog_snapshot(
    heads: &mut HeadsState,
    mirrors: &mut MirrorsState,
    index_url: &str,
    head: &CatalogHead,
    snapshot: &CatalogSnapshot,
) -> Result<(), String> {
    let signer_fp = head.signer.pubkey_sha256();
    let snap_hash = hex32_lower(&head.snapshot_hash);
    let fingerprints = record_fingerprints(snapshot);

    // Cache hit / stale check against the currently-retained heads for this catalog signer.
    let retained = heads.catalog_heads.get(&signer_fp);
    if retained.is_some_and(|hs| {
        hs.iter()
            .any(|h| h.seq == head.seq && h.snapshot_hash == snap_hash)
    }) {
        let counters = mirrors.mirrors.entry(index_url.to_string()).or_default();
        counters.last_seen_seq = Some(counters.last_seen_seq.map_or(head.seq, |s| s.max(head.seq)));
        return Ok(());
    }
    if let Some(highest) = retained.and_then(|hs| hs.iter().map(|h| h.seq).max()) {
        if head.seq < highest {
            let counters = mirrors.mirrors.entry(index_url.to_string()).or_default();
            counters.stale_head += 1;
            counters.last_error = Some(format!(
                "stale head seq {} < highest retained seq {highest}",
                head.seq
            ));
            return Ok(());
        }
    }

    // Cross-head equivocation detection: same (author, name, seq) -> different bundle_id. Collect
    // first (immutable pass), then mutate heads once so the borrows stay disjoint.
    // value: (bundle_id, snapshot_hash, signer_fp) of the head that carried the record.
    type Seen = (String, String, String);
    let mut seen: BTreeMap<(String, String, u64), Seen> = BTreeMap::new();
    for h in heads.catalog_heads.values().flatten() {
        for f in &h.records {
            seen.insert(
                (f.author_fingerprint.clone(), f.package_name.clone(), f.seq),
                (
                    f.bundle_id.clone(),
                    h.snapshot_hash.clone(),
                    h.signer_fp.clone(),
                ),
            );
        }
    }
    let mut equivocations: Vec<(String, String, u64, String, Seen)> = Vec::new();
    for f in &fingerprints {
        let key = (f.author_fingerprint.clone(), f.package_name.clone(), f.seq);
        if let Some(existing) = seen.get(&key) {
            if existing.0 != f.bundle_id {
                equivocations.push((
                    f.author_fingerprint.clone(),
                    f.package_name.clone(),
                    f.seq,
                    f.bundle_id.clone(),
                    existing.clone(),
                ));
            }
        }
        seen.insert(
            key,
            (f.bundle_id.clone(), snap_hash.clone(), signer_fp.clone()),
        );
    }
    for (author_fp, pkg, seq, new_bid, (old_bid, old_snap, old_signer)) in &equivocations {
        record_equivocation(heads, author_fp, pkg, *seq, new_bid, &snap_hash, &signer_fp);
        record_equivocation(heads, author_fp, pkg, *seq, old_bid, old_snap, old_signer);
    }

    // Chain continuity (§6.2): an advancing head must chain to the highest retained head (tip).
    // A gapped advance (e.g. seq 1 -> 5) whose prev_snapshot is not a retained head is a linear
    // sequence gap (skipped intermediates), NOT a fork. A fork is: (a) same-seq divergence,
    // (b) a contiguous advance that fails to name the tip as prev_snapshot, or (c) a gapped
    // advance that names a *different* retained head (building on an older fork branch). Faulted
    // heads are still retained (never dropped).
    let forked = heads.catalog_heads.get(&signer_fp).is_some_and(|hs| {
        if hs.is_empty() || head.seq <= 1 {
            return false;
        }
        let tip = match hs.iter().max_by_key(|h| h.seq) {
            Some(t) => t,
            None => return false,
        };
        let tip_hash = tip.snapshot_hash.clone();
        let prev = head.prev_snapshot.as_ref().map(hex32_lower);
        // (a) same-seq divergence is a fork.
        if head.seq == tip.seq && hex32_lower(&head.snapshot_hash) != tip_hash {
            return true;
        }
        // (b) a contiguous advance must name the tip as prev_snapshot.
        if head.seq == tip.seq + 1 {
            return prev.as_deref() != Some(tip_hash.as_str());
        }
        // (c) a gapped advance naming a *different* retained head forks; an unknown prev_snapshot
        // during a gapped advance is a linear gap, not a fork.
        prev.as_deref()
            .is_some_and(|p| hs.iter().any(|r| r.snapshot_hash == p && r.seq != tip.seq))
    });
    if forked {
        let counters = mirrors.mirrors.entry(index_url.to_string()).or_default();
        counters.fork_detected += 1;
        counters.last_error = Some(format!(
            "fork: head seq {} prev_snapshot does not chain to a retained head",
            head.seq
        ));
    }

    // Retain the new head alongside any existing heads (forks are never dropped).
    heads
        .catalog_heads
        .entry(signer_fp.clone())
        .or_default()
        .push(AcceptedCatalogHead {
            seq: head.seq,
            snapshot_hash: snap_hash,
            records_digest: hex32_lower(&head.records_digest),
            record_count: head.record_count,
            prev_snapshot: head.prev_snapshot.as_ref().map(hex32_lower),
            signer_fp: signer_fp.clone(),
            records: fingerprints,
        });

    let counters = mirrors.mirrors.entry(index_url.to_string()).or_default();
    counters.last_seen_seq = Some(counters.last_seen_seq.map_or(head.seq, |s| s.max(head.seq)));
    Ok(())
}

/// Per-root update gate (§6.4). Compares an already-applied `old_record` against a candidate
/// `new_record` without trusting the candidate's signatures (callers verify those separately).
/// `new_bundle`/`policy` are optional: when both are present the candidate bundle is checked
/// against the device policy as well.
fn check_package_update(
    old_record: &SignedPackageRecord,
    new_record: &SignedPackageRecord,
    heads: &HeadsState,
    author_trust: &[TrustedPubKey],
    new_bundle: Option<&Bundle>,
    policy: Option<&crate::device::DevicePolicy>,
) -> Result<(), String> {
    // 1. Same author, and the author key is trusted.
    let author_fp = new_record.author.pubkey_sha256();
    if author_fp != old_record.author.pubkey_sha256() {
        return Err(format!(
            "update author fingerprint changed from {} to {author_fp}",
            old_record.author.pubkey_sha256()
        ));
    }
    let author_trusted = author_trust
        .iter()
        .any(|t| t.alg == new_record.author.alg_id && t.pubkey == new_record.author.pubkey);
    if !author_trusted {
        return Err(format!("update author {author_fp} is not trusted"));
    }

    // 2. Refuse if (author, name) is equivocated.
    if heads
        .equivocations
        .iter()
        .any(|e| e.author_fingerprint == author_fp && e.package_name == new_record.name)
    {
        return Err(format!("{author_fp}/{} is equivocated", new_record.name));
    }

    // 3. Sequence must strictly increase past the old record AND the accepted high-water mark.
    let key = format!("{author_fp}/{}", new_record.name);
    let accepted_seq = heads.accepted_seq.get(&key).copied().unwrap_or(0);
    if new_record.seq <= old_record.seq {
        return Err(format!(
            "update seq {} must exceed old seq {}",
            new_record.seq, old_record.seq
        ));
    }
    if new_record.seq <= accepted_seq {
        return Err(format!(
            "update seq {} must exceed accepted seq {accepted_seq}",
            new_record.seq
        ));
    }

    // 4. Per-root subset gate (no bundle-union hiding).
    for (root_name, old_sig) in &old_record.root_signatures {
        let Some(new_sig) = new_record.root_signatures.get(root_name) else {
            continue;
        };
        crate::diff::check_no_widening(
            &format!("{root_name} (declared)"),
            old_sig.declared_effects,
            new_sig.declared_effects,
            &old_sig.entry_caps,
            &new_sig.entry_caps,
        )?;
        crate::diff::check_no_widening(
            &format!("{root_name} (derived)"),
            old_sig.derived_effects,
            new_sig.derived_effects,
            &old_sig.entry_caps,
            &new_sig.entry_caps,
        )?;
    }

    // 6. Optional device policy check over the candidate bundle.
    if let (Some(bundle), Some(policy)) = (new_bundle, policy) {
        let report = policy.check_bundle(bundle);
        if !report.accepted() {
            return Err(format!(
                "update bundle rejected by device policy (code {}): {}",
                report.code(),
                report
                    .violations
                    .first()
                    .map(|v| format!("{v:?}"))
                    .unwrap_or_default()
            ));
        }
    }

    Ok(())
}

#[derive(Debug, Deserialize)]
struct DirectoryCellsDoc {
    format: String,
    #[serde(default)]
    #[allow(dead_code)]
    generated_at: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    cell_count: Option<usize>,
    #[serde(default)]
    cells: Vec<DirectoryCell>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DirectoryCell {
    pub cell: String,
    pub package: String,
    pub seq: u64,
    pub author_fp: String,
    pub bundle_id: String,
    pub signature: String,
    #[serde(default)]
    pub license: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub mirror_url: Option<String>,
    #[serde(default)]
    pub catalog_slug: Option<String>,
    #[serde(default)]
    pub catalog_fp: Option<String>,
    #[serde(default)]
    pub author_key_url: Option<String>,
    #[serde(default)]
    pub catalog_key_url: Option<String>,
    #[serde(default)]
    pub graph_url: Option<String>,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub results: Vec<String>,
    #[serde(default)]
    pub effects: Vec<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pub is_pure: bool,
    #[serde(default)]
    pub entry_caps: Vec<String>,
    /// Exact cell `core_hash` when a newer directory feed publishes it.
    #[serde(default)]
    pub core_hash: Option<String>,
}

/// Parses a `binaric-directory-cells/1` document. Older feeds without `core_hash` stay valid.
pub fn parse_directory_cells(raw: &[u8]) -> Result<Vec<DirectoryCell>, String> {
    let doc: DirectoryCellsDoc =
        serde_json::from_slice(raw).map_err(|e| format!("invalid directory cells JSON: {e}"))?;
    if doc.format != DIRECTORY_CELLS_FORMAT {
        return Err(format!(
            "unexpected directory cells format '{}' (expected '{DIRECTORY_CELLS_FORMAT}')",
            doc.format
        ));
    }
    Ok(doc.cells)
}

struct DirectorySearchFilter<'a> {
    query: Option<&'a str>,
    author: Option<&'a str>,
    name: Option<&'a str>,
    license: Option<&'a str>,
    args_csv: Option<&'a str>,
    results_csv: Option<&'a str>,
    effects: &'a [String],
    effect_pure_only: bool,
    caps: &'a [String],
    limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
struct DirectoryMatch {
    cell: String,
    package: String,
    seq: u64,
    selector: String,
    author_fp: String,
    bundle_id: String,
    signature: String,
    args: Vec<String>,
    results: Vec<String>,
    effects: Vec<String>,
    is_pure: bool,
    entry_caps: Vec<String>,
    license: Option<String>,
    summary: Option<String>,
    keywords: Vec<String>,
    mirror_url: Option<String>,
    catalog_slug: Option<String>,
    catalog_fp: Option<String>,
    author_key_url: Option<String>,
    catalog_key_url: Option<String>,
    graph_url: Option<String>,
}

fn normalize_directory_origin(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    trimmed
        .strip_suffix("/v1/cells.json")
        .unwrap_or(trimmed)
        .trim_end_matches('/')
        .to_string()
}

fn resolve_directory_origin(cli: Option<&str>, env: Option<&str>, cfg: Option<&str>) -> String {
    fn non_empty(opt: Option<&str>) -> Option<&str> {
        opt.map(str::trim).filter(|s| !s.is_empty())
    }
    let chosen = non_empty(cli)
        .or_else(|| non_empty(env))
        .or_else(|| non_empty(cfg))
        .unwrap_or(DEFAULT_DIRECTORY_URL);
    normalize_directory_origin(chosen)
}

fn resolve_directory_asset_url(base: &str, rel: &str) -> String {
    if rel.starts_with("https://") || rel.starts_with("http://") || rel.starts_with("file://") {
        rel.to_string()
    } else {
        format!(
            "{}/{}",
            base.trim_end_matches('/'),
            rel.trim_start_matches('/')
        )
    }
}

fn license_matches(license: &str, want: &str) -> bool {
    match crate::license::validate_spdx_license(license) {
        Ok(expr) => {
            crate::license::license_allowed(&expr, &[want.to_string()], &[]).unwrap_or(false)
        }
        Err(_) => false,
    }
}

fn query_tokens_match(query: &str, hay: &str) -> bool {
    let hay_lower = hay.to_ascii_lowercase();
    query
        .split_ascii_whitespace()
        .all(|tok| hay_lower.contains(&tok.to_ascii_lowercase()))
}

fn search_directory_cells(
    base_origin: &str,
    tls_cfg: Option<&TlsConfig>,
    filter: &DirectorySearchFilter<'_>,
) -> Result<Vec<DirectoryMatch>, String> {
    let raw = crate::pkg_http::fetch_bytes(base_origin, "v1/cells.json", MAX_BUNDLE_BYTES, tls_cfg)
        .map_err(|e| format!("failed to fetch directory '{base_origin}/v1/cells.json': {e}"))?;
    let doc: DirectoryCellsDoc = serde_json::from_slice(&raw)
        .map_err(|e| format!("invalid directory cells JSON from '{base_origin}': {e}"))?;
    if doc.format != DIRECTORY_CELLS_FORMAT {
        return Err(format!(
            "unexpected directory cells format '{}' (expected '{DIRECTORY_CELLS_FORMAT}')",
            doc.format
        ));
    }

    let mut matches: Vec<DirectoryCell> = doc
        .cells
        .into_iter()
        .filter(|c| {
            if let Some(a) = filter.author {
                if c.author_fp != a {
                    return false;
                }
            }
            if let Some(n) = filter.name {
                if c.package != n {
                    return false;
                }
            }
            if let Some(want) = filter.license {
                if !license_matches(c.license.as_deref().unwrap_or(""), want) {
                    return false;
                }
            }
            if let Some(csv) = filter.args_csv {
                if !types_slice_match(&c.args, csv) {
                    return false;
                }
            }
            if let Some(csv) = filter.results_csv {
                if !types_slice_match(&c.results, csv) {
                    return false;
                }
            }
            if !filter.effects.is_empty() {
                if filter.effect_pure_only {
                    if !c.effects.is_empty() {
                        return false;
                    }
                } else if !filter
                    .effects
                    .iter()
                    .all(|want| c.effects.iter().any(|e| e == want))
                {
                    return false;
                }
            }
            if !filter.caps.is_empty()
                && !filter
                    .caps
                    .iter()
                    .all(|cap| c.entry_caps.iter().any(|e| e == cap))
            {
                return false;
            }
            if let Some(q) = filter.query {
                let hay = format!(
                    "{} {} {} {} {} {} {}",
                    c.cell,
                    c.package,
                    c.summary.as_deref().unwrap_or(""),
                    c.keywords.join(" "),
                    c.signature,
                    c.license.as_deref().unwrap_or(""),
                    c.author_fp
                );
                if !query_tokens_match(q, &hay) {
                    return false;
                }
            }
            true
        })
        .collect();

    matches.sort_by(|a, b| {
        (&a.package, &a.cell, &a.author_fp, a.seq).cmp(&(&b.package, &b.cell, &b.author_fp, b.seq))
    });
    if let Some(limit) = filter.limit {
        matches.truncate(limit);
    }

    Ok(matches
        .into_iter()
        .map(|c| {
            let selector = format!("{}/{}@{}", c.author_fp, c.package, c.seq);
            let is_pure = c.effects.is_empty();
            DirectoryMatch {
                cell: c.cell,
                package: c.package,
                seq: c.seq,
                selector,
                author_fp: c.author_fp,
                bundle_id: c.bundle_id,
                signature: c.signature,
                args: c.args,
                results: c.results,
                effects: c.effects,
                is_pure,
                entry_caps: c.entry_caps,
                license: c.license,
                summary: c.summary,
                keywords: c.keywords,
                mirror_url: c.mirror_url,
                catalog_slug: c.catalog_slug,
                catalog_fp: c.catalog_fp,
                author_key_url: c
                    .author_key_url
                    .as_deref()
                    .map(|u| resolve_directory_asset_url(base_origin, u)),
                catalog_key_url: c
                    .catalog_key_url
                    .as_deref()
                    .map(|u| resolve_directory_asset_url(base_origin, u)),
                graph_url: c
                    .graph_url
                    .as_deref()
                    .map(|u| resolve_directory_asset_url(base_origin, u)),
            }
        })
        .collect())
}

fn cmd_search(args: &[String]) -> Result<(), String> {
    let mut query_terms: Vec<String> = Vec::new();
    let mut directory_arg: Option<String> = None;
    let mut indexes: Vec<String> = Vec::new();
    let mut catalog_trust_paths: Vec<PathBuf> = Vec::new();
    let mut args_filter: Option<String> = None;
    let mut results_filter: Option<String> = None;
    let mut effects_filter: Vec<String> = Vec::new();
    let mut caps_filter: Vec<String> = Vec::new();
    let mut author_filter: Option<String> = None;
    let mut name_filter: Option<String> = None;
    let mut license_filter: Option<String> = None;
    let mut limit: Option<usize> = None;
    let mut tls_ca_path: Option<PathBuf> = None;
    let mut json_out = false;
    let mut dep_json_out = false;
    let mut store_dir = PathBuf::from(".binaric");
    let mut config_path = PathBuf::from(".binaric/pkg-config.json");

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                config_path = PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--config requires a path".to_string())?,
                );
                i += 2;
            }
            "--directory" => {
                directory_arg = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--directory requires a URL or path".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--index" => {
                indexes.push(
                    args.get(i + 1)
                        .ok_or_else(|| "--index requires a URL".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--trust" => {
                catalog_trust_paths.push(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--trust requires a path".to_string())?,
                ));
                i += 2;
            }
            "--args" => {
                args_filter = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--args requires a CSV".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--results" => {
                results_filter = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--results requires a CSV".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--pure" => {
                if !effects_filter.iter().any(|e| e == "pure") {
                    effects_filter.push("pure".to_string());
                }
                i += 1;
            }
            "--effect" => {
                effects_filter.push(
                    args.get(i + 1)
                        .ok_or_else(|| "--effect requires a name".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--cap" => {
                caps_filter.push(
                    args.get(i + 1)
                        .ok_or_else(|| "--cap requires a name".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--author" => {
                author_filter = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--author requires a fingerprint".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--name" => {
                name_filter = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--name requires a package name".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--license" => {
                license_filter = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--license requires an SPDX license id".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--limit" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "--limit requires a non-negative integer".to_string())?;
                let parsed: usize = raw
                    .parse()
                    .map_err(|_| format!("invalid --limit '{raw}': expected integer"))?;
                limit = Some(parsed);
                i += 2;
            }
            "--tls-ca" => {
                tls_ca_path = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--tls-ca requires a PEM path".to_string())?,
                ));
                i += 2;
            }
            "--store" => {
                store_dir = PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--store requires a directory".to_string())?,
                );
                i += 2;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            "--dep-json" => {
                dep_json_out = true;
                i += 1;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option '{flag}' for pkg search"));
            }
            pos => {
                query_terms.push(pos.to_string());
                i += 1;
            }
        }
    }

    let query = (!query_terms.is_empty()).then(|| query_terms.join(" "));

    if directory_arg.is_some() && !indexes.is_empty() {
        return Err("cannot combine --directory and --index in pkg search".to_string());
    }
    if json_out && dep_json_out {
        return Err("cannot combine --json and --dep-json in pkg search".to_string());
    }
    if dep_json_out && !indexes.is_empty() {
        return Err("--dep-json applies to directory searches (omit --index)".to_string());
    }

    // `pure` means "no effects at all"; it cannot be combined with other effect names.
    let effect_pure_only = effects_filter.iter().any(|e| e == "pure");
    let effect_mask = if effect_pure_only {
        if effects_filter.len() != 1 {
            return Err("--effect pure cannot be combined with other effects".to_string());
        }
        EffectMask::PURE
    } else if effects_filter.is_empty() {
        EffectMask::PURE
    } else {
        effect_names_to_mask(&effects_filter).map_err(|e| format!("--effect: {e}"))?
    };

    let config = load_config(&config_path).map_err(|e| e.to_string())?;
    let tls_cfg = match &tls_ca_path {
        Some(path) => {
            let mut cfg = TlsConfig::new();
            cfg.add_ca_pem_file(&path.to_string_lossy())
                .map_err(|e| format!("--tls-ca: {e}"))?;
            Some(cfg)
        }
        None => None,
    };

    let use_directory =
        directory_arg.is_some() || (indexes.is_empty() && config.indexes.is_empty());

    if use_directory {
        if !catalog_trust_paths.is_empty() {
            return Err(
                "--trust applies to signed catalog --index searches (pass --index <url> or omit --trust to search the directory)"
                    .to_string(),
            );
        }
        let env_dir = std::env::var("BINARIC_DIRECTORY").ok();
        let base_origin = resolve_directory_origin(
            directory_arg.as_deref(),
            env_dir.as_deref(),
            config.directory.as_deref(),
        );
        let filter = DirectorySearchFilter {
            query: query.as_deref(),
            author: author_filter.as_deref(),
            name: name_filter.as_deref(),
            license: license_filter.as_deref(),
            args_csv: args_filter.as_deref(),
            results_csv: results_filter.as_deref(),
            effects: &effects_filter,
            effect_pure_only,
            caps: &caps_filter,
            limit,
        };
        let matches = search_directory_cells(&base_origin, tls_cfg.as_ref(), &filter)?;
        if dep_json_out {
            let mut seen: BTreeSet<(String, String, u64)> = BTreeSet::new();
            let mut deps: Vec<serde_json::Value> = Vec::new();
            for m in &matches {
                let key = (m.author_fp.clone(), m.package.clone(), m.seq);
                if !seen.insert(key) {
                    continue;
                }
                let fp12 = &m.author_fp[..m.author_fp.len().min(12)];
                let slug = m.catalog_slug.as_deref().unwrap_or(&m.package);
                deps.push(serde_json::json!({
                    "package": m.selector,
                    "namespace": m.package,
                    "indexes": m.mirror_url.as_deref().into_iter().collect::<Vec<_>>(),
                    "catalog_trust": [format!("keys/{slug}.catalog.bpub.json")],
                    "author_trust": [format!("keys/{fp12}.author.bpub.json")],
                }));
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&deps).map_err(|e| e.to_string())?
            );
        } else if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&matches).map_err(|e| e.to_string())?
            );
        } else {
            for m in &matches {
                println!(
                    "{}/{}  {}  effects=[{}]  license={}  pkg={}  mirror={}",
                    m.package,
                    m.cell,
                    m.signature,
                    m.effects.join(","),
                    m.license.as_deref().unwrap_or("-"),
                    m.selector,
                    m.mirror_url.as_deref().unwrap_or("-"),
                );
            }
        }
        return Ok(());
    }

    if dep_json_out {
        return Err(
            "--dep-json applies to directory searches (omit --index and clear config indexes)"
                .to_string(),
        );
    }
    if indexes.is_empty() {
        indexes = config.indexes;
    }
    if catalog_trust_paths.is_empty() {
        catalog_trust_paths = config.catalog_trust.iter().map(PathBuf::from).collect();
    }

    let catalog_trust = load_trusted_keys(&catalog_trust_paths)?;
    let store = Store::open(&store_dir).map_err(|e| e.to_string())?;
    let mut heads = load_heads(&store).map_err(|e| e.to_string())?;
    let mut mirrors = load_mirrors(&store).map_err(|e| e.to_string())?;
    let mut matches = search_records(
        &indexes,
        &catalog_trust,
        &mut heads,
        &mut mirrors,
        tls_cfg.as_ref(),
        |rec| {
            if let Some(a) = &author_filter {
                if &rec.record.author.pubkey_sha256() != a {
                    return false;
                }
            }
            if let Some(n) = &name_filter {
                if &rec.record.name != n {
                    return false;
                }
            }
            if let Some(want) = &license_filter {
                if !license_matches(&rec.record.license, want) {
                    return false;
                }
            }
            if let Some(csv) = &args_filter {
                if !types_csv_match(&rec.record.root_signatures, true, csv) {
                    return false;
                }
            }
            if let Some(csv) = &results_filter {
                if !types_csv_match(&rec.record.root_signatures, false, csv) {
                    return false;
                }
            }
            if !effects_filter.is_empty() {
                if effect_pure_only {
                    if rec.record.effects != EffectMask::PURE {
                        return false;
                    }
                } else if !rec.record.effects.contains(effect_mask) {
                    return false;
                }
            }
            if !caps_filter.is_empty()
                && !caps_filter
                    .iter()
                    .all(|c| rec.record.entry_caps.iter().any(|e| e == c))
            {
                return false;
            }
            if let Some(q) = &query {
                let root_names = rec
                    .record
                    .root_signatures
                    .keys()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(" ");
                let hay = format!(
                    "{} {} {} {}",
                    rec.record.name,
                    rec.record.summary,
                    rec.record.author.pubkey_sha256(),
                    root_names
                );
                if !query_tokens_match(q, &hay) {
                    return false;
                }
            }
            true
        },
    )?;
    if let Some(limit) = limit {
        matches.truncate(limit);
    }
    save_heads(&store, &heads).map_err(|e| e.to_string())?;
    save_mirrors(&store, &mirrors).map_err(|e| e.to_string())?;

    if json_out {
        #[derive(Serialize)]
        struct Match {
            author: String,
            name: String,
            seq: u64,
            bundle_id: String,
            summary: String,
            license: String,
            copyright: Vec<String>,
            effects: Vec<String>,
            entry_caps: Vec<String>,
            snapshot_hash: Option<String>,
            catalog_fp: Option<String>,
            mirror_url: String,
        }
        let out: Vec<Match> = matches
            .iter()
            .map(|m| Match {
                author: m.record.author.pubkey_sha256(),
                name: m.record.name.clone(),
                seq: m.record.seq,
                bundle_id: hex32_lower(&m.record.bundle_id),
                summary: m.record.summary.clone(),
                license: m.record.license.clone(),
                copyright: m.record.copyright.clone(),
                effects: format_effect_names(m.record.effects),
                entry_caps: m.record.entry_caps.clone(),
                snapshot_hash: m.snapshot_hash.map(|h| hex32_lower(&h)),
                catalog_fp: m.catalog_fp.clone(),
                mirror_url: m.mirror_url.clone(),
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
    } else {
        for m in &matches {
            println!(
                "{}/{}@{}  bundle={}  license={}  effects=[{}]  {}",
                m.record.author.pubkey_sha256(),
                m.record.name,
                m.record.seq,
                hex32_lower(&m.record.bundle_id),
                m.record.license,
                format_effect_names(m.record.effects).join(","),
                m.record.summary
            );
        }
    }
    Ok(())
}

fn types_slice_match(ty: &[String], csv: &str) -> bool {
    let wanted: Vec<&str> = csv
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    ty.len() == wanted.len() && ty.iter().zip(&wanted).all(|(a, b)| a == b)
}

fn types_csv_match(sigs: &BTreeMap<String, RootSignature>, is_args: bool, csv: &str) -> bool {
    sigs.values().any(|sig| {
        let ty = if is_args { &sig.args } else { &sig.results };
        types_slice_match(ty, csv)
    })
}

/// Mirror fan-out (§6.3 step 2): fetch `bundles/<bundle_id>.bnr` from each origin in turn,
/// counting `missing` / `bad_bytes` per origin. Returns the bytes and the serving origin. The
/// caller credits `verified` only after every later check passes.
fn fetch_bundle_from_origins(
    origins: &[String],
    record: &SignedPackageRecord,
    mirrors_state: &mut MirrorsState,
    tls_cfg: Option<&TlsConfig>,
) -> Result<(Vec<u8>, String), String> {
    let rel = format!("bundles/{}.bnr", hex32_lower(&record.bundle_id));
    for origin in origins {
        let entry = mirrors_state.mirrors.entry(origin.clone()).or_default();
        match crate::pkg_http::fetch_bytes(origin, &rel, MAX_BUNDLE_BYTES, tls_cfg) {
            Ok(bytes) => match Bundle::from_bytes(&bytes) {
                Ok(b)
                    if b.bundle_id == record.bundle_id
                        && record
                            .bundle_file_blake3
                            .is_none_or(|expected| b.raw_blake3 == expected) =>
                {
                    entry.last_error = None;
                    return Ok((bytes, origin.clone()));
                }
                _ => {
                    entry.bad_bytes += 1;
                    entry.last_error = Some(
                        "bundle bytes failed hygiene, bundle_id, or bundle_file_blake3 mismatch"
                            .to_string(),
                    );
                }
            },
            Err(e) => {
                entry.missing += 1;
                entry.last_error = Some(e.to_string());
            }
        }
    }
    Err("all mirrors failed to serve a valid bundle".to_string())
}

fn cmd_get(args: &[String]) -> Result<(), String> {
    let mut selector: Option<String> = None;
    let mut id: Option<String> = None;
    let mut indexes: Vec<String> = Vec::new();
    let mut mirrors: Vec<String> = Vec::new();
    let mut trust_paths: Vec<PathBuf> = Vec::new();
    let mut catalog_trust_paths: Vec<PathBuf> = Vec::new();
    let mut store_dir = PathBuf::from(".binaric");
    let mut namespace: Option<String> = None;
    let mut allow_unsigned = false;
    let mut allow_licenses: Vec<String> = Vec::new();
    let mut deny_licenses: Vec<String> = Vec::new();
    let mut policy_path: Option<PathBuf> = None;
    let mut tls_ca_path: Option<PathBuf> = None;
    let mut config_path = PathBuf::from(".binaric/pkg-config.json");

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--id" => {
                id = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--id requires a bundle_id".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--index" => {
                indexes.push(
                    args.get(i + 1)
                        .ok_or_else(|| "--index requires a URL".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--mirror" => {
                mirrors.push(
                    args.get(i + 1)
                        .ok_or_else(|| "--mirror requires a URL".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--trust" => {
                trust_paths.push(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--trust requires a path".to_string())?,
                ));
                i += 2;
            }
            "--catalog-trust" => {
                catalog_trust_paths
                    .push(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        "--catalog-trust requires a path".to_string()
                    })?));
                i += 2;
            }
            "--store" => {
                store_dir = PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--store requires a directory".to_string())?,
                );
                i += 2;
            }
            "--namespace" => {
                namespace = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--namespace requires a value".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--allow-unsigned" => {
                allow_unsigned = true;
                i += 1;
            }
            "--allow-license" => {
                allow_licenses.push(
                    args.get(i + 1)
                        .ok_or_else(|| "--allow-license requires an SPDX license id".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--deny-license" => {
                deny_licenses.push(
                    args.get(i + 1)
                        .ok_or_else(|| "--deny-license requires an SPDX license id".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--policy" => {
                policy_path = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--policy requires a path".to_string())?,
                ));
                i += 2;
            }
            "--tls-ca" => {
                tls_ca_path = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--tls-ca requires a PEM path".to_string())?,
                ));
                i += 2;
            }
            "--config" => {
                config_path = PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--config requires a path".to_string())?,
                );
                i += 2;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option '{flag}' for pkg get"));
            }
            pos if selector.is_none() => {
                selector = Some(pos.to_string());
                i += 1;
            }
            other => return Err(format!("unexpected argument '{other}' for pkg get")),
        }
    }

    if allow_unsigned && policy_path.is_some() {
        return Err("--allow-unsigned cannot be combined with --policy (§6.3)".to_string());
    }

    let config = load_config(&config_path).map_err(|e| e.to_string())?;
    if indexes.is_empty() {
        indexes = config.indexes;
    }
    if mirrors.is_empty() {
        mirrors = config.mirrors;
    }
    // A mirror serves the same static layout as an index (catalog/head.json + bundles/), so a
    // `--mirror` can also back a catalog lookup (e.g. `pkg get --id <bundle_id> --mirror <url>`)
    // when no `--index` is configured.
    if indexes.is_empty() {
        indexes = mirrors.clone();
    }
    if catalog_trust_paths.is_empty() {
        catalog_trust_paths = config.catalog_trust.iter().map(PathBuf::from).collect();
    }
    if trust_paths.is_empty() {
        trust_paths = config.author_trust.iter().map(PathBuf::from).collect();
    }

    let catalog_trust = load_trusted_keys(&catalog_trust_paths)?;

    // Extra TLS trust root for a private CA (tests, self-hosted mirrors). `--tls-ca` supplies a
    // PEM; `None` keeps the system Mozilla roots.
    let tls_cfg = match &tls_ca_path {
        Some(path) => {
            let mut cfg = TlsConfig::new();
            cfg.add_ca_pem_file(&path.to_string_lossy())
                .map_err(|e| format!("--tls-ca: {e}"))?;
            Some(cfg)
        }
        None => None,
    };

    let store = Store::open(&store_dir).map_err(|e| e.to_string())?;
    let mut heads = load_heads(&store).map_err(|e| e.to_string())?;
    let mut mirrors_state = load_mirrors(&store).map_err(|e| e.to_string())?;

    // Resolve the candidate(s).
    let candidates: Vec<MatchedRecord> = if let Some(id) = &id {
        let bid = parse_hex32_lower(id)?;
        search_records(
            &indexes,
            &catalog_trust,
            &mut heads,
            &mut mirrors_state,
            tls_cfg.as_ref(),
            |rec| rec.record.bundle_id == bid,
        )?
    } else {
        let sel =
            selector.ok_or("pkg get requires <author_fp>/<name>[@<seq>] or --id <bundle_id>")?;
        let (author_fp, name, seq) = parse_selector(&sel)?;
        search_records(
            &indexes,
            &catalog_trust,
            &mut heads,
            &mut mirrors_state,
            tls_cfg.as_ref(),
            |rec| {
                rec.record.author.pubkey_sha256() == author_fp
                    && rec.record.name == name
                    && seq.is_none_or(|s| rec.record.seq == s)
            },
        )?
    };
    save_heads(&store, &heads).map_err(|e| e.to_string())?;
    save_mirrors(&store, &mirrors_state).map_err(|e| e.to_string())?;

    if candidates.is_empty() {
        return Err("no matching package record found".to_string());
    }

    // Pick the highest seq among records with a supported hash_version (§6.3 step 1).
    let mut chosen: Option<MatchedRecord> = None;
    for cand in candidates {
        if cand.record.hash_version != HASH_FORMAT_VERSION {
            continue;
        }
        let better = match &chosen {
            None => true,
            Some(c) => cand.record.seq > c.record.seq,
        };
        if better {
            chosen = Some(cand);
        }
    }
    let chosen = chosen.ok_or_else(|| {
        format!("no candidate record has hash_version {HASH_FORMAT_VERSION}; refusing")
    })?;
    // An equivocated (author, name, seq) is refused outright - never fall back to an older
    // seq. An explicit `--id <bundle_id>` is the operator's way to resolve it.
    let chosen_fp = chosen.record.author.pubkey_sha256();
    if id.is_none() && is_equivocated(&heads, &chosen_fp, &chosen.record.name, chosen.record.seq) {
        return Err(format!(
            "{chosen_fp}/{} seq {} is equivocated; resolve explicitly with --id <bundle_id>",
            chosen.record.name, chosen.record.seq
        ));
    }

    // Mirror fan-out: download the bundle bytes.
    let mut origins = mirrors.clone();
    if origins.is_empty() {
        origins = indexes.clone();
    }
    if origins.is_empty() {
        return Err("no --mirror or --index configured to fetch the bundle".to_string());
    }
    let fetched = fetch_bundle_from_origins(
        &origins,
        &chosen.record,
        &mut mirrors_state,
        tls_cfg.as_ref(),
    );
    save_mirrors(&store, &mirrors_state).map_err(|e| e.to_string())?;
    let (bytes, served_by) = fetched?;
    let served_by = Some(served_by);
    let bundle = Bundle::from_bytes(&bytes).map_err(|e| e.to_string())?;

    // §6.3 step 4: a valid bundle whose recomputed summary disagrees with the signed record is a
    // record-signer fault, NOT bad mirror bytes.
    if let Err(fault) = verify_summary_matches_record(&bundle, &chosen.record) {
        if let Some(origin) = served_by {
            let entry = mirrors_state
                .mirrors
                .entry(origin)
                .or_insert(MirrorCounters {
                    verified: 0,
                    missing: 0,
                    bad_bytes: 0,
                    stale_head: 0,
                    fork_detected: 0,
                    signer_mismatch: 0,
                    last_error: None,
                    last_seen_seq: None,
                });
            entry.signer_mismatch += 1;
            entry.last_error = Some(fault.clone());
            save_mirrors(&store, &mirrors_state).map_err(|e| e.to_string())?;
        }
        return Err(fault);
    }

    // §6.3 step 5: optional SPDX license policy gate.
    if !allow_licenses.is_empty() || !deny_licenses.is_empty() {
        let expr = crate::license::validate_spdx_license(&chosen.record.license)?;
        if !crate::license::license_allowed(&expr, &allow_licenses, &deny_licenses)? {
            return Err(format!(
                "license policy refuses {} (license '{}' not allowed by --allow-license/--deny-license)",
                chosen.record.name, chosen.record.license
            ));
        }
    }

    // §6.3 step 5: optional device policy gate.
    if let Some(policy_path) = &policy_path {
        let policy = crate::device::DevicePolicy::load(policy_path).map_err(|e| e.to_string())?;
        let report = policy.check_bundle(&bundle);
        if !report.accepted() {
            return Err(format!(
                "bundle rejected by device policy (code {}): {}",
                report.code(),
                report
                    .violations
                    .first()
                    .map(|v| format!("{v:?}"))
                    .unwrap_or_default()
            ));
        }
    }

    import_bundle_with_record_from(
        &bundle,
        &chosen.record,
        &trust_paths,
        &store_dir,
        namespace.as_deref(),
        allow_unsigned,
        chosen.snapshot_hash,
        served_by.as_deref().unwrap_or(chosen.mirror_url.as_str()),
    )?;

    // §6.3 step 6: only now, after every check passed and the import landed, credit the mirror.
    if let Some(origin) = &served_by {
        if let Some(entry) = mirrors_state.mirrors.get_mut(origin) {
            entry.verified += 1;
        }
        save_mirrors(&store, &mirrors_state).map_err(|e| e.to_string())?;
    }

    // Record accepted seq high-water mark.
    let key = format!(
        "{}/{}",
        chosen.record.author.pubkey_sha256(),
        chosen.record.name
    );
    let cur = heads.accepted_seq.get(&key).copied().unwrap_or(0);
    if chosen.record.seq > cur {
        heads.accepted_seq.insert(key, chosen.record.seq);
        save_heads(&store, &heads).map_err(|e| e.to_string())?;
    }

    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "status": "IMPORTED",
            "bundle_id": hex32_lower(&chosen.record.bundle_id),
            "package": chosen.record.name,
            "seq": chosen.record.seq,
        }))
        .map_err(|e| e.to_string())?
    );
    Ok(())
}

/// Resolve a manifest-declared origin (an `--index` or `--mirror`) against the manifest dir.
/// URLs and absolute filesystem paths are kept verbatim; a bare relative path is anchored to
/// `base` so the manifest stays self-contained.
fn resolve_origin(base: &Path, origin: &str) -> String {
    if origin.contains("://") || Path::new(origin).is_absolute() {
        origin.to_string()
    } else {
        base.join(origin).to_string_lossy().to_string()
    }
}

/// Pull every `pkg-deps` entry from a `binaric.json` manifest in one shot (§6.7). Each entry is a
/// pinned `<author_fp>/<name>[@<seq>]` plus trust/mirror/TLS fields, forwarded to `pkg get`.
/// Relative `--store`, trust, `--tls-ca`, and (non-URL) index/mirror paths resolve against the
/// manifest dir.
fn cmd_pkg_sync(args: &[String]) -> Result<(), String> {
    let mut manifest_path = PathBuf::from("binaric.json");
    let mut store_override: Option<PathBuf> = None;
    let mut advisories: Option<PathBuf> = None;
    let mut trust = TrustOpts::default();

    let mut i = 0usize;
    while i < args.len() {
        if trust.take_flag(args, &mut i)? {
            continue;
        }
        match args[i].as_str() {
            "--advisories" => {
                advisories =
                    Some(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        "--advisories requires a directory".to_string()
                    })?));
                i += 2;
            }
            "--manifest" => {
                manifest_path = PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--manifest requires a path".to_string())?,
                );
                i += 2;
            }
            "--store" => {
                store_override = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--store requires a directory".to_string())?,
                ));
                i += 2;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option '{flag}' for pkg sync"));
            }
            other => return Err(format!("unexpected argument '{other}' for pkg sync")),
        }
    }

    let manifest = crate::project::load_manifest(&manifest_path)?;
    let base = crate::project::project_base_dir(&manifest_path);
    let store = store_override.unwrap_or_else(|| base.join(&manifest.store));

    for dep in &manifest.pkg_deps {
        let pkg_name = dep
            .package
            .split('/')
            .nth(1)
            .and_then(|s| s.split('@').next())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                format!(
                    "pkg-deps entry '{}' is not <author_fp>/<name>[@<seq>]",
                    dep.package
                )
            })?;
        let namespace = dep
            .namespace
            .clone()
            .unwrap_or_else(|| pkg_name.to_string());

        let mut get_args = vec![
            dep.package.clone(),
            "--namespace".to_string(),
            namespace,
            "--store".to_string(),
            store.to_string_lossy().to_string(),
        ];
        for index in &dep.indexes {
            get_args.push("--index".to_string());
            get_args.push(resolve_origin(&base, index));
        }
        for mirror in &dep.mirrors {
            get_args.push("--mirror".to_string());
            get_args.push(resolve_origin(&base, mirror));
        }
        for ct in &dep.catalog_trust {
            get_args.push("--catalog-trust".to_string());
            get_args.push(base.join(ct).to_string_lossy().to_string());
        }
        for at in &dep.author_trust {
            get_args.push("--trust".to_string());
            get_args.push(base.join(at).to_string_lossy().to_string());
        }
        for allow in &dep.allow_licenses {
            get_args.push("--allow-license".to_string());
            get_args.push(allow.clone());
        }
        for deny in &dep.deny_licenses {
            get_args.push("--deny-license".to_string());
            get_args.push(deny.clone());
        }
        if let Some(ca) = &dep.tls_ca {
            get_args.push("--tls-ca".to_string());
            get_args.push(base.join(ca).to_string_lossy().to_string());
        }
        cmd_get(&get_args)?;
    }
    let Some(enforcement) = Enforcement::load(advisories.as_deref(), Some(&manifest_path), &trust)?
    else {
        return Ok(());
    };
    sync_enforce(&manifest, &store, &enforcement)
}

/// Checks what `pkg sync` pulled in. The entry roots are the manifest's; while any of those is
/// missing from the store, the roots of the synced packages are checked as well.
fn sync_enforce(
    manifest: &crate::project::ProjectManifest,
    store_dir: &Path,
    enforcement: &Enforcement,
) -> Result<(), String> {
    let store = Store::open(store_dir).map_err(|e| e.to_string())?;
    let mut roots = crate::project::entry_roots(manifest, &store);
    let complete = !manifest.roots.is_empty()
        && manifest
            .roots
            .values()
            .all(|name| store.resolve_name(name).is_ok());
    if !complete {
        let synced: BTreeSet<(String, String)> = manifest
            .pkg_deps
            .iter()
            .filter_map(|dep| parse_selector(&dep.package).ok())
            .map(|(fp, name, _)| (fp, name))
            .collect();
        for entry in load_all_provenance(&store).map_err(|e| e.to_string())? {
            if !synced.contains(&(entry.author_fingerprint, entry.package_name)) {
                continue;
            }
            let committed = SubgraphHash::from_hex(&entry.target_hash)
                .and_then(|h| store.get(h).map_err(|e| e.to_string()))?;
            roots.push(EntryRoot::new(entry.local_name, &committed));
        }
    }
    crate::advisory::enforce(&enforcement.evaluate_store(&roots, &store)?)
}

// ---------------------------------------------------------------------------
// Producer: `pkg retract`.
// ---------------------------------------------------------------------------

const RETRACT_USAGE: &str = "usage: binaric pkg retract <core_hash> --severity bug|security|critical --reason <text> [--superseded-by <hash>] --key <k.bkey.json|env:VAR|-> --seq <n> -o <out.bmsg.json>";

fn cmd_retract(args: &[String]) -> Result<(), String> {
    let (mut target, mut severity, mut reason, mut superseded_by) = (None, None, None, None);
    let (mut key, mut seq, mut out) = (None, None, None);
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        if !arg.starts_with('-') {
            if target.replace(arg.clone()).is_some() {
                return Err(format!("unexpected argument '{arg}'\n{RETRACT_USAGE}"));
            }
            continue;
        }
        let value = rest.next().ok_or_else(|| format!("{arg} needs a value"))?;
        match arg.as_str() {
            "--severity" => severity = Some(Severity::parse(value)?),
            "--reason" => reason = Some(value.clone()),
            "--superseded-by" => superseded_by = Some(value.clone()),
            "--key" => key = Some(value),
            "--seq" => seq = Some(value.parse::<u64>().map_err(|e| format!("--seq: {e}"))?),
            "-o" | "--out" => out = Some(value),
            other => return Err(format!("unknown option '{other}'\n{RETRACT_USAGE}")),
        }
    }
    let (Some(target_hash), Some(severity), Some(reason), Some(key), Some(seq), Some(out)) =
        (target, severity, reason, key, seq, out)
    else {
        return Err(RETRACT_USAGE.to_string());
    };
    let key = load_key_file(Path::new(key)).map_err(|e| e.to_string())?;
    let key = crate::msg::SigningKey::from_key_file(&key).map_err(|e| e.to_string())?;
    let envelope = crate::advisory::sign_payload(
        &Retraction {
            target_hash,
            superseded_by,
            severity,
            reason,
            seq,
        },
        &key,
    )?;
    let json = envelope.to_json().map_err(|e| e.to_string())?;
    std::fs::write(out, json).map_err(|e| format!("'{out}': {e}"))
}

fn parse_selector(sel: &str) -> Result<(String, String, Option<u64>), String> {
    let (left, seq) = match sel.rsplit_once('@') {
        Some((l, s)) => (
            l,
            Some(s.parse::<u64>().map_err(|e| format!("invalid @seq: {e}"))?),
        ),
        None => (sel, None),
    };
    let (fp, name) = left
        .split_once('/')
        .ok_or_else(|| format!("selector '{sel}' must be <author_fp>/<name>[@<seq>]"))?;
    if fp.len() != 64 || !fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(format!(
            "selector author fingerprint '{fp}' must be 64 lowercase hex chars"
        ));
    }
    if name.is_empty() {
        return Err("selector package name must not be empty".to_string());
    }
    Ok((fp.to_string(), name.to_string(), seq))
}

fn cmd_status(args: &[String]) -> Result<(), String> {
    let mut store_dir = PathBuf::from(".binaric");
    let mut config_path: Option<PathBuf> = None;
    let mut refresh = false;
    let mut json_out = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                store_dir = PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--store requires a directory".to_string())?,
                );
                i += 2;
            }
            "--config" => {
                config_path = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--config requires a path".to_string())?,
                ));
                i += 2;
            }
            "--refresh" => {
                refresh = true;
                i += 1;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option '{flag}' for pkg status"));
            }
            other => return Err(format!("unexpected argument '{other}' for pkg status")),
        }
    }

    let store = Store::open(&store_dir).map_err(|e| e.to_string())?;
    let mut heads = load_heads(&store).map_err(|e| e.to_string())?;
    let mut mirrors = load_mirrors(&store).map_err(|e| e.to_string())?;

    if refresh {
        // Re-run the head/snapshot ingest for every configured index (§6.2), matching nothing.
        let config_path = config_path.unwrap_or_else(|| store_dir.join("pkg-config.json"));
        let config = load_config(&config_path).map_err(|e| e.to_string())?;
        let catalog_trust_paths: Vec<PathBuf> =
            config.catalog_trust.iter().map(PathBuf::from).collect();
        let catalog_trust = load_trusted_keys(&catalog_trust_paths)?;
        search_records(
            &config.indexes,
            &catalog_trust,
            &mut heads,
            &mut mirrors,
            None,
            |_| false,
        )?;
        save_heads(&store, &heads).map_err(|e| e.to_string())?;
        save_mirrors(&store, &mirrors).map_err(|e| e.to_string())?;
    }

    let prov_dir = store_state_dir(&store);
    let mut provenance = Vec::new();
    if prov_dir.exists() {
        for entry in std::fs::read_dir(&prov_dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            if let Some(local_name) = decode_history_name(stem) {
                if let Ok(Some(p)) = load_provenance(&store, &local_name) {
                    provenance.push(p);
                }
            }
        }
    }

    if json_out {
        #[derive(Serialize)]
        struct StatusOut {
            provenance: Vec<ProvenanceEntry>,
            heads: HeadsState,
            mirrors: MirrorsState,
        }
        let out = StatusOut {
            provenance,
            heads,
            mirrors,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
    } else {
        println!("provenance ({}):", provenance.len());
        for p in &provenance {
            println!(
                "  {} <- {}/{}@{} (bundle {}) license={} copyright={}",
                p.local_name,
                p.author_fingerprint,
                p.package_name,
                p.seq,
                p.bundle_id,
                p.license,
                p.copyright.join("; ")
            );
        }
        println!("catalog heads:");
        for (fp, hs) in &heads.catalog_heads {
            for h in hs {
                println!("  {fp} seq={} snapshot={}", h.seq, h.snapshot_hash);
            }
        }
        println!("equivocations ({}):", heads.equivocations.len());
        for e in &heads.equivocations {
            println!("  {}/{}@{}", e.author_fingerprint, e.package_name, e.seq);
        }
        println!("mirrors:");
        for (url, c) in &mirrors.mirrors {
            println!(
                "  {url}: verified={} missing={} bad_bytes={} stale_head={} fork_detected={} signer_mismatch={}",
                c.verified, c.missing, c.bad_bytes, c.stale_head, c.fork_detected, c.signer_mismatch
            );
        }
    }
    Ok(())
}

fn cmd_check_update(args: &[String]) -> Result<(), String> {
    let mut selector: Option<String> = None;
    let mut store_dir = PathBuf::from(".binaric");
    let mut config_path = PathBuf::from(".binaric/pkg-config.json");
    let mut policy_path: Option<PathBuf> = None;
    let mut json_out = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                store_dir = PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--store requires a directory".to_string())?,
                );
                i += 2;
            }
            "--config" => {
                config_path = PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--config requires a path".to_string())?,
                );
                i += 2;
            }
            "--policy" => {
                policy_path = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--policy requires a path".to_string())?,
                ));
                i += 2;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option '{flag}' for pkg check-update"));
            }
            pos if selector.is_none() => {
                selector = Some(pos.to_string());
                i += 1;
            }
            other => {
                return Err(format!(
                    "unexpected argument '{other}' for pkg check-update"
                ))
            }
        }
    }
    let sel = selector.ok_or("pkg check-update requires <author_fp>/<name>[@<seq>]")?;
    let (author_fp, name, want_seq) = parse_selector(&sel)?;

    let config = load_config(&config_path).map_err(|e| e.to_string())?;
    let catalog_trust_paths: Vec<PathBuf> =
        config.catalog_trust.iter().map(PathBuf::from).collect();
    let catalog_trust = load_trusted_keys(&catalog_trust_paths)?;
    let author_trust_paths: Vec<PathBuf> = config.author_trust.iter().map(PathBuf::from).collect();
    let author_trust = load_trusted_keys(&author_trust_paths)?;
    if config.indexes.is_empty() {
        return Err("no configured --index to check for updates".to_string());
    }

    let store = Store::open(&store_dir).map_err(|e| e.to_string())?;
    let mut heads = load_heads(&store).map_err(|e| e.to_string())?;
    let mut mirrors = load_mirrors(&store).map_err(|e| e.to_string())?;

    let old = load_provenance_by_package(&store, &author_fp, &name)?;

    let matches = search_records(
        &config.indexes,
        &catalog_trust,
        &mut heads,
        &mut mirrors,
        None,
        |rec| rec.record.author.pubkey_sha256() == author_fp && rec.record.name == name,
    )?;
    save_heads(&store, &heads).map_err(|e| e.to_string())?;
    save_mirrors(&store, &mirrors).map_err(|e| e.to_string())?;

    let key = format!("{author_fp}/{name}");
    let accepted = heads.accepted_seq.get(&key).copied().unwrap_or(0);

    // Newest available record (honouring an explicit @seq) with a supported hash_version.
    let mut newest: Option<&MatchedRecord> = None;
    for m in &matches {
        if m.record.hash_version != HASH_FORMAT_VERSION
            || want_seq.is_some_and(|s| m.record.seq != s)
        {
            continue;
        }
        if newest.is_none_or(|c| m.record.seq > c.record.seq) {
            newest = Some(m);
        }
    }

    let policy = match &policy_path {
        Some(p) => Some(crate::device::DevicePolicy::load(p).map_err(|e| e.to_string())?),
        None => None,
    };
    let equivocated_pkg = heads
        .equivocations
        .iter()
        .any(|e| e.author_fingerprint == author_fp && e.package_name == name);

    // "Up to date" only when the newest available record IS the installed one. Anything else
    // (older, equal-seq-different-bundle, newer) goes through the §6.4 gate so rollback and
    // equivocation are reported rather than hidden.
    let mut candidate: Option<SignedPackageRecord> = None;
    let mut refused: Option<String> = None;
    if let Some(m) = newest {
        let installed = old.as_ref().and_then(|o| o.record.as_ref());
        let same_as_installed = installed
            .is_some_and(|r| r.seq == m.record.seq && r.bundle_id == m.record.bundle_id)
            && !equivocated_pkg;
        if !same_as_installed {
            candidate = Some(m.record.clone());
            if let Some(old_record) = installed {
                // With a policy, fetch + verify the candidate bundle so the gate can enforce it.
                let mut bundle: Option<Bundle> = None;
                if policy.is_some() {
                    let mut origins = config.mirrors.clone();
                    if origins.is_empty() {
                        origins = config.indexes.clone();
                    }
                    let fetched =
                        fetch_bundle_from_origins(&origins, &m.record, &mut mirrors, None);
                    save_mirrors(&store, &mirrors).map_err(|e| e.to_string())?;
                    match fetched.and_then(|(bytes, _)| {
                        let b = Bundle::from_bytes(&bytes).map_err(|e| e.to_string())?;
                        verify_summary_matches_record(&b, &m.record)?;
                        Ok(b)
                    }) {
                        Ok(b) => bundle = Some(b),
                        Err(e) => refused = Some(format!("cannot verify candidate bundle: {e}")),
                    }
                }
                if refused.is_none() {
                    if let Err(e) = check_package_update(
                        old_record,
                        &m.record,
                        &heads,
                        &author_trust,
                        bundle.as_ref(),
                        policy.as_ref(),
                    ) {
                        refused = Some(e);
                    }
                }
            }
        }
    }

    #[derive(Serialize)]
    struct UpdateOut {
        author_fingerprint: String,
        package_name: String,
        accepted_seq: u64,
        equivocated: bool,
        candidate_seq: Option<u64>,
        update_available: bool,
        refused: Option<String>,
    }
    let equivocated = equivocated_pkg;
    let out = UpdateOut {
        author_fingerprint: author_fp.clone(),
        package_name: name.clone(),
        accepted_seq: accepted,
        equivocated,
        candidate_seq: candidate.as_ref().map(|r| r.seq),
        update_available: candidate.is_some() && refused.is_none(),
        refused,
    };
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
    } else {
        match (&out.candidate_seq, &out.refused) {
            (None, _) => println!(
                "{}/{} accepted_seq={} equivocated={} up-to-date",
                out.author_fingerprint, out.package_name, out.accepted_seq, out.equivocated
            ),
            (Some(seq), Some(err)) => println!(
                "{}/{} accepted_seq={} equivocated={} candidate={} refused: {err}",
                out.author_fingerprint, out.package_name, out.accepted_seq, out.equivocated, seq
            ),
            (Some(seq), None) => println!(
                "{}/{} accepted_seq={} equivocated={} candidate={} update-available",
                out.author_fingerprint, out.package_name, out.accepted_seq, out.equivocated, seq
            ),
        }
    }
    match &out.refused {
        Some(e) => Err(format!("update refused: {e}")),
        None => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Shared search over configured indexes (§6.2).
// ---------------------------------------------------------------------------

/// Verify a fetched head against operator catalog trust (§6.2 step 2): the signer must be in
/// `catalog_trust`, `snapshot_hash` must be the recomputed hash of the head's own fields, and the
/// head signature must verify over it under `PKG_SNAPSHOT_CTX`.
pub(crate) fn verify_trusted_head(
    head: &CatalogHead,
    catalog_trust: &[TrustedPubKey],
) -> Result<(), String> {
    if !catalog_trust
        .iter()
        .any(|t| t.alg == head.signer.alg_id && t.pubkey == head.signer.pubkey)
    {
        return Err("catalog head signer is not in catalog trust".to_string());
    }
    if head.signature.alg_id != head.signer.alg_id {
        return Err("catalog head signature alg_id must match signer alg_id".to_string());
    }
    let recomputed = snapshot_hash(head).map_err(|e| e.to_string())?;
    if recomputed != head.snapshot_hash {
        return Err("catalog head snapshot_hash does not match its fields".to_string());
    }
    if verify_domain_digest(
        head.signature.alg_id,
        &head.signer.pubkey,
        PKG_SNAPSHOT_CTX,
        &head.snapshot_hash,
        &head.signature.sig,
    ) != Some(true)
    {
        return Err("catalog head signature is invalid".to_string());
    }
    Ok(())
}

fn fault_index(mirrors: &mut MirrorsState, index: &str, bad_bytes: bool, msg: String) {
    let c = mirrors.mirrors.entry(index.to_string()).or_default();
    if bad_bytes {
        c.bad_bytes += 1;
    } else {
        c.missing += 1;
    }
    c.last_error = Some(msg);
}

fn search_records(
    indexes: &[String],
    catalog_trust: &[TrustedPubKey],
    heads: &mut HeadsState,
    mirrors: &mut MirrorsState,
    tls_cfg: Option<&TlsConfig>,
    mut pred: impl FnMut(&MatchedRecord) -> bool,
) -> Result<Vec<MatchedRecord>, String> {
    let mut out = Vec::new();
    for index in indexes {
        // 1. Fetch + parse the head. A broken index is faulted; the search moves on.
        let head_bytes =
            match crate::pkg_http::fetch_bytes(index, "catalog/head.json", MAX_HEAD_BYTES, tls_cfg)
            {
                Ok(b) => b,
                Err(e) => {
                    fault_index(mirrors, index, false, format!("head fetch failed: {e}"));
                    continue;
                }
            };
        let head: CatalogHead = match serde_json::from_slice(&head_bytes) {
            Ok(h) => h,
            Err(e) => {
                fault_index(mirrors, index, true, format!("bad head.json: {e}"));
                continue;
            }
        };
        // 2. Trusted signer + self-hash + signature.
        if let Err(e) = verify_trusted_head(&head, catalog_trust) {
            fault_index(mirrors, index, true, e);
            continue;
        }
        // 3. Stale check BEFORE downloading the snapshot: below the highest retained seq for
        //    this catalog signer contributes nothing.
        let signer_fp = head.signer.pubkey_sha256();
        if let Some(highest) = heads
            .catalog_heads
            .get(&signer_fp)
            .and_then(|hs| hs.iter().map(|h| h.seq).max())
        {
            if head.seq < highest {
                let c = mirrors.mirrors.entry(index.clone()).or_default();
                c.stale_head += 1;
                c.last_error = Some(format!(
                    "stale head seq {} < highest retained seq {highest}",
                    head.seq
                ));
                continue;
            }
        }
        // 4. Fetch the snapshot (needed for records even on a cache hit: heads state keeps only
        //    fingerprints) and bind it to the trusted head.
        let snap_rel = format!("catalog/{}.json", hex32_lower(&head.snapshot_hash));
        let snap_bytes =
            match crate::pkg_http::fetch_bytes(index, &snap_rel, MAX_BUNDLE_BYTES, tls_cfg) {
                Ok(b) => b,
                Err(e) => {
                    fault_index(mirrors, index, false, format!("snapshot fetch failed: {e}"));
                    continue;
                }
            };
        let snapshot: CatalogSnapshot = match serde_json::from_slice(&snap_bytes) {
            Ok(s) => s,
            Err(e) => {
                fault_index(mirrors, index, true, format!("bad snapshot: {e}"));
                continue;
            }
        };
        if let Err(e) = snapshot.verify_self() {
            fault_index(mirrors, index, true, format!("bad snapshot: {e}"));
            continue;
        }
        // The snapshot's embedded head must be exactly the trusted head (same signer, hash,
        // seq, and signature), and its signer must be trusted.
        if snapshot.head != head || verify_trusted_head(&snapshot.head, catalog_trust).is_err() {
            fault_index(
                mirrors,
                index,
                true,
                "bad snapshot: embedded head does not match trusted head".to_string(),
            );
            continue;
        }
        // §6.2: ingest the verified head/snapshot into multi-head state.
        if let Err(e) = ingest_catalog_snapshot(heads, mirrors, index, &head, &snapshot) {
            fault_index(mirrors, index, true, e);
            continue;
        }
        for rec in snapshot.records {
            let m = MatchedRecord {
                record: rec,
                snapshot_hash: Some(head.snapshot_hash),
                catalog_fp: Some(signer_fp.clone()),
                mirror_url: index.clone(),
            };
            if pred(&m) {
                out.push(m);
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// CLI dispatch.
// ---------------------------------------------------------------------------

fn verify_pubkey_bytes(bytes: &[u8], expected_fp: &str) -> Result<BundlePubKeyFile, String> {
    let pk: BundlePubKeyFile =
        serde_json::from_slice(bytes).map_err(|e| format!("invalid public key JSON: {e}"))?;
    let trusted = pk.to_trusted().map_err(|e| e.to_string())?;
    let actual_fp = hex32_lower(&sha256_digest(&trusted.pubkey));
    if pk.pubkey_sha256 != actual_fp {
        return Err(format!(
            "public key pubkey_sha256 '{}' disagrees with embedded key ('{actual_fp}')",
            pk.pubkey_sha256
        ));
    }
    if actual_fp != expected_fp {
        return Err(format!(
            "downloaded public key fingerprint '{actual_fp}' does not match directory fingerprint '{expected_fp}'"
        ));
    }
    Ok(pk)
}

fn fetch_directory_asset(
    base_origin: &str,
    url_or_rel: &str,
    max_bytes: usize,
    tls_cfg: Option<&TlsConfig>,
) -> Result<Vec<u8>, String> {
    if url_or_rel.starts_with("https://")
        || url_or_rel.starts_with("http://")
        || url_or_rel.starts_with("file://")
    {
        let (origin, rel) = url_or_rel
            .rsplit_once('/')
            .ok_or_else(|| format!("invalid asset URL '{url_or_rel}'"))?;
        if !origin.contains("://") || origin.ends_with(":/") || rel.is_empty() {
            return Err(format!("invalid asset URL '{url_or_rel}'"));
        }
        crate::pkg_http::fetch_bytes(origin, rel, max_bytes, tls_cfg)
            .map_err(|e| format!("failed to fetch '{url_or_rel}': {e}"))
    } else {
        let rel = url_or_rel.trim_start_matches('/');
        crate::pkg_http::fetch_bytes(base_origin, rel, max_bytes, tls_cfg)
            .map_err(|e| format!("failed to fetch '{base_origin}/{rel}': {e}"))
    }
}

fn write_pinned_key(path: &Path, bytes: &[u8], expected_fp: &str) -> Result<bool, String> {
    verify_pubkey_bytes(bytes, expected_fp)?;
    if path.exists() {
        let existing = std::fs::read(path)
            .map_err(|e| format!("failed to read existing key '{}': {e}", path.display()))?;
        verify_pubkey_bytes(&existing, expected_fp).map_err(|e| {
            format!(
                "refusing to overwrite existing pinned key '{}' ({e})",
                path.display()
            )
        })?;
        return Ok(false);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create '{}': {e}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    std::fs::write(&tmp, bytes).map_err(|e| format!("failed to write '{}': {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("failed to finalize '{}': {e}", path.display())
    })?;
    Ok(true)
}

fn pin_relative_path(base_dir: &Path, path: &Path) -> String {
    let rel = if base_dir == Path::new(".") {
        path.strip_prefix(".").unwrap_or(path)
    } else {
        path.strip_prefix(base_dir).unwrap_or(path)
    };
    let rel = rel.to_string_lossy().into_owned();
    // It goes into `binaric.json`, which other platforms read too.
    if cfg!(windows) {
        rel.replace('\\', "/")
    } else {
        rel
    }
}

fn cmd_pin(args: &[String]) -> Result<(), String> {
    let mut target: Option<String> = None;
    let mut namespace_arg: Option<String> = None;
    let mut directory_arg: Option<String> = None;
    let mut manifest_path = PathBuf::from("binaric.json");
    let mut manifest_explicit = false;
    let mut keys_dir_arg: Option<PathBuf> = None;
    let mut allow_licenses: Vec<String> = Vec::new();
    let mut deny_licenses: Vec<String> = Vec::new();
    let mut tls_ca_path: Option<PathBuf> = None;
    let mut config_path = PathBuf::from(".binaric/pkg-config.json");
    let mut do_sync = false;
    let mut store_arg: Option<PathBuf> = None;
    let mut json_out = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--namespace" => {
                namespace_arg = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--namespace requires a value".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--directory" => {
                directory_arg = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--directory requires a URL or path".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--manifest" => {
                manifest_path = PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--manifest requires a path".to_string())?,
                );
                manifest_explicit = true;
                i += 2;
            }
            "--keys-dir" => {
                keys_dir_arg =
                    Some(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        "--keys-dir requires a directory".to_string()
                    })?));
                i += 2;
            }
            "--allow-license" => {
                allow_licenses.push(
                    args.get(i + 1)
                        .ok_or_else(|| "--allow-license requires an SPDX license id".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--deny-license" => {
                deny_licenses.push(
                    args.get(i + 1)
                        .ok_or_else(|| "--deny-license requires an SPDX license id".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--tls-ca" => {
                tls_ca_path = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--tls-ca requires a PEM path".to_string())?,
                ));
                i += 2;
            }
            "--config" => {
                config_path = PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--config requires a path".to_string())?,
                );
                i += 2;
            }
            "--store" => {
                store_arg = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--store requires a directory".to_string())?,
                ));
                i += 2;
            }
            "--sync" => {
                do_sync = true;
                i += 1;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option '{flag}' for pkg pin"));
            }
            pos if target.is_none() => {
                target = Some(pos.to_string());
                i += 1;
            }
            other => return Err(format!("unexpected argument '{other}' for pkg pin")),
        }
    }

    let target = target.ok_or(
        "usage: binaric pkg pin <package_or_cell> [--namespace <ns>] [--directory <url>] [--manifest <binaric.json>] [--keys-dir <dir>] [--sync] [--store <dir>] [--json]",
    )?;
    if manifest_explicit && !manifest_path.exists() {
        return Err(format!("manifest '{}' not found", manifest_path.display()));
    }

    let config = load_config(&config_path).map_err(|e| e.to_string())?;
    let env_dir = std::env::var("BINARIC_DIRECTORY").ok();
    let base_origin = resolve_directory_origin(
        directory_arg.as_deref(),
        env_dir.as_deref(),
        config.directory.as_deref(),
    );
    let tls_cfg = match &tls_ca_path {
        Some(path) => {
            let mut cfg = TlsConfig::new();
            cfg.add_ca_pem_file(&path.to_string_lossy())
                .map_err(|e| format!("--tls-ca: {e}"))?;
            Some(cfg)
        }
        None => None,
    };

    let raw = crate::pkg_http::fetch_bytes(
        &base_origin,
        "v1/cells.json",
        MAX_BUNDLE_BYTES,
        tls_cfg.as_ref(),
    )
    .map_err(|e| format!("failed to fetch directory '{base_origin}/v1/cells.json': {e}"))?;
    let doc: DirectoryCellsDoc = serde_json::from_slice(&raw)
        .map_err(|e| format!("invalid directory cells JSON from '{base_origin}': {e}"))?;
    if doc.format != DIRECTORY_CELLS_FORMAT {
        return Err(format!(
            "unexpected directory cells format '{}' (expected '{DIRECTORY_CELLS_FORMAT}')",
            doc.format
        ));
    }

    let matches_sel = if target.contains('/') {
        let (want_fp, want_pkg, want_seq) = parse_selector(&target)?;
        doc.cells
            .iter()
            .filter(|c| {
                c.author_fp == want_fp
                    && c.package == want_pkg
                    && want_seq.is_none_or(|s| c.seq == s)
            })
            .collect::<Vec<_>>()
    } else {
        let by_pkg: Vec<&DirectoryCell> =
            doc.cells.iter().filter(|c| c.package == target).collect();
        if !by_pkg.is_empty() {
            by_pkg
        } else {
            doc.cells.iter().filter(|c| c.cell == target).collect()
        }
    };

    // Deduplicate by (author_fp, package), keeping the highest seq per package.
    let mut by_pkg: BTreeMap<(String, String), &DirectoryCell> = BTreeMap::new();
    for c in matches_sel {
        let key = (c.author_fp.clone(), c.package.clone());
        match by_pkg.get(&key) {
            Some(existing) if existing.seq >= c.seq => {}
            _ => {
                by_pkg.insert(key, c);
            }
        }
    }
    if by_pkg.is_empty() {
        return Err(format!(
            "no package or cell named '{target}' found in directory '{base_origin}' (try 'binaric pkg search {target}')"
        ));
    }
    if by_pkg.len() > 1 {
        let candidates = by_pkg
            .keys()
            .map(|(fp, pkg)| format!("{fp}/{pkg}"))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "'{target}' matches multiple packages: {candidates} \u{2014} pass <author_fp>/<package>[@<seq>] to disambiguate"
        ));
    }
    let chosen = *by_pkg.values().next().unwrap();

    let mirror_url = chosen
        .mirror_url
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("directory entry '{}' is missing mirror_url", chosen.package))?;
    let catalog_fp = chosen
        .catalog_fp
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("directory entry '{}' is missing catalog_fp", chosen.package))?;
    let author_key_url = chosen
        .author_key_url
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            format!(
                "directory entry '{}' is missing author_key_url",
                chosen.package
            )
        })?;
    let catalog_key_url = chosen
        .catalog_key_url
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            format!(
                "directory entry '{}' is missing catalog_key_url",
                chosen.package
            )
        })?;
    let catalog_slug = chosen
        .catalog_slug
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&chosen.package);

    // Fetch and cryptographically verify BOTH trust anchors BEFORE touching disk.
    let author_key_bytes = fetch_directory_asset(
        &base_origin,
        author_key_url,
        MAX_HEAD_BYTES,
        tls_cfg.as_ref(),
    )?;
    verify_pubkey_bytes(&author_key_bytes, &chosen.author_fp).map_err(|e| {
        format!(
            "author key verification failed for '{}': {e}",
            chosen.package
        )
    })?;
    let catalog_key_bytes = fetch_directory_asset(
        &base_origin,
        catalog_key_url,
        MAX_HEAD_BYTES,
        tls_cfg.as_ref(),
    )?;
    verify_pubkey_bytes(&catalog_key_bytes, catalog_fp).map_err(|e| {
        format!(
            "catalog key verification failed for '{}': {e}",
            chosen.package
        )
    })?;

    let has_manifest = manifest_path.exists();
    let base_dir = if has_manifest || manifest_explicit {
        manifest_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    } else {
        PathBuf::from(".")
    };
    let keys_dir = keys_dir_arg.unwrap_or_else(|| base_dir.join("keys"));
    let fp12 = &chosen.author_fp[..chosen.author_fp.len().min(12)];
    let author_key_path = keys_dir.join(format!("{fp12}.author.bpub.json"));
    let catalog_key_path = keys_dir.join(format!("{catalog_slug}.catalog.bpub.json"));

    let author_key_written =
        write_pinned_key(&author_key_path, &author_key_bytes, &chosen.author_fp)?;
    let catalog_key_written = write_pinned_key(&catalog_key_path, &catalog_key_bytes, catalog_fp)?;

    let selector = format!("{}/{}@{}", chosen.author_fp, chosen.package, chosen.seq);
    let pkg_prefix = format!("{}/{}", chosen.author_fp, chosen.package);
    let namespace = namespace_arg.unwrap_or_else(|| chosen.package.clone());
    let rel_author_key = pin_relative_path(&base_dir, &author_key_path);
    let rel_catalog_key = pin_relative_path(&base_dir, &catalog_key_path);

    let mut dep_obj = serde_json::Map::new();
    dep_obj.insert("package".into(), serde_json::json!(selector));
    dep_obj.insert("namespace".into(), serde_json::json!(namespace));
    dep_obj.insert("indexes".into(), serde_json::json!([mirror_url]));
    dep_obj.insert("catalog_trust".into(), serde_json::json!([rel_catalog_key]));
    dep_obj.insert("author_trust".into(), serde_json::json!([rel_author_key]));
    if !allow_licenses.is_empty() {
        dep_obj.insert(
            "allow_licenses".into(),
            serde_json::json!(allow_licenses.clone()),
        );
    }
    if !deny_licenses.is_empty() {
        dep_obj.insert(
            "deny_licenses".into(),
            serde_json::json!(deny_licenses.clone()),
        );
    }
    if let Some(ca) = &tls_ca_path {
        dep_obj.insert(
            "tls_ca".into(),
            serde_json::json!(pin_relative_path(&base_dir, ca)),
        );
    }
    let dep_val = serde_json::Value::Object(dep_obj);

    let mut manifest_updated = false;
    if has_manifest {
        let raw_manifest = std::fs::read_to_string(&manifest_path)
            .map_err(|e| format!("failed to read '{}': {e}", manifest_path.display()))?;
        let mut root_val: serde_json::Value = serde_json::from_str(&raw_manifest)
            .map_err(|e| format!("failed to parse '{}': {e}", manifest_path.display()))?;
        let root_obj = root_val.as_object_mut().ok_or_else(|| {
            format!(
                "manifest '{}' must be a JSON object",
                manifest_path.display()
            )
        })?;
        let deps_entry = root_obj
            .entry("pkg-deps".to_string())
            .or_insert_with(|| serde_json::Value::Array(Vec::new()));
        let deps_arr = deps_entry.as_array_mut().ok_or_else(|| {
            format!(
                "manifest '{}' field 'pkg-deps' must be a JSON array",
                manifest_path.display()
            )
        })?;

        let replace_idx = deps_arr.iter().position(|entry| {
            let pkg_match = entry
                .get("package")
                .and_then(|v| v.as_str())
                .is_some_and(|p| p == selector || p.split('@').next() == Some(pkg_prefix.as_str()));
            let ns_match = entry
                .get("namespace")
                .and_then(|v| v.as_str())
                .is_some_and(|ns| ns == namespace);
            pkg_match || ns_match
        });
        if let Some(idx) = replace_idx {
            deps_arr[idx] = dep_val.clone();
        } else {
            deps_arr.push(dep_val.clone());
        }

        let serialized = serde_json::to_string_pretty(&root_val).map_err(|e| e.to_string())? + "\n";
        let tmp_manifest = manifest_path.with_extension(format!("json.tmp.{}", std::process::id()));
        std::fs::write(&tmp_manifest, &serialized)
            .map_err(|e| format!("failed to write '{}': {e}", tmp_manifest.display()))?;
        if let Err(e) = crate::project::load_manifest(&tmp_manifest) {
            let _ = std::fs::remove_file(&tmp_manifest);
            return Err(format!("updated manifest failed validation: {e}"));
        }
        std::fs::rename(&tmp_manifest, &manifest_path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp_manifest);
            format!("failed to update '{}': {e}", manifest_path.display())
        })?;
        manifest_updated = true;
    }

    if do_sync {
        if manifest_updated {
            let mut sync_args = vec![
                "--manifest".to_string(),
                manifest_path.to_string_lossy().into_owned(),
            ];
            if let Some(store) = &store_arg {
                sync_args.push("--store".to_string());
                sync_args.push(store.to_string_lossy().into_owned());
            }
            cmd_pkg_sync(&sync_args)?;
        } else {
            let store = store_arg.unwrap_or_else(|| PathBuf::from(".binaric"));
            let mut get_args = vec![
                selector.clone(),
                "--index".to_string(),
                mirror_url.to_string(),
                "--trust".to_string(),
                author_key_path.to_string_lossy().into_owned(),
                "--catalog-trust".to_string(),
                catalog_key_path.to_string_lossy().into_owned(),
                "--namespace".to_string(),
                namespace.clone(),
                "--store".to_string(),
                store.to_string_lossy().into_owned(),
            ];
            for allow in &allow_licenses {
                get_args.push("--allow-license".to_string());
                get_args.push(allow.clone());
            }
            for deny in &deny_licenses {
                get_args.push("--deny-license".to_string());
                get_args.push(deny.clone());
            }
            if let Some(ca) = &tls_ca_path {
                get_args.push("--tls-ca".to_string());
                get_args.push(ca.to_string_lossy().into_owned());
            }
            cmd_get(&get_args)?;
        }
    }

    if json_out {
        let report = serde_json::json!({
            "package": selector,
            "namespace": namespace,
            "license": chosen.license,
            "mirror_url": mirror_url,
            "author_fp": chosen.author_fp,
            "catalog_fp": catalog_fp,
            "author_key": author_key_path.to_string_lossy(),
            "author_key_written": author_key_written,
            "catalog_key": catalog_key_path.to_string_lossy(),
            "catalog_key_written": catalog_key_written,
            "manifest_updated": manifest_updated,
            "synced": do_sync,
            "dep": dep_val,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "pinned {selector} as @{namespace}  license={}  mirror={mirror_url}",
            chosen.license.as_deref().unwrap_or("-")
        );
        println!(
            "  author_key:  {}  (sha256={})  [{}]",
            author_key_path.display(),
            chosen.author_fp,
            if author_key_written {
                "written"
            } else {
                "verified existing"
            }
        );
        println!(
            "  catalog_key: {}  (sha256={})  [{}]",
            catalog_key_path.display(),
            catalog_fp,
            if catalog_key_written {
                "written"
            } else {
                "verified existing"
            }
        );
        if manifest_updated {
            println!("  manifest:    updated {}", manifest_path.display());
        } else {
            println!("  manifest:    not present (keys pinned only)");
        }
        if do_sync {
            println!("  synced:      yes (imported into store under @{namespace}/)");
        } else if manifest_updated {
            println!("  next:        binaric pkg sync");
        } else {
            println!(
                "  next:        binaric pkg get {selector} --index {mirror_url} --trust {} --catalog-trust {} --namespace {namespace}",
                author_key_path.display(),
                catalog_key_path.display()
            );
        }
    }
    Ok(())
}

pub fn cmd_pkg(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None | Some("help") | Some("--help") | Some("-h") => {
            println!("{}", pkg_help());
            Ok(())
        }
        Some("record") => cmd_record(&args[1..]),
        Some("catalog-add") => cmd_catalog_add(&args[1..]),
        Some("catalog-export") => cmd_catalog_export(&args[1..]),
        Some("import-local") => cmd_import_local(&args[1..]),
        Some("search") => cmd_search(&args[1..]),
        Some("pin") => cmd_pin(&args[1..]),
        Some("get") => cmd_get(&args[1..]),
        Some("sync") => cmd_pkg_sync(&args[1..]),
        Some("status") => cmd_status(&args[1..]),
        Some("check-update") => cmd_check_update(&args[1..]),
        Some("retract") => cmd_retract(&args[1..]),
        Some(other) => Err(format!(
            "unknown pkg subcommand '{other}' \u{2014} try one of: record, catalog-add, catalog-export, import-local, search, pin, get, sync, status, check-update, retract; run 'binaric pkg help' for details"
        )),
    }
}

fn pkg_help() -> String {
    [
        "binaric pkg commands:",
        "  binaric pkg record <bundle.bnr> --key <author.bkey.json> --name <pkg> --seq <n> [--license <SPDX>] [--copyright <text>]... [--manifest <binaric.json>] [--summary <text>] [--mirror <url>]... -o <record.pkg.json>",
        "  binaric pkg catalog-add <catalog_dir> --record <record.pkg.json> --bundle <bundle.bnr> --catalog-key <catalog.bkey.json> --author-trust <author.bpub.json>... [--seq <n>]",
        "  binaric pkg catalog-export <catalog_dir> -o <static_dir>",
        "  binaric pkg import-local --bundle <bundle.bnr> --record <record.pkg.json> --trust <author.bpub.json>... [--store <dir>] [--namespace <ns>] [--allow-unsigned]",
        "  binaric pkg search [<query>...] [--directory <url>] [--index <url>]... [--trust <catalog.bpub.json>]... [--pure] [--effect <name>]... [--args <csv>] [--results <csv>] [--cap <cap>]... [--name <pkg>] [--license <spdx_id>] [--author <fp>] [--limit <n>] [--tls-ca <ca.pem>] [--store <dir>] [--json | --dep-json]  (defaults to Binaric Canon directory https://thatcatcamp.github.io/binaric-directory or BINARIC_DIRECTORY)",
        "  binaric pkg pin <package_or_cell> [--namespace <ns>] [--directory <url>] [--manifest <binaric.json>] [--keys-dir <dir>] [--allow-license <id>]... [--deny-license <id>]... [--tls-ca <ca.pem>] [--config <path>] [--sync] [--store <dir>] [--json]",
        "  binaric pkg get (<author_fp>/<name>[@<seq>] | --id <bundle_id>) [--index <url>]... [--mirror <url>]... [--trust <key.bpub.json>]... [--catalog-trust <cat.bpub.json>]... [--policy <device.json>] [--allow-license <id>]... [--deny-license <id>]... [--tls-ca <ca.pem>] [--store <dir>] [--namespace <ns>] [--allow-unsigned]",
        "  binaric pkg status [--store <dir>] [--refresh] [--config <path>] [--json]",
        "  binaric pkg check-update <author_fp>/<name>[@<seq>] [--store <dir>] [--config <path>] [--policy <device.json>] [--json]",
        "  binaric pkg sync [--manifest <binaric.json>] [--store <dir>]  [--advisories <dir>] [--trust <author.bpub.json>]... [--trust-auditor <auditor.bpub.json>]... [--trust-dir <dir>] [--use-trust-store]  (pulls every `pkg-deps` entry, then enforces advisories)",
        "  binaric pkg retract <core_hash> --severity bug|security|critical --reason <text> [--superseded-by <hash>] --key <k.bkey.json> --seq <n> -o <out.bmsg.json>",
        "  (--key and --catalog-key accept a file path, env:<VAR> [raw JSON or base64], or - for stdin)",
    ]
    .join("\n")
}

// ---------------------------------------------------------------------------
// Producer: `pkg catalog-export` (§4.4).
// ---------------------------------------------------------------------------

fn cmd_catalog_export(args: &[String]) -> Result<(), String> {
    let mut catalog_dir: Option<String> = None;
    let mut out_dir: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--out" => {
                out_dir = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "-o requires an output directory".to_string())?
                        .clone(),
                );
                i += 2;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option '{flag}' for pkg catalog-export"));
            }
            pos if catalog_dir.is_none() => {
                catalog_dir = Some(pos.to_string());
                i += 1;
            }
            other => {
                return Err(format!(
                    "unexpected argument '{other}' for pkg catalog-export"
                ))
            }
        }
    }
    let catalog_dir = catalog_dir.ok_or("pkg catalog-export requires a <catalog_dir>")?;
    let out_dir = out_dir.ok_or("pkg catalog-export requires -o <static_dir>")?;
    let src = Path::new(&catalog_dir);
    let dst = Path::new(&out_dir);
    // Verify every snapshot (records + signatures + license/copyright) before exporting.
    let catalog_dir = src.join("catalog");
    if catalog_dir.exists() {
        for entry in std::fs::read_dir(&catalog_dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if path.file_name().and_then(|n| n.to_str()) == Some("head.json") {
                continue;
            }
            let raw = std::fs::read_to_string(&path)
                .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
            let snapshot: CatalogSnapshot =
                serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            snapshot.verify_self().map_err(|e| e.to_string())?;
        }
    }
    copy_dir_tree(src.join("catalog"), dst.join("catalog"))?;
    copy_dir_tree(src.join("bundles"), dst.join("bundles"))?;
    copy_dir_tree(src.join("by-name"), dst.join("by-name"))?;
    println!("exported catalog to {out_dir}");
    Ok(())
}

fn copy_dir_tree(src: PathBuf, dst: PathBuf) -> Result<(), String> {
    if !src.exists() {
        return Ok(());
    }
    std::fs::create_dir_all(&dst)
        .map_err(|e| format!("failed to create '{}': {e}", dst.display()))?;
    for entry in std::fs::read_dir(&src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if from.is_dir() {
            copy_dir_tree(from, to)?;
        } else {
            std::fs::copy(&from, &to)
                .map_err(|e| format!("failed to copy '{}': {e}", from.display()))?;
        }
    }
    Ok(())
}

impl SignedPackageRecord {
    #[cfg(test)]
    fn record_digest_for_test(&self) -> [u8; 32] {
        record_digest(self).expect("digest")
    }
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::{write_keypair_files, Bundle, BundlePubKeyFile};
    use crate::hash::canonicalize_and_hash;
    use crate::ir::{
        BedrockId, EffectMask, Lit, Node, NodeId, NodeKind, PrimOp, Program, ResourceId, SrcPort,
        SubgraphHash, Type,
    };
    use crate::store::Store;
    use binaric_crypto_rt::tls::TlsSession;
    use binaric_crypto_rt::{ed25519_keygen, mldsa87_keygen, ALG_ED25519, ALG_ML_DSA_87};
    use std::net::TcpListener;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::thread;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "binaric-pkg-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_author(alg: u16) -> (AuthorKey, Vec<u8>) {
        let (pubkey, seckey) = match alg {
            ALG_ML_DSA_87 => mldsa87_keygen().expect("keygen"),
            _ => ed25519_keygen(),
        };
        (
            AuthorKey {
                alg_id: alg,
                pubkey,
            },
            seckey.to_vec(),
        )
    }

    /// A commit-able pure binary-arithmetic root: `i64, i64 -> i64` (%0 = %a0 `op` %a1).
    fn pure_arith_program(op: PrimOp) -> Program {
        let mut prog = Program::new_with_holes(
            EffectMask::PURE,
            vec![Type::I64, Type::I64],
            vec![Type::I64],
        );
        let body = prog.body;
        prog.nodes.clear();
        let id = NodeId(0);
        prog.nodes.insert(
            id,
            Node {
                id,
                region: body,
                kind: NodeKind::PrimOp(op),
                inputs: vec![SrcPort::RegionArg(body, 0), SrcPort::RegionArg(body, 1)],
            },
        );
        let reg = prog.regions.get_mut(&body).unwrap();
        reg.nodes = vec![id];
        reg.result_srcs = vec![SrcPort::NodeOut(id, 0)];
        prog
    }

    /// A commit-able IO root writing a string to stdout (`stdout -> stdout`).
    fn io_program() -> Program {
        let mut prog = Program::new_with_holes(
            EffectMask::IO,
            vec![Type::Cap(ResourceId::Stdout)],
            vec![Type::Cap(ResourceId::Stdout)],
        );
        let body = prog.body;
        prog.nodes.clear();
        let s = NodeId(1);
        let w = NodeId(2);
        prog.nodes.insert(
            s,
            Node {
                id: s,
                region: body,
                kind: NodeKind::Const(Lit::Str("hello".into())),
                inputs: vec![],
            },
        );
        prog.nodes.insert(
            w,
            Node {
                id: w,
                region: body,
                kind: NodeKind::BedrockCall(BedrockId::StdoutWrite),
                inputs: vec![SrcPort::RegionArg(body, 0), SrcPort::NodeOut(s, 0)],
            },
        );
        let reg = prog.regions.get_mut(&body).unwrap();
        reg.nodes = vec![w, s];
        reg.result_srcs = vec![SrcPort::NodeOut(w, 0)];
        prog
    }

    /// Serialize + (optionally) sign a single-root bundle from a committed program.
    fn make_bundle_from_program(
        alg: u16,
        sign: bool,
        root_name: &str,
        prog: &Program,
    ) -> (Vec<u8>, Bundle, AuthorKey, Vec<u8>) {
        let committed = canonicalize_and_hash(prog).expect("commit program");
        let root_hash = SubgraphHash(committed.hash);
        let mut objects = BTreeMap::new();
        objects.insert(root_hash, committed);
        let raw = Bundle::serialize(&[(root_name.to_string(), root_hash)], &objects, None, None)
            .expect("serialize");

        let (pubkey, seckey) = match alg {
            ALG_ML_DSA_87 => mldsa87_keygen().expect("keygen"),
            _ => ed25519_keygen(),
        };
        let author = AuthorKey {
            alg_id: alg,
            pubkey: pubkey.clone(),
        };
        let raw = if sign {
            Bundle::sign_bundle_bytes(&raw, alg, &pubkey, &seckey)
                .expect("sign")
                .0
        } else {
            raw
        };
        let bundle = Bundle::from_bytes(&raw).expect("parse");
        (raw, bundle, author, seckey.to_vec())
    }

    fn make_bundle(alg: u16, sign: bool) -> (Vec<u8>, Bundle, AuthorKey, Vec<u8>) {
        make_bundle_from_program(alg, sign, "add", &pure_arith_program(PrimOp::Add))
    }

    fn trusted(author: &AuthorKey) -> TrustedPubKey {
        TrustedPubKey {
            alg: author.alg_id,
            pubkey: author.pubkey.clone(),
        }
    }

    /// Derive + author-sign a record from a decoded bundle.
    fn make_signed_record(
        bundle: &Bundle,
        author: &AuthorKey,
        seckey: &[u8],
        name: &str,
        seq: u64,
    ) -> SignedPackageRecord {
        let rec = derive_record(
            bundle,
            author,
            name,
            seq,
            "",
            "MIT",
            &["Copyright (c) 2026 Test".to_string()],
            &[],
            PkgSignature {
                alg_id: author.alg_id,
                sig: Vec::new(),
            },
        )
        .expect("derive");
        sign_record_with(&rec, seckey).expect("sign")
    }

    /// Build + catalog-sign a head for `records`.
    fn make_signed_head(
        catalog_author: &AuthorKey,
        catalog_seckey: &[u8],
        seq: u64,
        prev: Option<[u8; 32]>,
        records: &[SignedPackageRecord],
    ) -> CatalogHead {
        let mut head = CatalogHead {
            seq,
            prev_snapshot: prev,
            records_digest: records_digest(records).expect("digest"),
            record_count: records.len() as u32,
            snapshot_hash: [0u8; 32],
            signer: catalog_author.clone(),
            signature: PkgSignature {
                alg_id: catalog_author.alg_id,
                sig: Vec::new(),
            },
        };
        head.snapshot_hash = snapshot_hash(&head).expect("snapshot hash");
        sign_head_with(&head, catalog_seckey).expect("sign head")
    }

    /// Write a minimal on-disk catalog (head.json + snapshot.json + bundle bytes), mirroring the
    /// layout `pkg catalog-add` produces. Returns the signed head.
    fn write_catalog(
        dir: &Path,
        catalog_author: &AuthorKey,
        catalog_seckey: &[u8],
        seq: u64,
        prev: Option<[u8; 32]>,
        records: &[SignedPackageRecord],
        bundles: &[(&str, &[u8])], // (bundle_id_hex, bytes)
    ) -> CatalogHead {
        std::fs::create_dir_all(dir.join("catalog")).unwrap();
        std::fs::create_dir_all(dir.join("bundles")).unwrap();
        let head = make_signed_head(catalog_author, catalog_seckey, seq, prev, records);
        let snapshot = CatalogSnapshot {
            head: head.clone(),
            records: records.to_vec(),
        };
        snapshot.verify_self().unwrap();
        std::fs::write(
            dir.join(format!("catalog/{}.json", hex32_lower(&head.snapshot_hash))),
            serde_json::to_string_pretty(&snapshot).unwrap(),
        )
        .unwrap();
        std::fs::write(
            dir.join("catalog/head.json"),
            serde_json::to_string_pretty(&head).unwrap(),
        )
        .unwrap();
        for (id_hex, bytes) in bundles {
            std::fs::write(dir.join(format!("bundles/{id_hex}.bnr")), bytes).unwrap();
        }
        head
    }

    fn write_author_pub(path: &Path, author: &AuthorKey) -> PathBuf {
        let pk = BundlePubKeyFile {
            format: "binaric-pubkey-v1".to_string(),
            alg: author.alg_name(),
            alg_id: author.alg_id,
            pubkey_hex: encode_hex_bytes(&author.pubkey),
            pubkey_sha256: author.pubkey_sha256(),
            disclosure_kem_alg: None,
            disclosure_kem_pubkey_hex: None,
            disclosure_kem_sha256: None,
        };
        std::fs::write(path, serde_json::to_string_pretty(&pk).unwrap()).unwrap();
        path.to_path_buf()
    }

    /// Build a record directly (no bundle) for the per-root update gate tests, where signatures
    /// are never verified. `roots` maps root name -> (declared, derived, entry_caps).
    fn make_record_direct(
        author: &AuthorKey,
        name: &str,
        seq: u64,
        bundle_id: [u8; 32],
        roots: &[(&str, EffectMask, EffectMask, Vec<String>)],
    ) -> SignedPackageRecord {
        let mut root_hashes = BTreeMap::new();
        let mut root_signatures = BTreeMap::new();
        for (i, (root_name, declared, derived, caps)) in roots.iter().enumerate() {
            root_hashes.insert(root_name.to_string(), [i as u8 + 1; 32]);
            root_signatures.insert(
                root_name.to_string(),
                RootSignature {
                    args: vec!["i64".to_string()],
                    results: vec!["i64".to_string()],
                    declared_effects: *declared,
                    derived_effects: *derived,
                    entry_caps: caps.clone(),
                },
            );
        }
        SignedPackageRecord {
            author: author.clone(),
            name: name.to_string(),
            seq,
            bundle_id,
            hash_version: HASH_FORMAT_VERSION,
            root_hashes,
            effects: EffectMask::PURE,
            entry_caps: Vec::new(),
            root_signatures,
            summary: String::new(),
            license: "MIT".to_string(),
            copyright: vec!["Copyright (c) 2026 Test".to_string()],
            bundle_file_blake3: None,
            signature: PkgSignature {
                alg_id: author.alg_id,
                sig: Vec::new(),
            },
            mirrors: Vec::new(),
        }
    }

    /// Without `bundle_file_blake3` a record keeps its pre-v0.33 bytes and imports any valid copy;
    /// with it, a co-signed copy (same `bundle_id`, other bytes) is refused.
    #[test]
    fn bundle_file_blake3_is_optional_and_enforced() {
        let dir = temp_dir("file-blake3");
        let (raw, bundle, author, seckey) = make_bundle(ALG_ED25519, true);
        let (other, other_sk) = make_author(ALG_ED25519);
        let (_, cosigned) =
            Bundle::sign_bundle_bytes(&raw, other.alg_id, &other.pubkey, &other_sk).unwrap();
        assert_eq!(cosigned.bundle_id, bundle.bundle_id);

        let rec = make_signed_record(&bundle, &author, &seckey, "pkg", 1);
        assert_eq!(rec.bundle_file_blake3, Some(*blake3::hash(&raw).as_bytes()));
        let mut old = rec.clone();
        old.bundle_file_blake3 = None;
        let old = sign_record_with(&old, &seckey).unwrap();
        let (with, without) = (
            canonical_record_bytes(&rec).unwrap(),
            canonical_record_bytes(&old).unwrap(),
        );
        assert_eq!(with.len(), without.len() + 51);
        assert!(with.starts_with(&without));
        // The older layout ends with the copyright list.
        let mut tail = Vec::new();
        push_u32(&mut tail, 1);
        push_str_lp(&mut tail, &old.copyright[0]);
        assert!(without.ends_with(&tail));
        assert!(!serde_json::to_string(&old).unwrap().contains("bundle_file"));

        let trust = [write_author_pub(&dir.join("author.bpub.json"), &author)];
        let import = |bundle: &Bundle, rec: &SignedPackageRecord, store: &str| {
            import_bundle_with_record(bundle, rec, &trust, &dir.join(store), None, false)
        };
        import(&bundle, &rec, "a").unwrap();
        import(&bundle, &old, "b").unwrap();
        import(&cosigned, &old, "c").unwrap();
        assert_eq!(
            import(&cosigned, &rec, "d").unwrap_err(),
            "bundle file BLAKE3 does not match the signed record"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_roundtrip_json_and_signature() {
        let (_raw, bundle, author, seckey) = make_bundle(ALG_ED25519, true);
        let rec = derive_record(
            &bundle,
            &author,
            "std/math",
            1,
            "pure add",
            "MIT",
            &["Copyright (c) 2026 Test".to_string()],
            &[],
            PkgSignature {
                alg_id: author.alg_id,
                sig: Vec::new(),
            },
        )
        .expect("derive");
        let signed = sign_record_with(&rec, &seckey).expect("sign");
        assert!(verify_record(&signed).expect("verify"));

        let json = serde_json::to_string_pretty(&signed).expect("json");
        let parsed: SignedPackageRecord = serde_json::from_str(&json).expect("parse");
        assert_eq!(parsed, signed);
    }

    #[test]
    fn record_rejects_uppercase_hex() {
        let (_raw, bundle, author, seckey) = make_bundle(ALG_ED25519, true);
        let rec = derive_record(
            &bundle,
            &author,
            "pkg",
            1,
            "",
            "MIT",
            &["Copyright (c) 2026 Test".to_string()],
            &[],
            PkgSignature {
                alg_id: author.alg_id,
                sig: Vec::new(),
            },
        )
        .expect("derive");
        let signed = sign_record_with(&rec, &seckey).expect("sign");
        let json = serde_json::to_string_pretty(&signed).expect("json");
        // Corrupt bundle_id to uppercase.
        let bad = json.replace(
            &hex32_lower(&signed.bundle_id),
            &hex32_lower(&signed.bundle_id).to_uppercase(),
        );
        assert!(serde_json::from_str::<SignedPackageRecord>(&bad).is_err());
    }

    #[test]
    fn record_rejects_fingerprint_mismatch() {
        let (_raw, bundle, author, seckey) = make_bundle(ALG_ED25519, true);
        let rec = derive_record(
            &bundle,
            &author,
            "pkg",
            1,
            "",
            "MIT",
            &["Copyright (c) 2026 Test".to_string()],
            &[],
            PkgSignature {
                alg_id: author.alg_id,
                sig: Vec::new(),
            },
        )
        .expect("derive");
        let signed = sign_record_with(&rec, &seckey).expect("sign");
        let mut raw = signed.to_raw();
        raw.author.pubkey_sha256 = "0".repeat(64);
        assert!(SignedPackageRecord::try_from_raw(raw).is_err());
    }

    #[test]
    fn record_rejects_seq_zero() {
        let (_raw, bundle, author, seckey) = make_bundle(ALG_ED25519, true);
        let rec = derive_record(
            &bundle,
            &author,
            "pkg",
            1,
            "",
            "MIT",
            &["Copyright (c) 2026 Test".to_string()],
            &[],
            PkgSignature {
                alg_id: author.alg_id,
                sig: Vec::new(),
            },
        )
        .expect("derive");
        let signed = sign_record_with(&rec, &seckey).expect("sign");
        let mut raw = signed.to_raw();
        raw.seq = 0;
        assert!(SignedPackageRecord::try_from_raw(raw).is_err());
    }

    #[test]
    fn cross_domain_replay_rejected() {
        let (_raw, bundle, author, seckey) = make_bundle(ALG_ED25519, true);
        let rec = derive_record(
            &bundle,
            &author,
            "pkg",
            1,
            "",
            "MIT",
            &["Copyright (c) 2026 Test".to_string()],
            &[],
            PkgSignature {
                alg_id: author.alg_id,
                sig: Vec::new(),
            },
        )
        .expect("derive");
        let signed = sign_record_with(&rec, &seckey).expect("sign");

        // Reuse the record signature as a snapshot signature (wrong domain).
        let digest = signed.record_digest_for_test();
        let mut head = CatalogHead {
            seq: 1,
            prev_snapshot: None,
            records_digest: digest,
            record_count: 1,
            snapshot_hash: [0u8; 32],
            signer: author.clone(),
            signature: signed.signature.clone(),
        };
        head.snapshot_hash = snapshot_hash(&head).expect("snapshot hash");
        let snap = CatalogSnapshot {
            head: head.clone(),
            records: vec![signed.clone()],
        };
        // Signature was produced over PKG_RECORD_CTX, so snapshot verification must fail.
        assert!(snap.verify_self().is_err());
    }

    #[test]
    fn snapshot_digest_and_hash_roundtrip() {
        let (_raw, bundle, author, seckey) = make_bundle(ALG_ML_DSA_87, true);
        let rec = derive_record(
            &bundle,
            &author,
            "pkg",
            1,
            "",
            "MIT",
            &["Copyright (c) 2026 Test".to_string()],
            &[],
            PkgSignature {
                alg_id: author.alg_id,
                sig: Vec::new(),
            },
        )
        .expect("derive");
        let signed = sign_record_with(&rec, &seckey).expect("sign");
        let digest = records_digest(std::slice::from_ref(&signed)).expect("digest");
        let mut head = CatalogHead {
            seq: 1,
            prev_snapshot: None,
            records_digest: digest,
            record_count: 1,
            snapshot_hash: [0u8; 32],
            signer: author.clone(),
            signature: PkgSignature {
                alg_id: author.alg_id,
                sig: Vec::new(),
            },
        };
        head.snapshot_hash = snapshot_hash(&head).expect("snapshot hash");
        let head = sign_head_with(&head, &seckey).expect("sign head");
        let snap = CatalogSnapshot {
            head,
            records: vec![signed],
        };
        assert!(snap.verify_self().is_ok());
    }

    #[test]
    fn package_name_validation() {
        assert!(validate_package_name("std/math").is_ok());
        assert!(validate_package_name("").is_err());
        assert!(validate_package_name("a b").is_err());
        assert!(validate_package_name("a//b").is_err());
        assert!(validate_package_name("/a").is_err());
        assert!(validate_package_name("a/..").is_err());
    }

    #[test]
    fn effect_names_roundtrip() {
        let mask = EffectMask::IO.union(EffectMask::KV);
        let names = format_effect_names(mask);
        assert_eq!(effect_names_to_mask(&names).unwrap(), mask);
        assert!(effect_names_to_mask(&["io".to_string(), "io".to_string()]).is_err());
        assert!(effect_names_to_mask(&["bogus".to_string()]).is_err());
    }

    #[test]
    fn keypair_files_have_matching_fingerprint() {
        let dir = std::env::temp_dir().join(format!("binaric-pkg-keygen-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let prefix = dir.join("author");
        let (_sk, pk) = write_keypair_files(&prefix, ALG_ED25519).unwrap();
        let trusted = pk.to_trusted().unwrap();
        let fp = encode_hex_bytes(&sha256_digest(&trusted.pubkey));
        assert_eq!(pk.pubkey_sha256, fp);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // §9 checklist #1: export → import → invoke by hash → namespace-on-conflict → second
    // collision refused.
    #[test]
    fn import_namespace_on_conflict_and_invoke_by_hash() {
        let dir = temp_dir("ns");
        let store = Store::open(&dir).unwrap();

        let (_r1, bundle1, _a1, _s1) =
            make_bundle_from_program(ALG_ED25519, false, "add", &pure_arith_program(PrimOp::Add));
        let (_r2, bundle2, _a2, _s2) =
            make_bundle_from_program(ALG_ED25519, false, "add", &pure_arith_program(PrimOp::Sub));
        let (_r3, bundle3, _a3, _s3) =
            make_bundle_from_program(ALG_ED25519, false, "add", &pure_arith_program(PrimOp::Mul));

        let root1 = bundle1.roots[0].hash;
        let report1 = bundle1.import_into_store(&store, None).unwrap();
        assert_eq!(report1.roots_mapped["add"], root1);

        // Caller invokes the imported root by its 64-hex hash and by its bound name.
        assert_eq!(store.resolve_name(&root1.to_hex()).unwrap(), root1);
        assert_eq!(store.resolve_name("add").unwrap(), root1);

        // Second distinct "add" root collides → namespaced under "<root0>/<name>".
        let root2 = bundle2.roots[0].hash;
        let report2 = bundle2.import_into_store(&store, None).unwrap();
        assert_eq!(
            report2.namespaced,
            vec![("add".to_string(), "add/add".to_string())]
        );
        assert_eq!(store.resolve_name("add/add").unwrap(), root2);

        // Third distinct "add" root collides with both "add" and "add/add" → refused.
        let err = bundle3.import_into_store(&store, None).unwrap_err();
        assert!(err.to_string().contains("import conflict"), "{err}");
        assert!(err.to_string().contains("add/add"), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    // §9 checklist #2: bundle_id / root_hashes mismatch refused before import.
    #[test]
    fn mismatched_bundle_id_and_root_hashes_refused() {
        let dir = temp_dir("mismatch");
        let (_ra, bundle_a, author, seckey) = make_bundle(ALG_ED25519, true);
        let (_rb, bundle_b, _, _) =
            make_bundle_from_program(ALG_ED25519, true, "add", &pure_arith_program(PrimOp::Sub));
        let rec_a = make_signed_record(&bundle_a, &author, &seckey, "pkg", 1);

        // bundle_id mismatch: record A applied to a different bundle.
        let err = import_bundle_with_record(&bundle_b, &rec_a, &[], &dir, None, false).unwrap_err();
        assert!(err.contains("bundle_id does not match"), "{err}");

        // root_hashes mismatch: tamper + re-sign so the author signature stays valid.
        let mut tampered = rec_a.clone();
        tampered.root_hashes.insert("add".to_string(), [0x99; 32]);
        let tampered = sign_record_with(&tampered, &seckey).unwrap();
        let err =
            import_bundle_with_record(&bundle_a, &tampered, &[], &dir, None, false).unwrap_err();
        assert!(err.contains("bundle root hashes do not match"), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    // §9 checklist #5: search/get rejects untrusted catalog key, bad snapshot signature, wrong
    // records_digest, duplicate (author,name,seq), prev_snapshot mismatch, untrusted author key.
    #[test]
    fn search_rejects_untrusted_catalog_and_bad_snapshot() {
        let dir = temp_dir("search-neg");
        let (_raw, bundle, author, seckey) = make_bundle(ALG_ED25519, true);
        let rec = make_signed_record(&bundle, &author, &seckey, "pkg", 1);
        let (catalog_author, catalog_seckey) = make_author(ALG_ED25519);
        let bid_hex = hex32_lower(&bundle.bundle_id);
        let head = write_catalog(
            &dir,
            &catalog_author,
            &catalog_seckey,
            1,
            None,
            &[rec],
            &[(bid_hex.as_str(), &_raw[..])],
        );
        let idx = dir.to_str().unwrap().to_string();
        let empty_heads = || HeadsState {
            format: PKG_HEADS_FORMAT.to_string(),
            ..Default::default()
        };
        let empty_mirrors = || MirrorsState {
            format: PKG_MIRRORS_FORMAT.to_string(),
            ..Default::default()
        };

        // Untrusted catalog key → no matches (not an error).
        let mut heads = empty_heads();
        let mut mirrors = empty_mirrors();
        let got = search_records(
            std::slice::from_ref(&idx),
            &[],
            &mut heads,
            &mut mirrors,
            None,
            |_| true,
        )
        .unwrap();
        assert!(got.is_empty());

        // Bad snapshot signature (corrupt the snapshot file's head signature) → index faulted,
        // no records, no hard error.
        let snap_path = dir.join(format!("catalog/{}.json", hex32_lower(&head.snapshot_hash)));
        let mut snap: CatalogSnapshot =
            serde_json::from_slice(&std::fs::read(&snap_path).unwrap()).unwrap();
        snap.head.signature.sig[0] ^= 0xFF;
        std::fs::write(&snap_path, serde_json::to_string_pretty(&snap).unwrap()).unwrap();
        let mut heads = empty_heads();
        let mut mirrors = empty_mirrors();
        let got = search_records(
            std::slice::from_ref(&idx),
            &[trusted(&catalog_author)],
            &mut heads,
            &mut mirrors,
            None,
            |_| true,
        )
        .unwrap();
        assert!(got.is_empty());
        assert_eq!(mirrors.mirrors[&idx].bad_bytes, 1);
        assert!(mirrors.mirrors[&idx]
            .last_error
            .as_ref()
            .unwrap()
            .contains("bad snapshot"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_verify_rejects_bad_digest_duplicate_and_prev_mismatch() {
        let (catalog_author, catalog_seckey) = make_author(ALG_ED25519);
        let (author, author_seckey) = make_author(ALG_ED25519);

        // A properly signed record + head (the "good" baseline).
        let rec = make_record_direct(
            &author,
            "pkg",
            1,
            [0x11; 32],
            &[("add", EffectMask::PURE, EffectMask::PURE, vec![])],
        );
        let rec = sign_record_with(&rec, &author_seckey).unwrap();
        let mut head = CatalogHead {
            seq: 1,
            prev_snapshot: None,
            records_digest: records_digest(std::slice::from_ref(&rec)).unwrap(),
            record_count: 1,
            snapshot_hash: [0u8; 32],
            signer: catalog_author.clone(),
            signature: PkgSignature {
                alg_id: catalog_author.alg_id,
                sig: Vec::new(),
            },
        };
        head.snapshot_hash = snapshot_hash(&head).unwrap();
        let head = sign_head_with(&head, &catalog_seckey).unwrap();
        let good = CatalogSnapshot {
            head: head.clone(),
            records: vec![rec.clone()],
        };
        assert!(good.verify_self().is_ok());

        // Wrong records_digest: the digest check fires before the (now-stale) signature.
        let mut bad = good.clone();
        bad.head.records_digest = [0xAA; 32];
        assert!(bad
            .verify_self()
            .unwrap_err()
            .to_string()
            .contains("records_digest"));

        // Duplicate (author, name, seq) inside one snapshot.
        let rec2 = make_record_direct(
            &author,
            "pkg",
            1,
            [0x22; 32],
            &[("add", EffectMask::PURE, EffectMask::PURE, vec![])],
        );
        let rec2 = sign_record_with(&rec2, &author_seckey).unwrap();
        let dup = CatalogSnapshot {
            head: head.clone(),
            records: vec![rec.clone(), rec2],
        };
        assert!(dup
            .verify_self()
            .unwrap_err()
            .to_string()
            .contains("duplicate"));

        // prev_snapshot mismatch: seq == 1 must have prev_snapshot == None.
        let mut bad_head = head.clone();
        bad_head.prev_snapshot = Some([0xAB; 32]);
        let json = serde_json::to_string(&bad_head).unwrap();
        assert!(serde_json::from_str::<CatalogHead>(&json).is_err());
    }

    #[test]
    fn import_refuses_untrusted_author() {
        let dir = temp_dir("untrusted-author");
        let (_raw, bundle, author, seckey) = make_bundle(ALG_ED25519, true);
        let rec = make_signed_record(&bundle, &author, &seckey, "pkg", 1);
        let err = import_bundle_with_record(&bundle, &rec, &[], &dir, None, false).unwrap_err();
        assert!(err.contains("is not trusted"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // §9 checklist #6: mirror fan-out counts missing / bad_bytes / verified and fails over.
    #[test]
    fn cmd_get_mirror_fanout_counts_missing_bad_and_verified() {
        let dir = temp_dir("get-fanout");
        let store_dir = dir.join("store");
        let catalog_dir = dir.join("catalog");
        let down_dir = dir.join("down");
        let bad_dir = dir.join("bad");
        let valid_dir = dir.join("valid");

        let (catalog_author, catalog_seckey) = make_author(ALG_ED25519);
        let (raw, bundle, author, seckey) = make_bundle(ALG_ED25519, true);
        let rec = make_signed_record(&bundle, &author, &seckey, "pkg", 1);
        let bid_hex = hex32_lower(&bundle.bundle_id);
        write_catalog(
            &catalog_dir,
            &catalog_author,
            &catalog_seckey,
            1,
            None,
            &[rec],
            &[(bid_hex.as_str(), &raw[..])],
        );

        // down: no bundle; bad: garbage bytes; valid: correct bytes.
        std::fs::create_dir_all(bad_dir.join("bundles")).unwrap();
        std::fs::write(bad_dir.join(format!("bundles/{bid_hex}.bnr")), b"garbage").unwrap();
        std::fs::create_dir_all(valid_dir.join("bundles")).unwrap();
        std::fs::write(valid_dir.join(format!("bundles/{bid_hex}.bnr")), &raw).unwrap();

        let cat_pub = write_author_pub(&dir.join("cat.bpub.json"), &catalog_author);
        let author_pub = write_author_pub(&dir.join("author.bpub.json"), &author);
        let down_s = down_dir.to_str().unwrap().to_string();
        let bad_s = bad_dir.to_str().unwrap().to_string();
        let valid_s = valid_dir.to_str().unwrap().to_string();

        let args = vec![
            "--id".to_string(),
            bid_hex.clone(),
            "--index".to_string(),
            catalog_dir.to_str().unwrap().to_string(),
            "--mirror".to_string(),
            down_s.clone(),
            "--mirror".to_string(),
            bad_s.clone(),
            "--mirror".to_string(),
            valid_s.clone(),
            "--catalog-trust".to_string(),
            cat_pub.to_str().unwrap().to_string(),
            "--trust".to_string(),
            author_pub.to_str().unwrap().to_string(),
            "--store".to_string(),
            store_dir.to_str().unwrap().to_string(),
        ];
        cmd_get(&args).unwrap();

        let store = Store::open(&store_dir).unwrap();
        let mirrors = load_mirrors(&store).unwrap();
        assert_eq!(mirrors.mirrors[&down_s].missing, 1);
        assert_eq!(mirrors.mirrors[&bad_s].bad_bytes, 1);
        assert_eq!(mirrors.mirrors[&valid_s].verified, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    // §9 checklist #7: signer-fault distinction — valid bytes, lying record → refuse import,
    // count signer_mismatch, and do NOT count bad_bytes.
    #[test]
    fn cmd_get_signer_fault_does_not_count_bad_bytes() {
        let dir = temp_dir("get-signer-fault");
        let store_dir = dir.join("store");
        let catalog_dir = dir.join("catalog");
        let mirror_dir = dir.join("mirror");

        let (catalog_author, catalog_seckey) = make_author(ALG_ED25519);
        let (raw, bundle, author, seckey) = make_bundle(ALG_ED25519, true);
        let mut rec = make_signed_record(&bundle, &author, &seckey, "pkg", 1);
        // The record now claims derived_effects=IO while the bundle is actually PURE; re-sign so
        // the catalog accepts the (lying) record.
        rec.root_signatures.get_mut("add").unwrap().derived_effects = EffectMask::IO;
        let rec = sign_record_with(&rec, &seckey).unwrap();

        let bid_hex = hex32_lower(&bundle.bundle_id);
        write_catalog(
            &catalog_dir,
            &catalog_author,
            &catalog_seckey,
            1,
            None,
            &[rec],
            &[(bid_hex.as_str(), &raw[..])],
        );
        // Mirror serves the correct, valid bundle bytes.
        std::fs::create_dir_all(mirror_dir.join("bundles")).unwrap();
        std::fs::write(mirror_dir.join(format!("bundles/{bid_hex}.bnr")), &raw).unwrap();

        let cat_pub = write_author_pub(&dir.join("cat.bpub.json"), &catalog_author);
        let author_pub = write_author_pub(&dir.join("author.bpub.json"), &author);
        let mirror_s = mirror_dir.to_str().unwrap().to_string();

        let args = vec![
            "--id".to_string(),
            bid_hex.clone(),
            "--index".to_string(),
            catalog_dir.to_str().unwrap().to_string(),
            "--mirror".to_string(),
            mirror_s.clone(),
            "--catalog-trust".to_string(),
            cat_pub.to_str().unwrap().to_string(),
            "--trust".to_string(),
            author_pub.to_str().unwrap().to_string(),
            "--store".to_string(),
            store_dir.to_str().unwrap().to_string(),
        ];
        let err = cmd_get(&args).unwrap_err();
        assert!(err.contains("record signer fault"), "{err}");

        let store = Store::open(&store_dir).unwrap();
        let mirrors = load_mirrors(&store).unwrap();
        let m = &mirrors.mirrors[&mirror_s];
        assert_eq!(m.signer_mismatch, 1);
        assert_eq!(m.bad_bytes, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    // §9 checklist #8: no union hiding — widening a single surviving root is refused even though
    // the bundle-wide union stays unchanged.
    #[test]
    fn check_update_refuses_union_hiding() {
        let (author, _seckey) = make_author(ALG_ED25519);
        let heads = HeadsState {
            format: PKG_HEADS_FORMAT.to_string(),
            ..Default::default()
        };
        let author_trust = [trusted(&author)];

        let v1 = make_record_direct(
            &author,
            "pkg",
            1,
            [0x11; 32],
            &[
                ("pure_sort", EffectMask::PURE, EffectMask::PURE, vec![]),
                ("debug_dump", EffectMask::IO, EffectMask::IO, vec![]),
            ],
        );

        // Case A: declared_effects widens on pure_sort (bundle-wide union still IO via debug_dump).
        let v2 = make_record_direct(
            &author,
            "pkg",
            2,
            [0x22; 32],
            &[
                ("pure_sort", EffectMask::IO, EffectMask::PURE, vec![]),
                ("debug_dump", EffectMask::IO, EffectMask::IO, vec![]),
            ],
        );
        let err = check_package_update(&v1, &v2, &heads, &author_trust, None, None).unwrap_err();
        assert!(err.contains("pure_sort (declared)"), "{err}");
        assert!(err.contains("widened"), "{err}");

        // Case B: derived_effects-only widening on pure_sort.
        let v3 = make_record_direct(
            &author,
            "pkg",
            2,
            [0x33; 32],
            &[
                ("pure_sort", EffectMask::PURE, EffectMask::IO, vec![]),
                ("debug_dump", EffectMask::IO, EffectMask::IO, vec![]),
            ],
        );
        let err = check_package_update(&v1, &v3, &heads, &author_trust, None, None).unwrap_err();
        assert!(err.contains("pure_sort (derived)"), "{err}");
    }

    // §9 checklist #9: widened entry_caps multiset and DevicePolicy violation both refuse apply.
    #[test]
    fn check_update_refuses_caps_widening_and_policy_violation() {
        let (author, _seckey) = make_author(ALG_ED25519);
        let heads = HeadsState {
            format: PKG_HEADS_FORMAT.to_string(),
            ..Default::default()
        };
        let author_trust = [trusted(&author)];

        // entry_caps multiset: ["stdout"] -> ["stdout", "stdout"].
        let v1 = make_record_direct(
            &author,
            "pkg",
            1,
            [0x11; 32],
            &[(
                "add",
                EffectMask::PURE,
                EffectMask::PURE,
                vec!["stdout".to_string()],
            )],
        );
        let v2 = make_record_direct(
            &author,
            "pkg",
            2,
            [0x22; 32],
            &[(
                "add",
                EffectMask::PURE,
                EffectMask::PURE,
                vec!["stdout".to_string(), "stdout".to_string()],
            )],
        );
        let err = check_package_update(&v1, &v2, &heads, &author_trust, None, None).unwrap_err();
        assert!(err.contains("entry capability multiset widened"), "{err}");

        // DevicePolicy violation: policy allows PURE only, candidate bundle is IO.
        let (_raw, io_bundle, _io_author, _io_seckey) =
            make_bundle_from_program(ALG_ED25519, true, "io", &io_program());
        let policy = crate::device::DevicePolicy {
            device: "test".to_string(),
            allow_effects: EffectMask::PURE,
            caps: BTreeSet::new(),
            pins: BTreeSet::new(),
            require_signed: false,
            trust: vec![],
            board: None,
            target: None,
        };
        // v3 swaps "add" for "io" (no surviving root), so the widening gate passes; the device
        // policy then rejects the candidate bundle.
        let v3 = make_record_direct(
            &author,
            "pkg",
            2,
            [0x33; 32],
            &[("io", EffectMask::IO, EffectMask::IO, vec![])],
        );
        let err = check_package_update(
            &v1,
            &v3,
            &heads,
            &author_trust,
            Some(&io_bundle),
            Some(&policy),
        )
        .unwrap_err();
        assert!(err.contains("device policy"), "{err}");
    }

    // §9 checklist #10: stale head records stale_head and never rolls back.
    #[test]
    fn ingest_stale_head_records_stale_and_never_rolls_back() {
        let (catalog_author, catalog_seckey) = make_author(ALG_ED25519);
        let (_raw, bundle, author, seckey) = make_bundle(ALG_ED25519, true);
        let rec = make_signed_record(&bundle, &author, &seckey, "pkg", 1);

        let head5 = make_signed_head(
            &catalog_author,
            &catalog_seckey,
            5,
            Some([0x01; 32]),
            std::slice::from_ref(&rec),
        );
        let snap5 = CatalogSnapshot {
            head: head5.clone(),
            records: vec![rec.clone()],
        };
        let head4 = make_signed_head(
            &catalog_author,
            &catalog_seckey,
            4,
            Some([0x02; 32]),
            std::slice::from_ref(&rec),
        );
        let snap4 = CatalogSnapshot {
            head: head4.clone(),
            records: vec![rec],
        };

        let mut heads = HeadsState {
            format: PKG_HEADS_FORMAT.to_string(),
            ..Default::default()
        };
        let mut mirrors = MirrorsState {
            format: PKG_MIRRORS_FORMAT.to_string(),
            ..Default::default()
        };
        let idx = "file:///catalog".to_string();

        ingest_catalog_snapshot(&mut heads, &mut mirrors, &idx, &head5, &snap5).unwrap();
        ingest_catalog_snapshot(&mut heads, &mut mirrors, &idx, &head4, &snap4).unwrap();

        let signer_fp = catalog_author.pubkey_sha256();
        assert_eq!(heads.catalog_heads[&signer_fp].len(), 1);
        assert_eq!(heads.catalog_heads[&signer_fp][0].seq, 5);
        assert_eq!(mirrors.mirrors[&idx].stale_head, 1);
    }

    // §9 checklist #11: conflicting heads (same seq, different snapshot_hash) retain BOTH and
    // record cross-head equivocation.
    #[test]
    fn ingest_conflicting_heads_retains_both_and_records_equivocation() {
        let (catalog_author, catalog_seckey) = make_author(ALG_ED25519);
        let (author, seckey) = make_author(ALG_ED25519);
        let (_ra, bundle_a, _, _) =
            make_bundle_from_program(ALG_ED25519, true, "add", &pure_arith_program(PrimOp::Add));
        let (_rb, bundle_b, _, _) =
            make_bundle_from_program(ALG_ED25519, true, "add", &pure_arith_program(PrimOp::Sub));
        let rec_a = make_signed_record(&bundle_a, &author, &seckey, "pkg", 1);
        let rec_b = make_signed_record(&bundle_b, &author, &seckey, "pkg", 1);

        let head1 = make_signed_head(
            &catalog_author,
            &catalog_seckey,
            1,
            None,
            std::slice::from_ref(&rec_a),
        );
        let snap1 = CatalogSnapshot {
            head: head1.clone(),
            records: vec![rec_a],
        };
        let head2 = make_signed_head(
            &catalog_author,
            &catalog_seckey,
            1,
            None,
            std::slice::from_ref(&rec_b),
        );
        let snap2 = CatalogSnapshot {
            head: head2.clone(),
            records: vec![rec_b],
        };

        let mut heads = HeadsState {
            format: PKG_HEADS_FORMAT.to_string(),
            ..Default::default()
        };
        let mut mirrors = MirrorsState {
            format: PKG_MIRRORS_FORMAT.to_string(),
            ..Default::default()
        };
        let idx = "file:///catalog".to_string();

        ingest_catalog_snapshot(&mut heads, &mut mirrors, &idx, &head1, &snap1).unwrap();
        ingest_catalog_snapshot(&mut heads, &mut mirrors, &idx, &head2, &snap2).unwrap();

        let signer_fp = catalog_author.pubkey_sha256();
        assert_eq!(heads.catalog_heads[&signer_fp].len(), 2);
        assert_eq!(heads.equivocations.len(), 1);
        let eq = &heads.equivocations[0];
        assert_eq!(eq.author_fingerprint, author.pubkey_sha256());
        assert_eq!(eq.package_name, "pkg");
        assert_eq!(eq.seq, 1);
        assert_eq!(eq.candidates.len(), 2);
        // Each candidate carries its own head's snapshot hash (not the newer one for both).
        let hashes: std::collections::BTreeSet<&str> = eq
            .candidates
            .iter()
            .map(|c| c.snapshot_hash.as_str())
            .collect();
        assert_eq!(hashes.len(), 2, "{eq:?}");
        assert!(hashes.contains(hex32_lower(&head1.snapshot_hash).as_str()));
        assert!(hashes.contains(hex32_lower(&head2.snapshot_hash).as_str()));
    }

    #[test]
    fn ingest_broken_prev_snapshot_chain_is_faulted_but_retained() {
        let (catalog_author, catalog_seckey) = make_author(ALG_ED25519);
        let (author, seckey) = make_author(ALG_ED25519);
        let (_r, bundle, _, _) =
            make_bundle_from_program(ALG_ED25519, true, "add", &pure_arith_program(PrimOp::Add));
        let rec = make_signed_record(&bundle, &author, &seckey, "pkg", 1);
        let head1 = make_signed_head(
            &catalog_author,
            &catalog_seckey,
            1,
            None,
            std::slice::from_ref(&rec),
        );
        let snap1 = CatalogSnapshot {
            head: head1.clone(),
            records: vec![rec.clone()],
        };
        let good2 = make_signed_head(
            &catalog_author,
            &catalog_seckey,
            2,
            Some(head1.snapshot_hash),
            std::slice::from_ref(&rec),
        );
        let bad3 = make_signed_head(
            &catalog_author,
            &catalog_seckey,
            3,
            Some([0x77; 32]),
            std::slice::from_ref(&rec),
        );
        let mut heads = HeadsState {
            format: PKG_HEADS_FORMAT.to_string(),
            ..Default::default()
        };
        let mut mirrors = MirrorsState {
            format: PKG_MIRRORS_FORMAT.to_string(),
            ..Default::default()
        };
        let idx = "file:///catalog".to_string();
        ingest_catalog_snapshot(&mut heads, &mut mirrors, &idx, &head1, &snap1).unwrap();
        let s2 = CatalogSnapshot {
            head: good2.clone(),
            records: vec![rec.clone()],
        };
        ingest_catalog_snapshot(&mut heads, &mut mirrors, &idx, &good2, &s2).unwrap();
        assert_eq!(mirrors.mirrors[&idx].fork_detected, 0);
        let s3 = CatalogSnapshot {
            head: bad3.clone(),
            records: vec![rec],
        };
        ingest_catalog_snapshot(&mut heads, &mut mirrors, &idx, &bad3, &s3).unwrap();
        assert_eq!(mirrors.mirrors[&idx].fork_detected, 1);
        assert_eq!(
            heads.catalog_heads[&catalog_author.pubkey_sha256()].len(),
            3
        );
    }

    #[test]
    fn ingest_linear_sequence_gap_is_not_a_fork() {
        let (catalog_author, catalog_seckey) = make_author(ALG_ED25519);
        let (author, seckey) = make_author(ALG_ED25519);
        let (_r, bundle, _, _) =
            make_bundle_from_program(ALG_ED25519, true, "add", &pure_arith_program(PrimOp::Add));
        let rec = make_signed_record(&bundle, &author, &seckey, "pkg", 1);
        let head1 = make_signed_head(
            &catalog_author,
            &catalog_seckey,
            1,
            None,
            std::slice::from_ref(&rec),
        );
        let snap1 = CatalogSnapshot {
            head: head1.clone(),
            records: vec![rec.clone()],
        };
        // A client that skipped intermediates (seq 2..=4) sees seq 5 whose prev_snapshot names an
        // unknown (unretained) head. That is a linear gap, not a fork.
        let head5 = make_signed_head(
            &catalog_author,
            &catalog_seckey,
            5,
            Some([0x44; 32]),
            std::slice::from_ref(&rec),
        );
        let mut heads = HeadsState {
            format: PKG_HEADS_FORMAT.to_string(),
            ..Default::default()
        };
        let mut mirrors = MirrorsState {
            format: PKG_MIRRORS_FORMAT.to_string(),
            ..Default::default()
        };
        let idx = "file:///catalog".to_string();
        ingest_catalog_snapshot(&mut heads, &mut mirrors, &idx, &head1, &snap1).unwrap();
        let s5 = CatalogSnapshot {
            head: head5.clone(),
            records: vec![rec],
        };
        ingest_catalog_snapshot(&mut heads, &mut mirrors, &idx, &head5, &s5).unwrap();
        assert_eq!(mirrors.mirrors[&idx].fork_detected, 0);
        assert_eq!(
            heads.catalog_heads[&catalog_author.pubkey_sha256()].len(),
            2
        );
    }

    #[test]
    fn load_config_resolves_relative_paths_against_config_dir() {
        let dir = temp_dir("cfg_rel");
        let cfg = dir.join("sub").join("pkg-config.json");
        // On Windows a path without a drive is not absolute.
        let abs = if cfg!(windows) {
            "C:/abs/a.json"
        } else {
            "/abs/a.json"
        };
        std::fs::create_dir_all(cfg.parent().unwrap()).unwrap();
        std::fs::write(
            &cfg,
            format!(
                r#"{{"format":"{PKG_CONFIG_FORMAT}","catalog_trust":["k/cat.json","{abs}"],"author_trust":["b.json"]}}"#
            ),
        )
        .unwrap();
        let c = load_config(&cfg).unwrap();
        assert_eq!(
            c.catalog_trust,
            vec![
                dir.join("sub")
                    .join("k/cat.json")
                    .to_string_lossy()
                    .into_owned(),
                abs.to_string()
            ]
        );
        assert_eq!(
            c.author_trust,
            vec![dir
                .join("sub")
                .join("b.json")
                .to_string_lossy()
                .into_owned()]
        );
    }

    #[test]
    fn cmd_search_rejects_unknown_effect_and_pure_combo() {
        let dir = temp_dir("search_eff");
        let store = dir.join("s");
        let args = |e: &[&str]| -> Vec<String> {
            let mut v = vec!["--store".to_string(), store.to_string_lossy().into_owned()];
            for x in e {
                v.push("--effect".into());
                v.push((*x).into());
            }
            v
        };
        let err = cmd_search(&args(&["bogus"])).unwrap_err();
        assert!(err.contains("bogus"), "{err}");
        let err = cmd_search(&args(&["pure", "io"])).unwrap_err();
        assert!(err.contains("pure"), "{err}");
    }

    // §9 checklist #12: monotonic accepted_seq refuses rollback below the high-water mark.
    #[test]
    fn check_update_refuses_accepted_seq_rollback() {
        let (author, _seckey) = make_author(ALG_ED25519);
        let author_trust = [trusted(&author)];
        let mut heads = HeadsState {
            format: PKG_HEADS_FORMAT.to_string(),
            ..Default::default()
        };
        heads
            .accepted_seq
            .insert(format!("{}/pkg", author.pubkey_sha256()), 5);

        let old = make_record_direct(
            &author,
            "pkg",
            1,
            [0x11; 32],
            &[("add", EffectMask::PURE, EffectMask::PURE, vec![])],
        );
        // Candidate seq 3 is below the accepted high-water mark of 5.
        let new = make_record_direct(
            &author,
            "pkg",
            3,
            [0x22; 32],
            &[("add", EffectMask::PURE, EffectMask::PURE, vec![])],
        );
        let err = check_package_update(&old, &new, &heads, &author_trust, None, None).unwrap_err();
        assert!(err.contains("must exceed accepted seq 5"), "{err}");
    }

    fn empty_state() -> (HeadsState, MirrorsState) {
        (
            HeadsState {
                format: PKG_HEADS_FORMAT.to_string(),
                ..Default::default()
            },
            MirrorsState {
                format: PKG_MIRRORS_FORMAT.to_string(),
                ..Default::default()
            },
        )
    }

    // Bug 1b: trusted head.json + attacker-signed (self-consistent) snapshot.json is rejected.
    #[test]
    fn search_rejects_attacker_snapshot_under_trusted_head() {
        let good = temp_dir("srch-good");
        let evil = temp_dir("srch-evil");
        let (_raw, bundle, author, seckey) = make_bundle(ALG_ED25519, true);
        let rec = make_signed_record(&bundle, &author, &seckey, "pkg", 1);
        let (cat, cat_sk) = make_author(ALG_ED25519);
        let (atk, atk_sk) = make_author(ALG_ED25519);
        let good_head = write_catalog(
            &good,
            &cat,
            &cat_sk,
            1,
            None,
            std::slice::from_ref(&rec),
            &[],
        );
        let evil_head = write_catalog(&evil, &atk, &atk_sk, 1, None, &[rec], &[]);
        // Mirror serves the real trusted head but the attacker's snapshot at that filename.
        let evil_snap = std::fs::read(evil.join(format!(
            "catalog/{}.json",
            hex32_lower(&evil_head.snapshot_hash)
        )))
        .unwrap();
        std::fs::write(
            good.join(format!(
                "catalog/{}.json",
                hex32_lower(&good_head.snapshot_hash)
            )),
            evil_snap,
        )
        .unwrap();
        let idx = good.to_str().unwrap().to_string();
        let (mut heads, mut mirrors) = empty_state();
        let got = search_records(
            std::slice::from_ref(&idx),
            &[trusted(&cat)],
            &mut heads,
            &mut mirrors,
            None,
            |_| true,
        )
        .unwrap();
        assert!(got.is_empty());
        assert!(heads.catalog_heads.is_empty());
        assert_eq!(mirrors.mirrors[&idx].bad_bytes, 1);
        let _ = std::fs::remove_dir_all(&good);
        let _ = std::fs::remove_dir_all(&evil);
    }

    // Bug 1a: head whose snapshot_hash does not match its fields is rejected.
    #[test]
    fn search_rejects_head_with_bad_self_hash() {
        let dir = temp_dir("srch-selfhash");
        let (_raw, bundle, author, seckey) = make_bundle(ALG_ED25519, true);
        let rec = make_signed_record(&bundle, &author, &seckey, "pkg", 1);
        let (cat, cat_sk) = make_author(ALG_ED25519);
        let head = write_catalog(&dir, &cat, &cat_sk, 1, None, &[rec], &[]);
        // Tamper with record_count, leaving the (validly signed) snapshot_hash untouched.
        let mut bad = head.clone();
        bad.record_count += 1;
        assert!(verify_trusted_head(&head, &[trusted(&cat)]).is_ok());
        assert!(verify_trusted_head(&bad, &[trusted(&cat)]).is_err());
        std::fs::write(
            dir.join("catalog/head.json"),
            serde_json::to_string(&bad).unwrap(),
        )
        .unwrap();
        let idx = dir.to_str().unwrap().to_string();
        let (mut heads, mut mirrors) = empty_state();
        let got = search_records(
            std::slice::from_ref(&idx),
            &[trusted(&cat)],
            &mut heads,
            &mut mirrors,
            None,
            |_| true,
        )
        .unwrap();
        assert!(got.is_empty());
        assert_eq!(mirrors.mirrors[&idx].bad_bytes, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Bug 1c: stale heads contribute no records; a broken index does not abort the search.
    #[test]
    fn search_stale_head_yields_nothing_and_broken_index_falls_back() {
        let ok = temp_dir("srch-ok");
        let stale = temp_dir("srch-stale");
        let broken = temp_dir("srch-broken");
        let (_raw, bundle, author, seckey) = make_bundle(ALG_ED25519, true);
        let rec = make_signed_record(&bundle, &author, &seckey, "pkg", 1);
        let (cat, cat_sk) = make_author(ALG_ED25519);
        let h1 = write_catalog(
            &stale,
            &cat,
            &cat_sk,
            1,
            None,
            std::slice::from_ref(&rec),
            &[],
        );
        let h2 = write_catalog(&ok, &cat, &cat_sk, 2, Some(h1.snapshot_hash), &[rec], &[]);
        std::fs::create_dir_all(broken.join("catalog")).unwrap();
        std::fs::write(broken.join("catalog/head.json"), b"not json").unwrap();
        let (ok_i, stale_i, broken_i) = (
            ok.to_str().unwrap().to_string(),
            stale.to_str().unwrap().to_string(),
            broken.to_str().unwrap().to_string(),
        );
        let (mut heads, mut mirrors) = empty_state();
        let got = search_records(
            &[broken_i.clone(), ok_i.clone(), stale_i.clone()],
            &[trusted(&cat)],
            &mut heads,
            &mut mirrors,
            None,
            |_| true,
        )
        .unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].mirror_url, ok_i);
        assert_eq!(got[0].snapshot_hash, Some(h2.snapshot_hash));
        assert_eq!(mirrors.mirrors[&broken_i].bad_bytes, 1);
        assert_eq!(mirrors.mirrors[&stale_i].stale_head, 1);
        assert_eq!(heads.catalog_heads[&cat.pubkey_sha256()].len(), 1);
        let _ = std::fs::remove_dir_all(&ok);
        let _ = std::fs::remove_dir_all(&stale);
        let _ = std::fs::remove_dir_all(&broken);
    }

    // Bug 2: bundle must be signed by record.author, not merely by any trusted key.
    #[test]
    fn import_requires_bundle_signed_by_record_author() {
        let dir = temp_dir("author-confusion");
        let (_ra, bundle_a, alice, alice_sk) = make_bundle(ALG_ED25519, true);
        let (_rb, bundle_b, bob, bob_sk) = make_bundle(ALG_ED25519, true);
        // Same content => same bundle_id; difference is only who signed the bundle bytes.
        assert_eq!(bundle_a.bundle_id, bundle_b.bundle_id);
        let ta = write_author_pub(&dir.join("alice.bpub.json"), &alice);
        let tb = write_author_pub(&dir.join("bob.bpub.json"), &bob);
        let trust = [ta, tb];
        let store_a = dir.join("store-a");
        let store_b = dir.join("store-b");
        let rec_alice = make_signed_record(&bundle_b, &alice, &alice_sk, "pkg", 1);
        let rec_bob = make_signed_record(&bundle_a, &bob, &bob_sk, "pkg", 1);
        // Alice authored the record; bundle is signed only by Bob.
        let err = import_bundle_with_record(&bundle_b, &rec_alice, &trust, &store_a, None, false)
            .unwrap_err();
        assert!(err.contains("not signed by record author"), "{err}");
        // And vice versa.
        let err = import_bundle_with_record(&bundle_a, &rec_bob, &trust, &store_b, None, false)
            .unwrap_err();
        assert!(err.contains("not signed by record author"), "{err}");
        // Matching author succeeds.
        let rec_ok = make_signed_record(&bundle_a, &alice, &alice_sk, "pkg", 1);
        import_bundle_with_record(&bundle_a, &rec_ok, &trust, &store_a, None, false).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Bug 3: catalog-add refuses a bundle not signed by the record author; a correctly signed
    // one succeeds atomically (no temp files left behind).
    #[test]
    fn catalog_add_requires_bundle_signed_by_record_author() {
        let dir = temp_dir("catadd");
        let (unsigned_raw, _b, _a, _s) = make_bundle(ALG_ED25519, false);
        let (_sk, alice_pk) = write_keypair_files(&dir.join("alice"), ALG_ED25519).unwrap();
        let (alice, alice_secret) = load_author_secret(&dir.join("alice.bkey.json")).unwrap();
        let _ = alice_pk;
        write_keypair_files(&dir.join("cat"), ALG_ED25519).unwrap();
        write_keypair_files(&dir.join("bob"), ALG_ED25519).unwrap();
        let (bob, bob_secret) = load_author_secret(&dir.join("bob.bkey.json")).unwrap();

        let by_bob =
            Bundle::sign_bundle_bytes(&unsigned_raw, ALG_ED25519, &bob.pubkey, &bob_secret)
                .unwrap()
                .0;
        let by_alice =
            Bundle::sign_bundle_bytes(&unsigned_raw, ALG_ED25519, &alice.pubkey, &alice_secret)
                .unwrap()
                .0;
        let bundle = Bundle::from_bytes(&by_bob).unwrap();
        let rec = make_signed_record(&bundle, &alice, &alice_secret, "pkg", 1);
        std::fs::write(dir.join("rec.json"), serde_json::to_string(&rec).unwrap()).unwrap();
        let cat_dir = dir.join("catalog-root");
        let args = || -> Vec<String> {
            vec![
                cat_dir.to_str().unwrap().into(),
                "--record".into(),
                dir.join("rec.json").to_str().unwrap().into(),
                "--bundle".into(),
                dir.join("b.bnr").to_str().unwrap().into(),
                "--catalog-key".into(),
                dir.join("cat.bkey.json").to_str().unwrap().into(),
                "--author-trust".into(),
                dir.join("alice.bpub.json").to_str().unwrap().into(),
            ]
        };
        std::fs::write(dir.join("b.bnr"), &by_bob).unwrap();
        let err = cmd_catalog_add(&args()).unwrap_err();
        assert!(err.contains("not signed by record author"), "{err}");
        assert!(!cat_dir.join("catalog/head.json").exists());

        // The record commits to the exact file, so Alice's copy needs its own record.
        let bundle = Bundle::from_bytes(&by_alice).unwrap();
        let rec = make_signed_record(&bundle, &alice, &alice_secret, "pkg", 1);
        std::fs::write(dir.join("rec.json"), serde_json::to_string(&rec).unwrap()).unwrap();
        std::fs::write(dir.join("b.bnr"), &by_alice).unwrap();
        cmd_catalog_add(&args()).unwrap();
        assert!(cat_dir.join("catalog/head.json").exists());
        let leftovers = std::fs::read_dir(cat_dir.join("catalog"))
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains(".tmp-")
            })
            .count();
        assert_eq!(leftovers, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- cmd_get / cmd_check_update regression tests ----

    /// Serialize + author-sign a bundle with the given roots under an existing author key.
    fn bundle_for(
        author: &AuthorKey,
        seckey: &[u8],
        roots: &[(&str, &Program)],
    ) -> (Vec<u8>, Bundle) {
        let mut objects = BTreeMap::new();
        let mut root_list = Vec::new();
        for (name, prog) in roots {
            let committed = canonicalize_and_hash(prog).expect("commit program");
            let h = SubgraphHash(committed.hash);
            objects.insert(h, committed);
            root_list.push((name.to_string(), h));
        }
        let raw = Bundle::serialize(&root_list, &objects, None, None).expect("serialize");
        let raw = Bundle::sign_bundle_bytes(&raw, author.alg_id, &author.pubkey, seckey)
            .expect("sign")
            .0;
        let bundle = Bundle::from_bytes(&raw).expect("parse");
        (raw, bundle)
    }

    fn put_bundle(dir: &Path, bundle_id: &[u8; 32], raw: &[u8]) {
        std::fs::create_dir_all(dir.join("bundles")).unwrap();
        std::fs::write(
            dir.join(format!("bundles/{}.bnr", hex32_lower(bundle_id))),
            raw,
        )
        .unwrap();
    }

    fn s(p: &Path) -> String {
        p.to_str().unwrap().to_string()
    }

    fn args_of(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    fn write_config(path: &Path, indexes: &[&Path], mirrors: &[&Path], cat: &Path, auth: &Path) {
        let cfg = PkgConfig {
            format: PKG_CONFIG_FORMAT.to_string(),
            directory: None,
            indexes: indexes.iter().map(|p| s(p)).collect(),
            mirrors: mirrors.iter().map(|p| s(p)).collect(),
            catalog_trust: vec![s(cat)],
            author_trust: vec![s(auth)],
        };
        std::fs::write(path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    }

    fn deny_all_policy(path: &Path) {
        std::fs::write(
            path,
            r#"{"format":"binaric-device-policy/1","device":"t","allow_effects":[]}"#,
        )
        .unwrap();
    }

    #[test]
    fn cmd_get_rejects_allow_unsigned_with_policy() {
        let err =
            cmd_get(&args_of(&["--allow-unsigned", "--policy", "p.json", "x/y"])).unwrap_err();
        assert!(
            err.contains("--allow-unsigned") && err.contains("--policy"),
            "{err}"
        );
    }

    #[test]
    fn cmd_get_refuses_equivocated_seq_without_falling_back() {
        let dir = temp_dir("get-equiv");
        let (cat_author, cat_sk) = make_author(ALG_ED25519);
        let (raw, bundle, author, sk) = make_bundle(ALG_ED25519, true);
        let r1 = make_signed_record(&bundle, &author, &sk, "pkg", 1);
        let r2 = make_signed_record(&bundle, &author, &sk, "pkg", 2);
        let catalog = dir.join("catalog");
        write_catalog(&catalog, &cat_author, &cat_sk, 1, None, &[r1, r2], &[]);
        put_bundle(&catalog, &bundle.bundle_id, &raw);
        let cat_pub = write_author_pub(&dir.join("cat.bpub.json"), &cat_author);
        let auth_pub = write_author_pub(&dir.join("a.bpub.json"), &author);
        let store_dir = dir.join("store");
        let store = Store::open(&store_dir).unwrap();
        let fp = author.pubkey_sha256();
        let mut heads = HeadsState {
            format: PKG_HEADS_FORMAT.to_string(),
            ..Default::default()
        };
        heads.equivocations.push(EquivocationRecord {
            author_fingerprint: fp.clone(),
            package_name: "pkg".to_string(),
            seq: 2,
            candidates: vec![],
        });
        save_heads(&store, &heads).unwrap();

        let sel = format!("{fp}/pkg");
        let err = cmd_get(&args_of(&[
            &sel,
            "--index",
            &s(&catalog),
            "--catalog-trust",
            &s(&cat_pub),
            "--trust",
            &s(&auth_pub),
            "--store",
            &s(&store_dir),
        ]))
        .unwrap_err();
        assert!(err.contains("equivocated"), "{err}");
        // Nothing was installed (no silent fallback to seq 1).
        assert!(load_provenance(&store, "add").unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cmd_get_skips_unsupported_hash_version_records() {
        let dir = temp_dir("get-hashver");
        let (cat_author, cat_sk) = make_author(ALG_ED25519);
        let (raw, bundle, author, sk) = make_bundle(ALG_ED25519, true);
        let r1 = make_signed_record(&bundle, &author, &sk, "pkg", 1);
        let mut r2 = make_signed_record(&bundle, &author, &sk, "pkg", 2);
        r2.hash_version = HASH_FORMAT_VERSION + 1;
        let r2 = sign_record_with(&r2, &sk).unwrap();
        let catalog = dir.join("catalog");
        write_catalog(&catalog, &cat_author, &cat_sk, 1, None, &[r1, r2], &[]);
        put_bundle(&catalog, &bundle.bundle_id, &raw);
        let cat_pub = write_author_pub(&dir.join("cat.bpub.json"), &cat_author);
        let auth_pub = write_author_pub(&dir.join("a.bpub.json"), &author);
        let store_dir = dir.join("store");
        let sel = format!("{}/pkg", author.pubkey_sha256());
        cmd_get(&args_of(&[
            &sel,
            "--index",
            &s(&catalog),
            "--catalog-trust",
            &s(&cat_pub),
            "--trust",
            &s(&auth_pub),
            "--store",
            &s(&store_dir),
        ]))
        .unwrap();
        let store = Store::open(&store_dir).unwrap();
        assert_eq!(load_provenance(&store, "add").unwrap().unwrap().seq, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cmd_get_policy_rejection_does_not_count_verified() {
        let dir = temp_dir("get-policy-nocount");
        let (cat_author, cat_sk) = make_author(ALG_ED25519);
        let (author, sk) = make_author(ALG_ED25519);
        let (raw, bundle) = bundle_for(&author, &sk, &[("io", &io_program())]);
        let rec = make_signed_record(&bundle, &author, &sk, "pkg", 1);
        let catalog = dir.join("catalog");
        write_catalog(&catalog, &cat_author, &cat_sk, 1, None, &[rec], &[]);
        put_bundle(&catalog, &bundle.bundle_id, &raw);
        let cat_pub = write_author_pub(&dir.join("cat.bpub.json"), &cat_author);
        let auth_pub = write_author_pub(&dir.join("a.bpub.json"), &author);
        let policy = dir.join("policy.json");
        deny_all_policy(&policy);
        let store_dir = dir.join("store");
        let sel = format!("{}/pkg", author.pubkey_sha256());
        let err = cmd_get(&args_of(&[
            &sel,
            "--index",
            &s(&catalog),
            "--catalog-trust",
            &s(&cat_pub),
            "--trust",
            &s(&auth_pub),
            "--policy",
            &s(&policy),
            "--store",
            &s(&store_dir),
        ]))
        .unwrap_err();
        assert!(err.contains("device policy"), "{err}");
        let store = Store::open(&store_dir).unwrap();
        let m = &load_mirrors(&store).unwrap().mirrors[&s(&catalog)];
        assert_eq!(m.verified, 0);
        assert_eq!(m.bad_bytes, 0);

        // Untrusted author is likewise not credited.
        let (other, _o) = make_author(ALG_ED25519);
        let other_pub = write_author_pub(&dir.join("o.bpub.json"), &other);
        let err = cmd_get(&args_of(&[
            &sel,
            "--index",
            &s(&catalog),
            "--catalog-trust",
            &s(&cat_pub),
            "--trust",
            &s(&other_pub),
            "--store",
            &s(&store_dir),
        ]))
        .unwrap_err();
        assert!(err.contains("not trusted"), "{err}");
        let m = &load_mirrors(&store).unwrap().mirrors[&s(&catalog)];
        assert_eq!(m.verified, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cmd_get_writes_provenance_for_every_root_with_namespace_and_source() {
        let dir = temp_dir("get-prov");
        let (cat_author, cat_sk) = make_author(ALG_ED25519);
        let (author, sk) = make_author(ALG_ED25519);
        let add = pure_arith_program(PrimOp::Add);
        let sub = pure_arith_program(PrimOp::Sub);
        let (raw, bundle) = bundle_for(&author, &sk, &[("add", &add), ("sub", &sub)]);
        assert_eq!(bundle.roots.len(), 2);
        let rec = make_signed_record(&bundle, &author, &sk, "pkg", 1);
        let catalog = dir.join("catalog");
        let head = write_catalog(&catalog, &cat_author, &cat_sk, 1, None, &[rec], &[]);
        put_bundle(&catalog, &bundle.bundle_id, &raw);
        let cat_pub = write_author_pub(&dir.join("cat.bpub.json"), &cat_author);
        let auth_pub = write_author_pub(&dir.join("a.bpub.json"), &author);
        let store_dir = dir.join("store");
        let sel = format!("{}/pkg", author.pubkey_sha256());
        cmd_get(&args_of(&[
            &sel,
            "--index",
            &s(&catalog),
            "--catalog-trust",
            &s(&cat_pub),
            "--trust",
            &s(&auth_pub),
            "--namespace",
            "ns",
            "--store",
            &s(&store_dir),
        ]))
        .unwrap();
        let store = Store::open(&store_dir).unwrap();
        let manifest = store.load_manifest().unwrap();
        assert!(load_provenance(&store, "add").unwrap().is_none());
        for r in &bundle.roots {
            let local = format!("ns/{}", r.name);
            let p = load_provenance(&store, &local).unwrap().expect(&local);
            assert_eq!(p.local_name, local);
            assert_eq!(p.imported_root, r.name);
            assert_eq!(p.target_hash, manifest.names[&local].to_hex());
            assert_eq!(p.snapshot_hash, Some(hex32_lower(&head.snapshot_hash)));
            assert_eq!(p.mirror_url, s(&catalog));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cmd_get_id_with_mirror_needs_no_index() {
        let dir = temp_dir("get-id-mirror-no-index");
        let (cat_author, cat_sk) = make_author(ALG_ED25519);
        let (raw, bundle, author, sk) = make_bundle(ALG_ED25519, true);
        let rec = make_signed_record(&bundle, &author, &sk, "pkg", 1);
        let bid_hex = hex32_lower(&bundle.bundle_id);
        // The mirror serves both the catalog and the bundle bytes; no --index is given.
        let mirror = dir.join("mirror");
        write_catalog(
            &mirror,
            &cat_author,
            &cat_sk,
            1,
            None,
            &[rec],
            &[(bid_hex.as_str(), &raw[..])],
        );
        let cat_pub = write_author_pub(&dir.join("cat.bpub.json"), &cat_author);
        let auth_pub = write_author_pub(&dir.join("a.bpub.json"), &author);
        let store_dir = dir.join("store");
        cmd_get(&args_of(&[
            "--id",
            &bid_hex,
            "--mirror",
            &s(&mirror),
            "--catalog-trust",
            &s(&cat_pub),
            "--trust",
            &s(&auth_pub),
            "--store",
            &s(&store_dir),
        ]))
        .unwrap();
        let store = Store::open(&store_dir).unwrap();
        let p = load_provenance(&store, "add")
            .unwrap()
            .expect("add provenance");
        assert_eq!(p.mirror_url, s(&mirror));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cmd_get_records_served_by_mirror_in_provenance() {
        let dir = temp_dir("get-served-by");
        let (cat_author, cat_sk) = make_author(ALG_ED25519);
        let (raw, bundle, author, sk) = make_bundle(ALG_ED25519, true);
        let rec = make_signed_record(&bundle, &author, &sk, "pkg", 1);
        let bid_hex = hex32_lower(&bundle.bundle_id);
        // The index serves only the catalog; the bundle bytes live only on the mirror.
        let index = dir.join("index");
        write_catalog(&index, &cat_author, &cat_sk, 1, None, &[rec], &[]);
        let mirror = dir.join("mirror");
        put_bundle(&mirror, &bundle.bundle_id, &raw);
        let cat_pub = write_author_pub(&dir.join("cat.bpub.json"), &cat_author);
        let auth_pub = write_author_pub(&dir.join("a.bpub.json"), &author);
        let store_dir = dir.join("store");
        cmd_get(&args_of(&[
            "--id",
            &bid_hex,
            "--index",
            &s(&index),
            "--mirror",
            &s(&mirror),
            "--catalog-trust",
            &s(&cat_pub),
            "--trust",
            &s(&auth_pub),
            "--store",
            &s(&store_dir),
        ]))
        .unwrap();
        let store = Store::open(&store_dir).unwrap();
        let p = load_provenance(&store, "add")
            .unwrap()
            .expect("add provenance");
        assert_eq!(
            p.mirror_url,
            s(&mirror),
            "provenance should record the mirror that served the bundle, not the index"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Mutating `license` or `copyright` after signing must fail signature verification: a
    /// still-valid-but-different value fails the digest check, an invalid value fails validation.
    #[test]
    fn record_signature_tamper_license_or_copyright_fails_verification() {
        let (_raw, bundle, author, seckey) = make_bundle(ALG_ED25519, true);
        let rec = derive_record(
            &bundle,
            &author,
            "pkg",
            1,
            "",
            "MIT OR Apache-2.0",
            &["Copyright (c) 2026 Test".to_string()],
            &[],
            PkgSignature {
                alg_id: author.alg_id,
                sig: Vec::new(),
            },
        )
        .expect("derive");
        let signed = sign_record_with(&rec, &seckey).expect("sign");
        assert!(verify_record(&signed).expect("verify"));

        // Tamper with a still-valid SPDX expression: digest no longer matches the signature.
        let mut tampered_license = signed.clone();
        tampered_license.license = "Apache-2.0".to_string();
        assert!(
            !verify_record(&tampered_license).expect("verify"),
            "mutating license must invalidate the signature"
        );

        // Tamper with a still-valid copyright notice.
        let mut tampered_copyright = signed.clone();
        tampered_copyright.copyright = vec!["Copyright (c) 2026 Evil".to_string()];
        assert!(
            !verify_record(&tampered_copyright).expect("verify"),
            "mutating copyright must invalidate the signature"
        );

        // Tamper with an *invalid* license: rejected at the validation boundary, not merely a
        // signature mismatch.
        let mut tampered_invalid = signed.clone();
        tampered_invalid.license = "do whatever".to_string();
        assert!(
            verify_record(&tampered_invalid).is_err(),
            "invalid license must be rejected during validation"
        );
    }

    /// `pkg record --manifest` pulls `license` / `copyright` defaults; explicit CLI flags win.
    #[test]
    fn cmd_record_manifest_defaults_and_cli_override() {
        let dir = temp_dir("record-manifest");
        let (author_sk_file, _author_pk_file) =
            write_keypair_files(&dir.join("author"), ALG_ED25519).unwrap();
        let (alg, pubkey, seckey) = author_sk_file.decoded_keys().unwrap();

        let author = AuthorKey {
            alg_id: alg,
            pubkey: pubkey.clone(),
        };
        let prog = pure_arith_program(PrimOp::Add);
        let (raw, _bundle) = bundle_for(&author, &seckey, &[("add", &prog)]);
        let bnr_path = dir.join("b.bnr");
        std::fs::write(&bnr_path, &raw).unwrap();

        let manifest_path = dir.join("binaric.json");
        std::fs::write(
            &manifest_path,
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": 1,
                "name": "producer",
                "store": ".binaric",
                "roots": {},
                "license": "Apache-2.0",
                "copyright": ["Copyright (c) 2026 Acme Corp"]
            }))
            .unwrap(),
        )
        .unwrap();

        let key_arg = s(&dir.join("author.bkey.json"));

        // Defaults come from the manifest.
        let rec1 = dir.join("rec1.pkg.json");
        cmd_pkg(&args_of(&[
            "record",
            &s(&bnr_path),
            "--key",
            &key_arg,
            "--name",
            "pkg",
            "--seq",
            "1",
            "--manifest",
            &s(&manifest_path),
            "-o",
            &s(&rec1),
        ]))
        .unwrap();
        let rec1: SignedPackageRecord =
            serde_json::from_str(&std::fs::read_to_string(&rec1).unwrap()).unwrap();
        assert_eq!(rec1.license, "Apache-2.0");
        assert_eq!(
            rec1.copyright,
            vec!["Copyright (c) 2026 Acme Corp".to_string()]
        );

        // Explicit CLI flags override manifest defaults.
        let rec2 = dir.join("rec2.pkg.json");
        cmd_pkg(&args_of(&[
            "record",
            &s(&bnr_path),
            "--key",
            &key_arg,
            "--name",
            "pkg",
            "--seq",
            "1",
            "--manifest",
            &s(&manifest_path),
            "--license",
            "MIT",
            "--copyright",
            "Copyright (c) 2026 Override",
            "-o",
            &s(&rec2),
        ]))
        .unwrap();
        let rec2: SignedPackageRecord =
            serde_json::from_str(&std::fs::read_to_string(&rec2).unwrap()).unwrap();
        assert_eq!(rec2.license, "MIT");
        assert_eq!(
            rec2.copyright,
            vec!["Copyright (c) 2026 Override".to_string()]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Compound SPDX policy gate at `pkg get`: `MIT OR GPL-3.0-only` passes `--allow-license
    /// MIT --deny-license GPL-3.0-only` (and deny-only), while `MIT AND GPL-3.0-only` fails both.
    #[test]
    fn cmd_get_compound_license_policy_gates() {
        let dir = temp_dir("get-license-gate");
        let (cat_author, cat_sk) = make_author(ALG_ED25519);
        let (_raw, bundle, author, sk) = make_bundle(ALG_ED25519, true);

        let mk = |name: &str, license: &str| -> SignedPackageRecord {
            let rec = derive_record(
                &bundle,
                &author,
                name,
                1,
                "",
                license,
                &["Copyright (c) 2026 Test".to_string()],
                &[],
                PkgSignature {
                    alg_id: author.alg_id,
                    sig: Vec::new(),
                },
            )
            .expect("derive");
            sign_record_with(&rec, &sk).expect("sign")
        };
        let rec_or = mk("orpkg", "MIT OR GPL-3.0-only");
        let rec_and = mk("andpkg", "MIT AND GPL-3.0-only");
        assert!(verify_record(&rec_or).unwrap());
        assert!(verify_record(&rec_and).unwrap());

        let catalog = dir.join("catalog");
        write_catalog(
            &catalog,
            &cat_author,
            &cat_sk,
            1,
            None,
            &[rec_or, rec_and],
            &[],
        );
        put_bundle(&catalog, &bundle.bundle_id, &_raw);
        let cat_pub = write_author_pub(&dir.join("cat.bpub.json"), &cat_author);
        let auth_pub = write_author_pub(&dir.join("a.bpub.json"), &author);
        let fp = author.pubkey_sha256();

        let base_args = |name: &str, store: &str| -> Vec<String> {
            args_of(&[
                &format!("{fp}/{name}"),
                "--index",
                &s(&catalog),
                "--catalog-trust",
                &s(&cat_pub),
                "--trust",
                &s(&auth_pub),
                "--store",
                store,
            ])
        };

        // OR + allow MIT + deny GPL-3.0-only → passes (consumer elects MIT).
        let store_or = s(&dir.join("store-or"));
        let mut a = base_args("orpkg", &store_or);
        a.extend(args_of(&[
            "--allow-license",
            "MIT",
            "--deny-license",
            "GPL-3.0-only",
        ]));
        cmd_get(&a).unwrap();
        let p = load_provenance(&Store::open(&store_or).unwrap(), "add")
            .unwrap()
            .expect("or provenance");
        assert_eq!(p.license, "MIT OR GPL-3.0-only");
        assert_eq!(p.copyright, vec!["Copyright (c) 2026 Test".to_string()]);

        // OR + deny-only → still passes (consumer elects the non-denied MIT branch).
        let store_or_deny = s(&dir.join("store-or-deny"));
        let mut a = base_args("orpkg", &store_or_deny);
        a.extend(args_of(&["--deny-license", "GPL-3.0-only"]));
        cmd_get(&a).unwrap();

        // AND + allow MIT + deny GPL-3.0-only → fails (both conjuncts required).
        let store_and = s(&dir.join("store-and"));
        let mut a = base_args("andpkg", &store_and);
        a.extend(args_of(&[
            "--allow-license",
            "MIT",
            "--deny-license",
            "GPL-3.0-only",
        ]));
        let err = cmd_get(&a).unwrap_err();
        assert!(err.contains("license policy"), "{err}");

        // AND + deny-only → fails.
        let store_and_deny = s(&dir.join("store-and-deny"));
        let mut a = base_args("andpkg", &store_and_deny);
        a.extend(args_of(&["--deny-license", "GPL-3.0-only"]));
        let err = cmd_get(&a).unwrap_err();
        assert!(err.contains("license policy"), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// End-to-end `project sbom`: producer → mirror → `pkg sync` → consumer root calls the dep →
    /// deterministic CycloneDX 1.5 JSON with SPDX license/copyright and Binaric BLAKE3/effects.
    #[test]
    fn project_sbom_emits_deterministic_cyclonedx_with_license_and_effects() {
        let dir = temp_dir("sbom");

        // 1. Produce author/pkg whose root `inc` is `i64 -> i64` (add 1).
        let (author_sk_file, author_pk_file) =
            write_keypair_files(&dir.join("author"), ALG_ED25519).unwrap();
        let _ = write_keypair_files(&dir.join("catalog"), ALG_ED25519).unwrap();
        let (alg, pubkey, seckey) = author_sk_file.decoded_keys().unwrap();

        let inc_src = "(program [] ((%x i64)) -> (i64)\n  (%k (const i64 1))\n  (%r (prim add %x %k))\n  (results %r))";
        let project = dir.join("producer");
        let src = project.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("inc.sexpr"), inc_src).unwrap();
        let store1 = Store::open(project.join(".binaric")).unwrap();
        crate::project::project_import_dir(&src, &store1).unwrap();
        let manifest = crate::project::ProjectManifest {
            schema_version: 1,
            name: "producer".to_string(),
            store: ".binaric".to_string(),
            roots: BTreeMap::from([("inc".to_string(), "inc".to_string())]),
            targets: BTreeMap::from([(
                "bundle".to_string(),
                crate::project::ProjectTarget {
                    kind: crate::project::ProjectTargetKind::Bundle,
                    roots: vec!["inc".to_string()],
                    root: None,
                    out: Some("out.bnr".to_string()),
                    deny_effects: vec![],
                    allow_effects: vec![],
                    policy: None,
                    strip: false,
                },
            )]),
            tests: vec![],
            pkg_deps: vec![],
            license: None,
            copyright: vec![],
        };
        crate::project::project_build(&manifest, &project, Some("bundle"), false).unwrap();
        let unsigned_bnr = std::fs::read(project.join("out.bnr")).unwrap();
        let (signed_bnr, _) =
            Bundle::sign_bundle_bytes(&unsigned_bnr, alg, &pubkey, &seckey).unwrap();
        let bnr_path = dir.join("signed.bnr");
        std::fs::write(&bnr_path, &signed_bnr).unwrap();

        let rec_path = dir.join("pkg.pkg.json");
        cmd_pkg(&args_of(&[
            "record",
            &s(&bnr_path),
            "--key",
            &s(&dir.join("author.bkey.json")),
            "--name",
            "pkg",
            "--seq",
            "1",
            "--license",
            "MIT",
            "--copyright",
            "Copyright (c) 2026 Test",
            "-o",
            &s(&rec_path),
        ]))
        .unwrap();

        let catalog = dir.join("catalog-dir");
        cmd_pkg(&args_of(&[
            "catalog-add",
            &s(&catalog),
            "--record",
            &s(&rec_path),
            "--bundle",
            &s(&bnr_path),
            "--catalog-key",
            &s(&dir.join("catalog.bkey.json")),
            "--author-trust",
            &s(&dir.join("author.bpub.json")),
        ]))
        .unwrap();
        let mirror = dir.join("mirror");
        cmd_pkg(&args_of(&[
            "catalog-export",
            &s(&catalog),
            "-o",
            &s(&mirror),
        ]))
        .unwrap();

        // 2. Consumer project: declare the dep, sync it, then add a root that calls it.
        let consumer = dir.join("consumer");
        std::fs::create_dir_all(&consumer).unwrap();
        std::fs::copy(
            dir.join("catalog.bpub.json"),
            consumer.join("catalog.bpub.json"),
        )
        .unwrap();
        std::fs::copy(
            dir.join("author.bpub.json"),
            consumer.join("author.bpub.json"),
        )
        .unwrap();

        let author_fp = author_pk_file.pubkey_sha256.clone();
        let manifest_json = serde_json::json!({
            "schema_version": 1,
            "name": "consumer",
            "store": ".binaric",
            "roots": {"main": "main"},
            "license": "Apache-2.0",
            "copyright": ["Copyright (c) 2026 Consumer"],
            "pkg-deps": [{
                "package": format!("{author_fp}/pkg"),
                "indexes": ["../mirror"],
                "catalog_trust": ["catalog.bpub.json"],
                "author_trust": ["author.bpub.json"]
            }]
        });
        let manifest_path = consumer.join("binaric.json");
        std::fs::write(
            &manifest_path,
            serde_json::to_string_pretty(&manifest_json).unwrap(),
        )
        .unwrap();
        cmd_pkg(&args_of(&["sync", "--manifest", &s(&manifest_path)])).unwrap();

        // Build a consumer root `main` that calls the imported `pkg/inc`.
        let store2 = Store::open(consumer.join(".binaric")).unwrap();
        let inc_h = store2.resolve_name("pkg/inc").unwrap();
        let mut caller =
            Program::new_with_holes(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
        let body = caller.body;
        caller.nodes.clear();
        let call_id = NodeId(0);
        caller.nodes.insert(
            call_id,
            Node {
                id: call_id,
                region: body,
                kind: NodeKind::Call {
                    target: inc_h,
                    arg_types: vec![Type::I64],
                    result_types: vec![Type::I64],
                    effects: EffectMask::PURE,
                },
                inputs: vec![SrcPort::RegionArg(body, 0)],
            },
        );
        let reg = caller.regions.get_mut(&body).unwrap();
        reg.nodes = vec![call_id];
        reg.result_srcs = vec![SrcPort::NodeOut(call_id, 0)];
        let caller_committed = canonicalize_and_hash(&caller).unwrap();
        let main_h = store2.put(&caller_committed).unwrap();
        store2.bind_name("main", main_h).unwrap();

        // 3. Emit the SBOM twice and assert deterministic, valid CycloneDX 1.5.
        let manifest = crate::project::load_manifest(&manifest_path).unwrap();
        let out1 = consumer.join("sbom1.cdx.json");
        let out2 = consumer.join("sbom2.cdx.json");
        crate::project::project_sbom(&manifest, &consumer, &out1).unwrap();
        crate::project::project_sbom(&manifest, &consumer, &out2).unwrap();
        let bytes1 = std::fs::read(&out1).unwrap();
        let bytes2 = std::fs::read(&out2).unwrap();
        assert_eq!(bytes1, bytes2, "SBOM output must be deterministic");

        let bom: serde_json::Value = serde_json::from_slice(&bytes1).unwrap();
        assert_eq!(bom["bomFormat"], "CycloneDX");
        assert_eq!(bom["specVersion"], "1.5");
        assert_eq!(bom["metadata"]["component"]["name"], "consumer");
        assert_eq!(
            bom["metadata"]["component"]["licenses"][0]["expression"],
            "Apache-2.0"
        );
        assert_eq!(
            bom["metadata"]["component"]["copyright"],
            "Copyright (c) 2026 Consumer"
        );
        assert!(
            bom["metadata"]["component"]["hashes"]
                .as_array()
                .unwrap()
                .iter()
                .all(|h| h["alg"] == "BLAKE3"),
            "metadata root hashes must be BLAKE3"
        );

        let components = bom["components"].as_array().unwrap();
        assert_eq!(components.len(), 1, "expected one transitive dep component");
        let c = &components[0];
        assert_eq!(c["type"], "library");
        assert_eq!(c["name"], "pkg");
        assert_eq!(c["licenses"][0]["expression"], "MIT");
        assert_eq!(c["copyright"], "Copyright (c) 2026 Test");
        assert_eq!(c["hashes"][0]["alg"], "BLAKE3");
        assert!(
            c["purl"].as_str().unwrap().starts_with("pkg:generic/"),
            "purl must use the generic type"
        );
        assert!(
            c["bom-ref"]
                .as_str()
                .unwrap()
                .starts_with(&format!("binaric:{author_fp}/pkg@1")),
            "bom-ref must encode (author_fp, name, seq)"
        );
        let prop_names: Vec<&str> = c["properties"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| p["name"].as_str())
            .collect();
        for need in [
            "binaric:author_fp",
            "binaric:seq",
            "binaric:snapshot_hash",
            "binaric:effects",
            "binaric:entry_caps",
            "binaric:roots",
        ] {
            assert!(prop_names.contains(&need), "missing property {need}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Full producer→consumer library loop: project build → bundle sign → pkg record →
    /// catalog-add → catalog-export → pkg get into a second store → caller invokes `@pkg/fn`.
    #[test]
    fn pkg_end_to_end_producer_consumer_library_loop() {
        let dir = temp_dir("e2e-loop");

        // 1. Producer keypairs (author signs the bundle + record; catalog signs the head).
        let (author_sk_file, author_pk_file) =
            write_keypair_files(&dir.join("author"), ALG_ED25519).unwrap();
        let (catalog_sk_file, catalog_pk_file) =
            write_keypair_files(&dir.join("catalog"), ALG_ED25519).unwrap();
        let (alg, pubkey, seckey) = author_sk_file.decoded_keys().unwrap();

        // 2. Project build: source .sexpr -> store1 -> unsigned .bnr bundle.
        let project = dir.join("project");
        let src = project.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("helper.sexpr"),
            "(program [] ((%x i64) (%y i64)) -> (i64)\n  (%r (prim add %x %y))\n  (results %r))",
        )
        .unwrap();
        let store1 = Store::open(project.join(".binaric")).unwrap();
        crate::project::project_import_dir(&src, &store1).unwrap();

        let manifest = crate::project::ProjectManifest {
            schema_version: 1,
            name: "producer".to_string(),
            store: ".binaric".to_string(),
            roots: BTreeMap::from([("helper".to_string(), "helper".to_string())]),
            targets: BTreeMap::from([(
                "bundle".to_string(),
                crate::project::ProjectTarget {
                    kind: crate::project::ProjectTargetKind::Bundle,
                    roots: vec!["helper".to_string()],
                    root: None,
                    out: Some("out.bnr".to_string()),
                    deny_effects: vec![],
                    allow_effects: vec![],
                    policy: None,
                    strip: false,
                },
            )]),
            tests: vec![],
            pkg_deps: vec![],
            license: None,
            copyright: vec![],
        };
        crate::project::project_build(&manifest, &project, Some("bundle"), false).unwrap();
        let unsigned_bnr = std::fs::read(project.join("out.bnr")).unwrap();

        // 3. Bundle sign.
        let (signed_bnr, _) =
            Bundle::sign_bundle_bytes(&unsigned_bnr, alg, &pubkey, &seckey).unwrap();
        let bnr_path = dir.join("signed.bnr");
        std::fs::write(&bnr_path, &signed_bnr).unwrap();

        // 4. pkg record.
        let rec_path = dir.join("pkg.pkg.json");
        cmd_pkg(&args_of(&[
            "record",
            &s(&bnr_path),
            "--key",
            &s(&dir.join("author.bkey.json")),
            "--name",
            "pkg",
            "--seq",
            "1",
            "--license",
            "MIT",
            "--copyright",
            "Copyright (c) 2026 Test",
            "-o",
            &s(&rec_path),
        ]))
        .unwrap();

        // 5. catalog-add.
        let catalog = dir.join("catalog");
        cmd_pkg(&args_of(&[
            "catalog-add",
            &s(&catalog),
            "--record",
            &s(&rec_path),
            "--bundle",
            &s(&bnr_path),
            "--catalog-key",
            &s(&dir.join("catalog.bkey.json")),
            "--author-trust",
            &s(&dir.join("author.bpub.json")),
        ]))
        .unwrap();

        // 6. catalog-export to a static mirror layout.
        let mirror = dir.join("mirror");
        cmd_pkg(&args_of(&[
            "catalog-export",
            &s(&catalog),
            "-o",
            &s(&mirror),
        ]))
        .unwrap();

        // 7. pkg get into a second store (consumer), namespaced as `pkg/helper`.
        let store2_dir = dir.join("consumer-store");
        let author_fp = author_pk_file.pubkey_sha256.clone();
        cmd_pkg(&args_of(&[
            "get",
            &format!("{author_fp}/pkg"),
            "--index",
            &s(&mirror),
            "--catalog-trust",
            &s(&dir.join("catalog.bpub.json")),
            "--trust",
            &s(&dir.join("author.bpub.json")),
            "--namespace",
            "pkg",
            "--store",
            &s(&store2_dir),
        ]))
        .unwrap();

        // 8. Caller invokes the imported function by its namespaced name.
        let store2 = Store::open(&store2_dir).unwrap();
        let helper_h = store2.resolve_name("pkg/helper").unwrap();

        let mut caller =
            Program::new_with_holes(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
        let body = caller.body;
        caller.nodes.clear();
        let k_id = NodeId(0);
        let call_id = NodeId(1);
        caller.nodes.insert(
            k_id,
            Node {
                id: k_id,
                region: body,
                kind: NodeKind::Const(Lit::I64(40)),
                inputs: vec![],
            },
        );
        caller.nodes.insert(
            call_id,
            Node {
                id: call_id,
                region: body,
                kind: NodeKind::Call {
                    target: helper_h,
                    arg_types: vec![Type::I64, Type::I64],
                    result_types: vec![Type::I64],
                    effects: EffectMask::PURE,
                },
                inputs: vec![SrcPort::RegionArg(body, 0), SrcPort::NodeOut(k_id, 0)],
            },
        );
        let reg = caller.regions.get_mut(&body).unwrap();
        reg.nodes = vec![k_id, call_id];
        reg.result_srcs = vec![SrcPort::NodeOut(call_id, 0)];
        let caller_committed = canonicalize_and_hash(&caller).unwrap();
        store2.put(&caller_committed).unwrap();

        let results = crate::interp::exec_with_resolver(
            &caller_committed,
            vec![crate::interp::HostArg::I64(2)],
            &mut crate::interp::RecordingHost::default(),
            &store2,
            10_000,
        )
        .unwrap();
        assert_eq!(results, vec![crate::interp::HostResult::I64(42)]);

        let _ = std::fs::remove_dir_all(&dir);
        let _ = (catalog_sk_file, catalog_pk_file);
    }

    fn clang_available() -> bool {
        Command::new("clang").arg("--version").output().is_ok()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    struct Pki {
        ca_pem: String,
        cert_pem: String,
        key_pem: String,
    }

    /// Mint a throwaway CA + leaf cert for `name` (loopback TLS test mirror).
    fn pki(name: &str) -> Pki {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "test ca");
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec![name.to_string()])
            .unwrap()
            .signed_by(&leaf_key, &issuer)
            .unwrap();
        Pki {
            ca_pem: ca.pem(),
            cert_pem: leaf.pem(),
            key_pem: leaf_key.serialize_pem(),
        }
    }

    /// Loopback HTTPS server serving `routes` (exact request path -> body) over `conns`
    /// connections. Returns the bound port and a handle that records the request paths seen.
    fn spawn_https_router(
        p: &Pki,
        routes: Vec<(String, Vec<u8>)>,
        conns: usize,
    ) -> (u16, thread::JoinHandle<Vec<String>>) {
        let mut sc = TlsConfig::new();
        sc.set_identity_pem(p.cert_pem.as_bytes(), p.key_pem.as_bytes())
            .unwrap();
        let cfg = sc.server_config().unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = thread::spawn(move || {
            let mut seen = Vec::new();
            for _ in 0..conns {
                let (mut s, _) = match l.accept() {
                    Ok(x) => x,
                    Err(_) => return seen,
                };
                let mut sess = match TlsSession::server(&cfg) {
                    Ok(x) => x,
                    Err(_) => return seen,
                };
                if sess.handshake(&mut s).is_err() {
                    return seen;
                }
                let mut req = Vec::new();
                loop {
                    match sess.read(&mut s, 4096) {
                        Ok(data) => {
                            if data.is_empty() {
                                break;
                            }
                            req.extend_from_slice(&data);
                            if req.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => return seen,
                    }
                }
                let line = String::from_utf8_lossy(&req)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let path = line.split(' ').nth(1).unwrap_or("").to_string();
                seen.push(path.clone());
                let body = routes
                    .iter()
                    .find(|r| r.0 == path)
                    .map(|r| r.1.clone())
                    .unwrap_or_default();
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sess.write(&mut s, head.as_bytes());
                let _ = sess.write(&mut s, &body);
                sess.close(&mut s);
            }
            seen
        });
        (port, h)
    }

    /// End-to-end pkg pipeline over loopback **HTTPS**, then a caller compiled to a native ELF
    /// that invokes the imported package function (a `bytes -> bytes` `Buf`-primop library fn,
    /// exercising Claude's LLVM lowering together with Deep's pkg code path).
    #[test]
    fn pkg_end_to_end_https_native_elf_buf_lowering() {
        let dir = temp_dir("e2e-https-native");

        // 1. Producer keypairs (author signs bundle + record; catalog signs head).
        let (author_sk_file, author_pk_file) =
            write_keypair_files(&dir.join("author"), ALG_ED25519).unwrap();
        let _ = write_keypair_files(&dir.join("catalog"), ALG_ED25519).unwrap();
        let (alg, pubkey, seckey) = author_sk_file.decoded_keys().unwrap();

        // 2. Project build: a `bytes -> bytes` uppercase library fn built on `Buf` primops.
        let upper_src = r#"(program [] ((%in bytes)) -> (bytes)
  (%n (prim bytes_len %in))
  (%k0 (const i64 0))
  (%b0 (prim buf_of_bytes %in))
  (%has (prim lt %k0 %n))
  (%res
    (gamma %has ((%g_b buf %b0) (%g_in bytes %in) (%g_n i64 %n)) -> (bytes)
      (branch false ((%f_b buf) (%f_in bytes) (%f_n i64)) -> (bytes)
        (%f_out (prim buf_freeze %f_b))
        (results %f_out))
      (branch true ((%t_b buf) (%t_in bytes) (%t_n i64)) -> (bytes)
        (%z (const i64 0))
        ((%l_b %l_in %l_n %l_i)
          (theta ((%b buf %t_b) (%in_v bytes %t_in) (%n_v i64 %t_n) (%i_v i64 %z))
            (%k1 (const i64 1))
            (%k32 (const i64 32))
            (%k96 (const i64 96))
            (%k123 (const i64 123))
            ((%b_g %ok %x) (prim buf_get %b %i_v))
            (%gt (prim lt %k96 %x))
            (%lt (prim lt %x %k123))
            (%is (prim and %gt %lt))
            (%y
              (if %is
                (then (%u (prim sub %x %k32)) (results %u))
                (else (results %x))))
            ((%b_s %ok2) (prim buf_set %b_g %i_v %y))
            (%next (prim add %i_v %k1))
            (%cont (prim lt %next %n_v))
            (results %cont %b_s %in_v %n_v %next)))
        (%t_out (prim buf_freeze %l_b))
        (results %t_out))))
  (results %res))"#;
        let project = dir.join("project");
        let src = project.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("upper.sexpr"), upper_src).unwrap();
        let store1 = Store::open(project.join(".binaric")).unwrap();
        crate::project::project_import_dir(&src, &store1).unwrap();

        let manifest = crate::project::ProjectManifest {
            schema_version: 1,
            name: "producer".to_string(),
            store: ".binaric".to_string(),
            roots: BTreeMap::from([("upper".to_string(), "upper".to_string())]),
            targets: BTreeMap::from([(
                "bundle".to_string(),
                crate::project::ProjectTarget {
                    kind: crate::project::ProjectTargetKind::Bundle,
                    roots: vec!["upper".to_string()],
                    root: None,
                    out: Some("out.bnr".to_string()),
                    deny_effects: vec![],
                    allow_effects: vec![],
                    policy: None,
                    strip: false,
                },
            )]),
            tests: vec![],
            pkg_deps: vec![],
            license: None,
            copyright: vec![],
        };
        crate::project::project_build(&manifest, &project, Some("bundle"), false).unwrap();
        let unsigned_bnr = std::fs::read(project.join("out.bnr")).unwrap();

        // 3. Bundle sign + 4. pkg record + 5. catalog-add + 6. catalog-export.
        let (signed_bnr, _) =
            Bundle::sign_bundle_bytes(&unsigned_bnr, alg, &pubkey, &seckey).unwrap();
        let bnr_path = dir.join("signed.bnr");
        std::fs::write(&bnr_path, &signed_bnr).unwrap();

        let rec_path = dir.join("pkg.pkg.json");
        cmd_pkg(&args_of(&[
            "record",
            &s(&bnr_path),
            "--key",
            &s(&dir.join("author.bkey.json")),
            "--name",
            "pkg",
            "--seq",
            "1",
            "--license",
            "MIT",
            "--copyright",
            "Copyright (c) 2026 Test",
            "-o",
            &s(&rec_path),
        ]))
        .unwrap();

        let catalog = dir.join("catalog");
        cmd_pkg(&args_of(&[
            "catalog-add",
            &s(&catalog),
            "--record",
            &s(&rec_path),
            "--bundle",
            &s(&bnr_path),
            "--catalog-key",
            &s(&dir.join("catalog.bkey.json")),
            "--author-trust",
            &s(&dir.join("author.bpub.json")),
        ]))
        .unwrap();

        let mirror = dir.join("mirror");
        cmd_pkg(&args_of(&[
            "catalog-export",
            &s(&catalog),
            "-o",
            &s(&mirror),
        ]))
        .unwrap();

        // Serve the exported static layout over loopback HTTPS with a private CA.
        let p = pki("localhost");
        let mut routes = Vec::new();
        for entry in std::fs::read_dir(mirror.join("catalog")).unwrap() {
            let entry = entry.unwrap();
            let fname = entry.file_name().to_string_lossy().to_string();
            routes.push((
                format!("/catalog/{fname}"),
                std::fs::read(entry.path()).unwrap(),
            ));
        }
        for entry in std::fs::read_dir(mirror.join("bundles")).unwrap() {
            let entry = entry.unwrap();
            let fname = entry.file_name().to_string_lossy().to_string();
            routes.push((
                format!("/bundles/{fname}"),
                std::fs::read(entry.path()).unwrap(),
            ));
        }
        let conns = routes.len();
        let (port, server) = spawn_https_router(&p, routes, conns);
        let ca_path = dir.join("ca.pem");
        std::fs::write(&ca_path, &p.ca_pem).unwrap();
        let origin = format!("https://localhost:{port}");

        // 7. pkg get into a fresh store over HTTPS, trusting only the private CA.
        let store2_dir = dir.join("consumer-store");
        let author_fp = author_pk_file.pubkey_sha256.clone();
        cmd_pkg(&args_of(&[
            "get",
            &format!("{author_fp}/pkg"),
            "--index",
            &origin,
            "--catalog-trust",
            &s(&dir.join("catalog.bpub.json")),
            "--trust",
            &s(&dir.join("author.bpub.json")),
            "--tls-ca",
            &s(&ca_path),
            "--namespace",
            "pkg",
            "--store",
            &s(&store2_dir),
        ]))
        .unwrap();

        let seen = server.join().unwrap();
        assert_eq!(
            seen.len(),
            conns,
            "server should serve exactly {conns} requests"
        );
        assert!(seen.iter().any(|p| p == "/catalog/head.json"));
        assert!(seen
            .iter()
            .any(|p| p.starts_with("/catalog/") && p.ends_with(".json")));
        assert!(seen.iter().any(|p| p.starts_with("/bundles/")));

        // 8. Caller invokes the imported `pkg/upper` (bytes -> bytes) and the result matches the
        //    interpreter, then again as a native ELF compiled with the Buf LLVM lowering.
        let store2 = Store::open(&store2_dir).unwrap();
        let upper_h = store2.resolve_name("pkg/upper").unwrap();

        let mut caller =
            Program::new_with_holes(EffectMask::PURE, vec![Type::Bytes], vec![Type::Bytes]);
        let body = caller.body;
        caller.nodes.clear();
        let call_id = NodeId(0);
        caller.nodes.insert(
            call_id,
            Node {
                id: call_id,
                region: body,
                kind: NodeKind::Call {
                    target: upper_h,
                    arg_types: vec![Type::Bytes],
                    result_types: vec![Type::Bytes],
                    effects: EffectMask::PURE,
                },
                inputs: vec![SrcPort::RegionArg(body, 0)],
            },
        );
        let reg = caller.regions.get_mut(&body).unwrap();
        reg.nodes = vec![call_id];
        reg.result_srcs = vec![SrcPort::NodeOut(call_id, 0)];
        let caller_committed = canonicalize_and_hash(&caller).unwrap();
        store2.put(&caller_committed).unwrap();

        let input: Vec<u8> = b"hello, binaric!".to_vec();
        let expected: Vec<u8> = b"HELLO, BINARIC!".to_vec();
        let results = crate::interp::exec_with_resolver(
            &caller_committed,
            vec![crate::interp::HostArg::Bytes(input.clone())],
            &mut crate::interp::RecordingHost::default(),
            &store2,
            10_000,
        )
        .unwrap();
        assert_eq!(
            results,
            vec![crate::interp::HostResult::Bytes(expected.clone())]
        );

        if !clang_available() {
            eprintln!("skipping native ELF in pkg e2e: clang not found");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let elf = dir.join("caller.elf");
        crate::llvm::compile_to_native(&caller_committed, &store2, &elf)
            .unwrap_or_else(|e| panic!("native compile of pkg caller: {e}"));
        let cli = format!("#x\"{}\"", hex(&input));
        let out = Command::new(&elf).arg(&cli).output().unwrap();
        assert!(
            out.status.success(),
            "native caller stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let got = stdout
            .trim()
            .strip_prefix("#x\"")
            .unwrap()
            .strip_suffix('"')
            .unwrap();
        let got_bytes: Vec<u8> = (0..got.len() / 2)
            .map(|i| u8::from_str_radix(&got[i * 2..i * 2 + 2], 16).unwrap())
            .collect();
        assert_eq!(got_bytes, expected);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `binaric pkg sync` pulls every `pkg-deps` entry from a manifest in one shot: it parses
    /// the pinned selector, defaults the namespace to the package name, forwards trust/TLS args
    /// (resolving relative trust paths against the manifest dir), and lands the dependency in the
    /// manifest store.
    #[test]
    fn pkg_sync_pulls_pkg_deps_from_manifest() {
        let dir = temp_dir("sync");

        // Produce a package `author/pkg` whose single root `inc` is `i64 -> i64` (add 1).
        let (author_sk_file, author_pk_file) =
            write_keypair_files(&dir.join("author"), ALG_ED25519).unwrap();
        let _ = write_keypair_files(&dir.join("catalog"), ALG_ED25519).unwrap();
        let (alg, pubkey, seckey) = author_sk_file.decoded_keys().unwrap();

        let inc_src = "(program [] ((%x i64)) -> (i64)\n  (%k (const i64 1))\n  (%r (prim add %x %k))\n  (results %r))";
        let project = dir.join("producer");
        let src = project.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("inc.sexpr"), inc_src).unwrap();
        let store1 = Store::open(project.join(".binaric")).unwrap();
        crate::project::project_import_dir(&src, &store1).unwrap();
        let manifest = crate::project::ProjectManifest {
            schema_version: 1,
            name: "producer".to_string(),
            store: ".binaric".to_string(),
            roots: BTreeMap::from([("inc".to_string(), "inc".to_string())]),
            targets: BTreeMap::from([(
                "bundle".to_string(),
                crate::project::ProjectTarget {
                    kind: crate::project::ProjectTargetKind::Bundle,
                    roots: vec!["inc".to_string()],
                    root: None,
                    out: Some("out.bnr".to_string()),
                    deny_effects: vec![],
                    allow_effects: vec![],
                    policy: None,
                    strip: false,
                },
            )]),
            tests: vec![],
            pkg_deps: vec![],
            license: None,
            copyright: vec![],
        };
        crate::project::project_build(&manifest, &project, Some("bundle"), false).unwrap();
        let unsigned_bnr = std::fs::read(project.join("out.bnr")).unwrap();
        let (signed_bnr, _) =
            Bundle::sign_bundle_bytes(&unsigned_bnr, alg, &pubkey, &seckey).unwrap();
        let bnr_path = dir.join("signed.bnr");
        std::fs::write(&bnr_path, &signed_bnr).unwrap();

        let rec_path = dir.join("pkg.pkg.json");
        cmd_pkg(&args_of(&[
            "record",
            &s(&bnr_path),
            "--key",
            &s(&dir.join("author.bkey.json")),
            "--name",
            "pkg",
            "--seq",
            "1",
            "--license",
            "MIT",
            "--copyright",
            "Copyright (c) 2026 Test",
            "-o",
            &s(&rec_path),
        ]))
        .unwrap();

        let catalog = dir.join("catalog-dir");
        cmd_pkg(&args_of(&[
            "catalog-add",
            &s(&catalog),
            "--record",
            &s(&rec_path),
            "--bundle",
            &s(&bnr_path),
            "--catalog-key",
            &s(&dir.join("catalog.bkey.json")),
            "--author-trust",
            &s(&dir.join("author.bpub.json")),
        ]))
        .unwrap();

        let mirror = dir.join("mirror");
        cmd_pkg(&args_of(&[
            "catalog-export",
            &s(&catalog),
            "-o",
            &s(&mirror),
        ]))
        .unwrap();

        // Consumer project: copy trust files in, then declare the dep relative to the manifest.
        let consumer = dir.join("consumer");
        std::fs::create_dir_all(&consumer).unwrap();
        std::fs::copy(
            dir.join("catalog.bpub.json"),
            consumer.join("catalog.bpub.json"),
        )
        .unwrap();
        std::fs::copy(
            dir.join("author.bpub.json"),
            consumer.join("author.bpub.json"),
        )
        .unwrap();

        let author_fp = author_pk_file.pubkey_sha256.clone();
        let manifest_json = serde_json::json!({
            "schema_version": 1,
            "name": "consumer",
            "store": ".binaric",
            "roots": {},
            "pkg-deps": [{
                "package": format!("{author_fp}/pkg"),
                "indexes": ["../mirror"],
                "catalog_trust": ["catalog.bpub.json"],
                "author_trust": ["author.bpub.json"]
            }]
        });
        let manifest_path = consumer.join("binaric.json");
        std::fs::write(
            &manifest_path,
            serde_json::to_string_pretty(&manifest_json).unwrap(),
        )
        .unwrap();

        cmd_pkg(&args_of(&["sync", "--manifest", &s(&manifest_path)])).unwrap();

        // The dep landed in the manifest store under the default namespace (the package name).
        let store2 = Store::open(consumer.join(".binaric")).unwrap();
        let h = store2.resolve_name("pkg/inc").unwrap();
        let prog = store2.get(h).unwrap();
        let results = crate::interp::exec_with_resolver(
            &prog,
            vec![crate::interp::HostArg::I64(41)],
            &mut crate::interp::RecordingHost::default(),
            &store2,
            10_000,
        )
        .unwrap();
        assert_eq!(results, vec![crate::interp::HostResult::I64(42)]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Fixture: installed seq 1 ("add", pure) in `store`, plus a catalog serving `recs`.
    struct UpdEnv {
        dir: PathBuf,
        store_dir: PathBuf,
        config: PathBuf,
        fp: String,
    }

    fn upd_env(
        name: &str,
        installed_seq: u64,
        catalog: &[(u64, &str, &Program)],
        accepted: Option<u64>,
    ) -> UpdEnv {
        let dir = temp_dir(name);
        let (cat_author, cat_sk) = make_author(ALG_ED25519);
        let (author, sk) = make_author(ALG_ED25519);
        let fp = author.pubkey_sha256();
        let cat_pub = write_author_pub(&dir.join("cat.bpub.json"), &cat_author);
        let auth_pub = write_author_pub(&dir.join("a.bpub.json"), &author);
        let base = pure_arith_program(PrimOp::Add);
        let (_raw0, b0) = bundle_for(&author, &sk, &[("add", &base)]);
        let installed = make_signed_record(&b0, &author, &sk, "pkg", installed_seq);
        let store_dir = dir.join("store");
        import_bundle_with_record(
            &b0,
            &installed,
            std::slice::from_ref(&auth_pub),
            &store_dir,
            None,
            false,
        )
        .unwrap();
        let store = Store::open(&store_dir).unwrap();
        if let Some(a) = accepted {
            let mut heads = HeadsState {
                format: PKG_HEADS_FORMAT.to_string(),
                ..Default::default()
            };
            heads.accepted_seq.insert(format!("{fp}/pkg"), a);
            save_heads(&store, &heads).unwrap();
        }
        let catalog_dir = dir.join("catalog");
        let mut recs = Vec::new();
        for (seq, root, prog) in catalog {
            let (raw, b) = bundle_for(&author, &sk, &[(root, prog)]);
            recs.push(make_signed_record(&b, &author, &sk, "pkg", *seq));
            put_bundle(&catalog_dir, &b.bundle_id, &raw);
        }
        write_catalog(&catalog_dir, &cat_author, &cat_sk, 1, None, &recs, &[]);
        let config = dir.join("cfg.json");
        write_config(&config, &[&catalog_dir], &[], &cat_pub, &auth_pub);
        UpdEnv {
            dir,
            store_dir,
            config,
            fp,
        }
    }

    fn run_check(env: &UpdEnv, sel_suffix: &str, extra: &[&str]) -> Result<(), String> {
        let sel = format!("{}/pkg{sel_suffix}", env.fp);
        let mut a = vec![
            sel,
            "--store".to_string(),
            s(&env.store_dir),
            "--config".to_string(),
            s(&env.config),
        ];
        a.extend(extra.iter().map(|x| x.to_string()));
        cmd_check_update(&a)
    }

    #[test]
    fn check_update_enforces_policy_on_candidate_bundle() {
        let io = io_program();
        let env = upd_env("upd-policy", 1, &[(2, "io", &io)], None);
        run_check(&env, "", &[]).unwrap();
        let policy = env.dir.join("policy.json");
        deny_all_policy(&policy);
        let err = run_check(&env, "", &["--policy", &s(&policy)]).unwrap_err();
        assert!(err.contains("device policy"), "{err}");
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    #[test]
    fn check_update_honors_at_seq_and_errors_on_refusal() {
        let sub = pure_arith_program(PrimOp::Sub);
        let io = io_program();
        // seq 2 is fine; seq 3 widens "add" to IO.
        let env = upd_env("upd-atseq", 1, &[(2, "add", &sub), (3, "add", &io)], None);
        // Newest (3) is refused -> non-zero.
        let err = run_check(&env, "", &[]).unwrap_err();
        assert!(err.contains("refused"), "{err}");
        // Pinning @2 skips the widening candidate.
        run_check(&env, "@2", &[]).unwrap();
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    #[test]
    fn check_update_reports_rollback_and_up_to_date() {
        let sub = pure_arith_program(PrimOp::Sub);
        // Installed seq 2, accepted 2, catalog only offers seq 1 -> rollback is flagged.
        let env = upd_env("upd-rollback", 2, &[(1, "add", &sub)], Some(2));
        let err = run_check(&env, "", &[]).unwrap_err();
        assert!(err.contains("must exceed"), "{err}");
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    #[test]
    fn check_update_up_to_date_when_newest_is_installed() {
        let add = pure_arith_program(PrimOp::Add);
        let env = upd_env("upd-uptodate", 1, &[(1, "add", &add)], None);
        run_check(&env, "", &[]).unwrap();
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    fn write_sample_directory(dir: &Path, format: &str) {
        let v1 = dir.join("v1");
        std::fs::create_dir_all(&v1).unwrap();
        let doc = serde_json::json!({
            "format": format,
            "generated_at": "2026-12-21T00:00:00Z",
            "cell_count": 3,
            "cells": [
                {
                    "cell": "jwt_sign_eddsa",
                    "package": "binaric-auth-crypto",
                    "seq": 1,
                    "author_fp": "aaa",
                    "bundle_id": "111",
                    "license": "MIT",
                    "summary": "Auth crypto",
                    "keywords": ["jwt", "eddsa"],
                    "args": ["(cap key:ed25519)", "str"],
                    "results": ["(cap key:ed25519)", "bool", "str"],
                    "signature": "((cap key:ed25519), str) -> ((cap key:ed25519), bool, str)",
                    "effects": ["crypto"],
                    "is_pure": false,
                    "entry_caps": ["key:ed25519"],
                    "mirror_url": "https://example.org/auth/",
                    "catalog_slug": "binaric-auth",
                    "catalog_fp": "ccc",
                    "author_key_url": "v1/keys/aaa/author.bpub.json",
                    "catalog_key_url": "v1/keys/aaa/binaric-auth.catalog.bpub.json",
                    "graph_url": "v1/graphs/aaa/binaric-auth-crypto/1.graph.json"
                },
                {
                    "cell": "base64url_decode",
                    "package": "binaric-auth-pure",
                    "seq": 2,
                    "author_fp": "bbb",
                    "bundle_id": "222",
                    "license": "MIT",
                    "summary": "Pure base64url decoder",
                    "keywords": ["base64", "decode"],
                    "args": ["str"],
                    "results": ["bool", "bytes"],
                    "signature": "(str) -> (bool, bytes)",
                    "effects": [],
                    "is_pure": true,
                    "entry_caps": [],
                    "mirror_url": "https://example.org/auth/",
                    "catalog_slug": "binaric-auth",
                    "catalog_fp": "ccc",
                    "author_key_url": "https://cdn.example.org/author.bpub.json",
                    "catalog_key_url": "v1/keys/bbb/binaric-auth.catalog.bpub.json",
                    "graph_url": "v1/graphs/bbb/binaric-auth-pure/2.graph.json"
                },
                {
                    "cell": "der_parse_tlv",
                    "package": "binaric-der",
                    "seq": 1,
                    "author_fp": "bbb",
                    "bundle_id": "333",
                    "license": "Apache-2.0",
                    "summary": null,
                    "keywords": ["asn1", "der"],
                    "args": ["bytes"],
                    "results": ["bool", "bytes"],
                    "signature": "(bytes) -> (bool, bytes)",
                    "effects": [],
                    "is_pure": true,
                    "entry_caps": [],
                    "mirror_url": "https://example.org/der/",
                    "catalog_slug": "binaric-der",
                    "catalog_fp": "ddd",
                    "author_key_url": "v1/keys/bbb/author.bpub.json",
                    "catalog_key_url": "v1/keys/bbb/binaric-der.catalog.bpub.json",
                    "graph_url": "v1/graphs/bbb/binaric-der/1.graph.json"
                }
            ]
        });
        std::fs::write(v1.join("cells.json"), serde_json::to_vec(&doc).unwrap()).unwrap();
    }

    #[test]
    fn directory_search_filters_and_resolves_urls() {
        let dir = temp_dir("dir-search");
        write_sample_directory(&dir, DIRECTORY_CELLS_FORMAT);
        let plain = dir.to_string_lossy().into_owned();
        let file_url = format!("file://{plain}");
        let suffix_url = format!("{plain}/v1/cells.json");

        // Local path, file:// URL, and /v1/cells.json suffix all normalize cleanly.
        for raw in [plain.as_str(), file_url.as_str(), suffix_url.as_str()] {
            let origin = normalize_directory_origin(raw);
            let filter = DirectorySearchFilter {
                query: None,
                author: None,
                name: None,
                license: None,
                args_csv: None,
                results_csv: None,
                effects: &[],
                effect_pure_only: false,
                caps: &[],
                limit: None,
            };
            let got = search_directory_cells(&origin, None, &filter).unwrap();
            let names: Vec<_> = got.iter().map(|m| m.cell.as_str()).collect();
            assert_eq!(
                names,
                vec!["jwt_sign_eddsa", "base64url_decode", "der_parse_tlv"],
                "raw={raw}"
            );
            // Relative key/graph URLs resolve against origin; absolute URLs stay untouched.
            assert_eq!(
                got[1].author_key_url.as_deref(),
                Some("https://cdn.example.org/author.bpub.json")
            );
            assert_eq!(
                got[1].catalog_key_url.as_deref(),
                Some(format!("{origin}/v1/keys/bbb/binaric-auth.catalog.bpub.json").as_str())
            );
            assert_eq!(
                got[1].graph_url.as_deref(),
                Some(format!("{origin}/v1/graphs/bbb/binaric-auth-pure/2.graph.json").as_str())
            );
            assert_eq!(got[1].selector, "bbb/binaric-auth-pure@2");
            assert!(got[1].is_pure);
            assert!(got[2].summary.is_none());
        }

        // Multi-word query + pure + args/results/license/author/name/limit filters.
        let origin = normalize_directory_origin(&plain);
        let q = DirectorySearchFilter {
            query: Some("base64 decode"),
            author: Some("bbb"),
            name: Some("binaric-auth-pure"),
            license: Some("MIT"),
            args_csv: Some("str"),
            results_csv: Some("bool, bytes"),
            effects: &["pure".to_string()],
            effect_pure_only: true,
            caps: &[],
            limit: Some(5),
        };
        let got = search_directory_cells(&origin, None, &q).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].cell, "base64url_decode");

        // Effect + cap filter.
        let eff = DirectorySearchFilter {
            query: None,
            author: None,
            name: None,
            license: None,
            args_csv: None,
            results_csv: None,
            effects: &["crypto".to_string()],
            effect_pure_only: false,
            caps: &["key:ed25519".to_string()],
            limit: None,
        };
        let got = search_directory_cells(&origin, None, &eff).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].cell, "jwt_sign_eddsa");
        assert!(!got[0].is_pure);

        // Limit truncates sorted output.
        let lim = DirectorySearchFilter {
            query: None,
            author: None,
            name: None,
            license: None,
            args_csv: None,
            results_csv: None,
            effects: &[],
            effect_pure_only: false,
            caps: &[],
            limit: Some(1),
        };
        let got = search_directory_cells(&origin, None, &lim).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].cell, "jwt_sign_eddsa");

        // cmd_search in directory mode must NOT create --store on disk.
        let ghost_store = dir.join("never-created-store");
        cmd_search(&[
            "base64".into(),
            "decode".into(),
            "--directory".into(),
            plain.clone(),
            "--pure".into(),
            "--store".into(),
            ghost_store.to_string_lossy().into_owned(),
            "--config".into(),
            dir.join("missing-cfg.json").to_string_lossy().into_owned(),
            "--json".into(),
        ])
        .unwrap();
        assert!(
            !ghost_store.exists(),
            "directory search must not create a .binaric store"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn directory_search_flag_errors_and_config_override() {
        let dir = temp_dir("dir-search-err");
        let missing_cfg = dir.join("missing.json").to_string_lossy().into_owned();
        let plain = dir.to_string_lossy().into_owned();

        // --directory + --index rejected.
        let err = cmd_search(&[
            "--directory".into(),
            plain.clone(),
            "--index".into(),
            "https://example.org".into(),
            "--config".into(),
            missing_cfg.clone(),
        ])
        .unwrap_err();
        assert!(
            err.contains("cannot combine --directory and --index"),
            "{err}"
        );

        // --trust without --index rejected in directory mode.
        let err = cmd_search(&[
            "--directory".into(),
            plain.clone(),
            "--trust".into(),
            dir.join("cat.bpub.json").to_string_lossy().into_owned(),
            "--config".into(),
            missing_cfg.clone(),
        ])
        .unwrap_err();
        assert!(err.contains("--trust"), "{err}");

        // --pure + --effect io rejected.
        let err = cmd_search(&[
            "--pure".into(),
            "--effect".into(),
            "io".into(),
            "--config".into(),
            missing_cfg.clone(),
        ])
        .unwrap_err();
        assert!(err.contains("pure"), "{err}");

        // Invalid --limit rejected.
        let err = cmd_search(&[
            "--limit".into(),
            "nope".into(),
            "--config".into(),
            missing_cfg.clone(),
        ])
        .unwrap_err();
        assert!(err.contains("--limit"), "{err}");

        // Unexpected format rejected.
        write_sample_directory(&dir, "wrong-format/99");
        let err = search_directory_cells(
            &plain,
            None,
            &DirectorySearchFilter {
                query: None,
                author: None,
                name: None,
                license: None,
                args_csv: None,
                results_csv: None,
                effects: &[],
                effect_pure_only: false,
                caps: &[],
                limit: None,
            },
        )
        .unwrap_err();
        assert!(err.contains("unexpected directory cells format"), "{err}");

        // Precedence helper: cli > env > config > DEFAULT_DIRECTORY_URL.
        assert_eq!(
            resolve_directory_origin(
                Some("https://a.example/"),
                Some("https://b.example"),
                Some("https://c.example")
            ),
            "https://a.example"
        );
        assert_eq!(
            resolve_directory_origin(
                None,
                Some("https://b.example/v1/cells.json"),
                Some("https://c.example")
            ),
            "https://b.example"
        );
        assert_eq!(
            resolve_directory_origin(None, Some("   "), Some("https://c.example/")),
            "https://c.example"
        );
        assert_eq!(
            resolve_directory_origin(None, None, None),
            DEFAULT_DIRECTORY_URL
        );

        // pkg-config.json `directory` override (relative path resolved against config dir).
        let sub = dir.join("canon");
        write_sample_directory(&sub, DIRECTORY_CELLS_FORMAT);
        let cfg_path = dir.join("pkg-config.json");
        std::fs::write(
            &cfg_path,
            serde_json::json!({
                "format": PKG_CONFIG_FORMAT,
                "directory": "canon"
            })
            .to_string(),
        )
        .unwrap();
        let loaded = load_config(&cfg_path).unwrap();
        assert_eq!(
            loaded.directory.as_deref(),
            Some(sub.to_string_lossy().as_ref())
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn write_pin_fixture(
        root: &Path,
    ) -> (
        PathBuf,
        PathBuf,
        String,
        String,
        String,
        AuthorKey,
        AuthorKey,
    ) {
        let dir_root = root.join("directory");
        let mirror_root = root.join("mirror");
        let (raw, bundle, author, author_sk) = make_bundle(ALG_ED25519, true);
        let rec = make_signed_record(&bundle, &author, &author_sk, "demo-math", 1);
        let (cat, cat_sk) = make_author(ALG_ED25519);
        let bid_hex = hex32_lower(&bundle.bundle_id);
        let _head = write_catalog(
            &mirror_root,
            &cat,
            &cat_sk,
            1,
            None,
            &[rec],
            &[(bid_hex.as_str(), raw.as_slice())],
        );

        let author_fp = author.pubkey_sha256();
        let cat_fp = cat.pubkey_sha256();
        let keys_rel = format!("v1/keys/{author_fp}");
        std::fs::create_dir_all(dir_root.join(&keys_rel)).unwrap();
        let author_pub = BundlePubKeyFile {
            format: "binaric-pubkey-v1".into(),
            alg: alg_name(author.alg_id).unwrap().into(),
            alg_id: author.alg_id,
            pubkey_hex: encode_hex_bytes(&author.pubkey),
            pubkey_sha256: author_fp.clone(),
            disclosure_kem_alg: None,
            disclosure_kem_pubkey_hex: None,
            disclosure_kem_sha256: None,
        };
        let cat_pub = BundlePubKeyFile {
            format: "binaric-pubkey-v1".into(),
            alg: alg_name(cat.alg_id).unwrap().into(),
            alg_id: cat.alg_id,
            pubkey_hex: encode_hex_bytes(&cat.pubkey),
            pubkey_sha256: cat_fp.clone(),
            disclosure_kem_alg: None,
            disclosure_kem_pubkey_hex: None,
            disclosure_kem_sha256: None,
        };
        std::fs::write(
            dir_root.join(format!("{keys_rel}/author.bpub.json")),
            serde_json::to_vec_pretty(&author_pub).unwrap(),
        )
        .unwrap();
        std::fs::write(
            dir_root.join(format!("{keys_rel}/demo-math.catalog.bpub.json")),
            serde_json::to_vec_pretty(&cat_pub).unwrap(),
        )
        .unwrap();
        let mirror_url = format!("file://{}", mirror_root.to_string_lossy());
        let doc = serde_json::json!({
            "format": DIRECTORY_CELLS_FORMAT,
            "generated_at": "2026-12-22T00:00:00Z",
            "cell_count": 1,
            "cells": [
                {
                    "cell": "add",
                    "package": "demo-math",
                    "seq": 1,
                    "author_fp": author_fp,
                    "bundle_id": bid_hex,
                    "license": "MIT",
                    "summary": "Pure arithmetic",
                    "keywords": ["math"],
                    "args": ["i64", "i64"],
                    "results": ["i64"],
                    "signature": "(i64, i64) -> (i64)",
                    "effects": [],
                    "is_pure": true,
                    "entry_caps": [],
                    "mirror_url": mirror_url,
                    "catalog_slug": "demo-math",
                    "catalog_fp": cat_fp,
                    "author_key_url": format!("{keys_rel}/author.bpub.json"),
                    "catalog_key_url": format!("{keys_rel}/demo-math.catalog.bpub.json"),
                }
            ]
        });
        std::fs::write(
            dir_root.join("v1/cells.json"),
            serde_json::to_vec_pretty(&doc).unwrap(),
        )
        .unwrap();
        (
            dir_root,
            mirror_root,
            author_fp,
            cat_fp,
            mirror_url,
            author,
            cat,
        )
    }

    #[test]
    fn pkg_pin_end_to_end_sync_and_idempotent() {
        let root = temp_dir("pin-e2e");
        let (dir_root, _mirror, author_fp, cat_fp, _mirror_url, _author, _cat) =
            write_pin_fixture(&root);
        let proj = root.join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        let manifest_path = proj.join("binaric.json");
        let store_path = proj.join(".binaric");
        std::fs::write(
            &manifest_path,
            serde_json::json!({
                "schema_version": 1,
                "name": "consumer",
                "license": "MIT",
                "copyright": ["Copyright (c) 2026 Test"],
                "store": ".binaric",
                "roots": {"main": "main"},
                "targets": {}
            })
            .to_string(),
        )
        .unwrap();

        let dir_arg = dir_root.to_string_lossy().into_owned();
        let manifest_arg = manifest_path.to_string_lossy().into_owned();
        let store_arg = store_path.to_string_lossy().into_owned();

        // Pin by package name, update manifest, and sync into store.
        cmd_pin(&[
            "demo-math".into(),
            "--directory".into(),
            dir_arg.clone(),
            "--manifest".into(),
            manifest_arg.clone(),
            "--namespace".into(),
            "math".into(),
            "--store".into(),
            store_arg.clone(),
            "--sync".into(),
            "--json".into(),
        ])
        .unwrap();

        let fp12 = &author_fp[..12];
        assert!(proj.join(format!("keys/{fp12}.author.bpub.json")).is_file());
        assert!(proj.join("keys/demo-math.catalog.bpub.json").is_file());
        let loaded = crate::project::load_manifest(&manifest_path).unwrap();
        assert_eq!(loaded.pkg_deps.len(), 1);
        assert_eq!(
            loaded.pkg_deps[0].package,
            format!("{author_fp}/demo-math@1")
        );
        assert_eq!(loaded.pkg_deps[0].namespace.as_deref(), Some("math"));
        let store = Store::open(&store_path).unwrap();
        assert!(store.resolve_name("math/add").is_ok());

        // Idempotent re-pin replaces in place instead of duplicating pkg-deps.
        cmd_pin(&[
            "demo-math".into(),
            "--directory".into(),
            dir_arg.clone(),
            "--manifest".into(),
            manifest_arg.clone(),
            "--namespace".into(),
            "math".into(),
        ])
        .unwrap();
        let loaded2 = crate::project::load_manifest(&manifest_path).unwrap();
        assert_eq!(loaded2.pkg_deps.len(), 1);

        // Pin by cell name without manifest + --sync imports directly into store.
        let solo = root.join("solo");
        std::fs::create_dir_all(&solo).unwrap();
        let solo_store = solo.join(".binaric");
        let solo_keys = solo.join("keys");
        cmd_pin(&[
            "add".into(),
            "--directory".into(),
            dir_arg.clone(),
            "--keys-dir".into(),
            solo_keys.to_string_lossy().into_owned(),
            "--namespace".into(),
            "m2".into(),
            "--store".into(),
            solo_store.to_string_lossy().into_owned(),
            "--sync".into(),
        ])
        .unwrap();
        assert!(Store::open(&solo_store)
            .unwrap()
            .resolve_name("m2/add")
            .is_ok());
        assert_eq!(
            verify_pubkey_bytes(
                &std::fs::read(solo_keys.join("demo-math.catalog.bpub.json")).unwrap(),
                &cat_fp
            )
            .unwrap()
            .pubkey_sha256,
            cat_fp
        );

        // --dep-json + --json rejected together.
        let err = cmd_search(&[
            "--directory".into(),
            dir_arg.clone(),
            "--json".into(),
            "--dep-json".into(),
        ])
        .unwrap_err();
        assert!(
            err.contains("cannot combine --json and --dep-json"),
            "{err}"
        );

        // --dep-json succeeds without creating a store.
        let ghost = root.join("ghost-store");
        cmd_search(&[
            "add".into(),
            "--directory".into(),
            dir_arg,
            "--store".into(),
            ghost.to_string_lossy().into_owned(),
            "--dep-json".into(),
        ])
        .unwrap();
        assert!(!ghost.exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn pkg_pin_rejects_tampered_key_and_conflicting_anchor() {
        let root = temp_dir("pin-neg");
        let (dir_root, _mirror, author_fp, _cat_fp, _mirror_url, _author, _cat) =
            write_pin_fixture(&root);
        let proj = root.join("proj");
        let keys_dir = proj.join("keys");
        std::fs::create_dir_all(&keys_dir).unwrap();

        // Write a conflicting pinned key (different pubkey) first.
        let (other, _) = make_author(ALG_ED25519);
        let fp12 = &author_fp[..12];
        let other_pub = BundlePubKeyFile {
            format: "binaric-pubkey-v1".into(),
            alg: alg_name(other.alg_id).unwrap().into(),
            alg_id: other.alg_id,
            pubkey_hex: encode_hex_bytes(&other.pubkey),
            pubkey_sha256: other.pubkey_sha256(),
            disclosure_kem_alg: None,
            disclosure_kem_pubkey_hex: None,
            disclosure_kem_sha256: None,
        };
        let conflict_path = keys_dir.join(format!("{fp12}.author.bpub.json"));
        std::fs::write(&conflict_path, serde_json::to_vec(&other_pub).unwrap()).unwrap();
        let dir_arg = dir_root.to_string_lossy().into_owned();
        let err = cmd_pin(&[
            "demo-math".into(),
            "--directory".into(),
            dir_arg.clone(),
            "--keys-dir".into(),
            keys_dir.to_string_lossy().into_owned(),
        ])
        .unwrap_err();
        assert!(err.contains("refusing to overwrite"), "{err}");

        // Tamper the directory's author key bytes so SHA-256 no longer matches author_fp.
        let clean_keys = root.join("clean_keys");
        std::fs::write(
            dir_root.join(format!("v1/keys/{author_fp}/author.bpub.json")),
            serde_json::to_vec(&other_pub).unwrap(),
        )
        .unwrap();
        let err = cmd_pin(&[
            "demo-math".into(),
            "--directory".into(),
            dir_arg,
            "--keys-dir".into(),
            clean_keys.to_string_lossy().into_owned(),
        ])
        .unwrap_err();
        assert!(err.contains("author key verification failed"), "{err}");
        assert!(!clean_keys.exists(), "must not write keys on failed verify");

        let _ = std::fs::remove_dir_all(&root);
    }
}
