// Copyright (c) 2026 Creative Artistic Technology Camp

use crate::hash::{
    decode_and_verify_canonical, CommittedProgram, DecodeError, HASH_FORMAT_VERSION,
};
use crate::interp::SubgraphResolver;
use crate::ir::{EffectMask, NodeKind, SubgraphHash, Type};
use crate::sexpr::DebugVarNames;
use crate::store::{Manifest, Store, StoreError};
use binaric_crypto_rt::{
    alg_name, ed25519_keygen, mldsa87_keygen, mlkem1024_keygen, sha256_digest, sign_bundle_id,
    verify_bundle_id, ML_KEM_1024_DK_LEN, ML_KEM_1024_EK_LEN,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

pub const BUNDLE_MAGIC: [u8; 8] = *b"BINARIC\0";
pub const BUNDLE_VERSION: u16 = 1;
pub const BUNDLE_ID_DOMAIN: &[u8] = b"binaric-bundle-v1";

pub const SEC_ROOTS: u16 = 0x0001;
pub const SEC_INDEX: u16 = 0x0002;
pub const SEC_OBJECTS: u16 = 0x0003;
pub const SEC_IMPORTS: u16 = 0x0004;

pub const SEC_NAMES: u16 = 0x8001;
pub const SEC_SIGNATURES: u16 = 0x8002;
pub const SEC_BUILDS: u16 = 0x8003;
pub const SEC_META: u16 = 0x8004;
pub const SEC_PROVENANCE: u16 = 0x8005;
pub const SEC_DEBUG_NAMES: u16 = 0x8006;

pub const PROVENANCE_SECTION_FORMAT_V2: &str = "binaric-bundle-provenance/2";

pub const SIG_ALG_ED25519: u16 = 1;
pub const SIG_ALG_ML_DSA_87: u16 = 2;
/// The only `disclosure_kem_alg` of key files.
pub const DISCLOSURE_KEM_ALG: &str = "ml-kem-1024";

const MAX_SECTIONS: usize = 64;
const MAX_BUNDLE_STRING_LEN: usize = 64 * 1024;
const MAX_BUNDLE_SIG_BYTES: usize = 64 * 1024;
const MAX_PROVENANCE_SECTION_BYTES: usize = 4 * 1024 * 1024;
const MAX_PROVENANCE_PACKAGES: usize = 256;

pub fn is_bundle_bytes(bytes: &[u8]) -> bool {
    bytes.len() >= BUNDLE_MAGIC.len() && bytes[..BUNDLE_MAGIC.len()] == BUNDLE_MAGIC
}

pub fn is_critical_section(kind: u16) -> bool {
    (kind & 0x8000) == 0
}

fn section_label(kind: u16) -> String {
    match kind {
        SEC_ROOTS => "roots".to_string(),
        SEC_INDEX => "index".to_string(),
        SEC_OBJECTS => "objects".to_string(),
        SEC_IMPORTS => "imports".to_string(),
        SEC_NAMES => "names".to_string(),
        SEC_SIGNATURES => "signatures".to_string(),
        SEC_BUILDS => "builds".to_string(),
        SEC_META => "meta".to_string(),
        SEC_PROVENANCE => "provenance".to_string(),
        SEC_DEBUG_NAMES => "debug_names".to_string(),
        other => format!("0x{other:04x}"),
    }
}

fn default_origin_verification() -> String {
    "unverified".to_string()
}

/// Origin metadata describing which external signed Canon package supplied a sealed cell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CellOrigin {
    pub kind: String,
    pub package: String,
    pub seq: u64,
    pub author_fingerprint: String,
    pub bundle_id: String,
    pub license: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imported_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirror_url: Option<String>,
    #[serde(default = "default_origin_verification")]
    pub verification: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted: Option<bool>,
}

impl CellOrigin {
    pub fn is_verified(&self) -> bool {
        self.verification == "verified"
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddedPackageProof {
    pub record: crate::pkg::SignedPackageRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirror_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProvenanceSectionV2 {
    format: String,
    #[serde(default)]
    packages: Vec<EmbeddedPackageProof>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    unverified_claims: BTreeMap<String, CellOrigin>,
}

pub struct StoreProvenance {
    pub origins: BTreeMap<SubgraphHash, CellOrigin>,
    pub author_keys: BTreeMap<SubgraphHash, TrustedPubKey>,
    pub packages: Vec<EmbeddedPackageProof>,
    pub unverified_claims: BTreeMap<SubgraphHash, CellOrigin>,
    pub has_invalid: bool,
}

/// Collects package provenance and embedded cryptographic proofs for objects in `objects`,
/// tagging both directly imported roots and their transitive package-internal callees from
/// `.binaric/provenance/`.
pub fn collect_store_provenance_detailed(
    store: &Store,
    objects: &BTreeMap<SubgraphHash, CommittedProgram>,
) -> StoreProvenance {
    let mut entries = crate::pkg::load_all_provenance(store).unwrap_or_default();
    if entries.is_empty() {
        return StoreProvenance {
            origins: BTreeMap::new(),
            author_keys: BTreeMap::new(),
            packages: Vec::new(),
            unverified_claims: BTreeMap::new(),
            has_invalid: false,
        };
    }
    entries.sort_by(|a, b| {
        (
            &a.package_name,
            a.seq,
            &a.author_fingerprint,
            &a.imported_root,
        )
            .cmp(&(
                &b.package_name,
                b.seq,
                &b.author_fingerprint,
                &b.imported_root,
            ))
    });

    let mut origins: BTreeMap<SubgraphHash, CellOrigin> = BTreeMap::new();
    let mut author_keys: BTreeMap<SubgraphHash, TrustedPubKey> = BTreeMap::new();
    let mut packages: Vec<EmbeddedPackageProof> = Vec::new();
    let mut unverified_claims: BTreeMap<SubgraphHash, CellOrigin> = BTreeMap::new();
    let mut seen_packages: BTreeSet<(String, String, u64, [u8; 32])> = BTreeSet::new();
    let mut has_invalid = false;
    let mut verified_queue = VecDeque::new();
    let mut unverified_queue = VecDeque::new();

    for entry in entries {
        let Ok(h) = SubgraphHash::from_hex(&entry.target_hash) else {
            continue;
        };
        if !objects.contains_key(&h) {
            continue;
        }
        let mirror_url = (!entry.mirror_url.is_empty()).then_some(entry.mirror_url.clone());
        if let Some(rec) = entry.record {
            let sig_ok = matches!(crate::pkg::verify_record(&rec), Ok(true));
            let root_matches = rec.root_hashes.get(&entry.imported_root) == Some(&h.0);
            let fp = rec.author.pubkey_sha256();
            let fp_matches = fp == entry.author_fingerprint;
            let verified = sig_ok && root_matches && fp_matches;
            if !verified {
                has_invalid = true;
            }
            let origin = CellOrigin {
                kind: "package".to_string(),
                package: rec.name.clone(),
                seq: rec.seq,
                author_fingerprint: fp.clone(),
                bundle_id: encode_hex_bytes(&rec.bundle_id),
                license: rec.license.clone(),
                imported_root: Some(entry.imported_root.clone()),
                mirror_url: mirror_url.clone(),
                verification: if verified {
                    "verified".to_string()
                } else {
                    "invalid".to_string()
                },
                trusted: None,
            };
            let should_insert = match origins.get(&h) {
                None => true,
                Some(existing) => existing.verification == "unverified",
            };
            if should_insert {
                origins.insert(h, origin);
                unverified_claims.remove(&h);
            }
            if verified {
                author_keys.entry(h).or_insert_with(|| TrustedPubKey {
                    alg: rec.author.alg_id,
                    pubkey: rec.author.pubkey.clone(),
                });
                verified_queue.push_back(h);
            }
            let pkg_key = (fp, rec.name.clone(), rec.seq, rec.bundle_id);
            if seen_packages.insert(pkg_key) {
                packages.push(EmbeddedPackageProof {
                    record: rec,
                    mirror_url,
                });
            }
        } else {
            let origin = CellOrigin {
                kind: "package".to_string(),
                package: entry.package_name,
                seq: entry.seq,
                author_fingerprint: entry.author_fingerprint,
                bundle_id: entry.bundle_id,
                license: entry.license,
                imported_root: Some(entry.imported_root),
                mirror_url,
                verification: "unverified".to_string(),
                trusted: None,
            };
            if let std::collections::btree_map::Entry::Vacant(slot) = origins.entry(h) {
                slot.insert(origin.clone());
                unverified_claims.entry(h).or_insert(origin);
                unverified_queue.push_back(h);
            }
        }
    }

    while let Some(curr) = verified_queue.pop_front() {
        let origin = origins[&curr].clone();
        let author_key = author_keys.get(&curr).cloned();
        let Some(prog) = objects.get(&curr) else {
            continue;
        };
        for dep in prog.program.call_targets() {
            if objects.contains_key(&dep) && !origins.contains_key(&dep) {
                let mut inherited = origin.clone();
                inherited.imported_root = None;
                origins.insert(dep, inherited);
                if let Some(ref k) = author_key {
                    author_keys.insert(dep, k.clone());
                }
                verified_queue.push_back(dep);
            }
        }
    }

    while let Some(curr) = unverified_queue.pop_front() {
        let origin = origins[&curr].clone();
        let Some(prog) = objects.get(&curr) else {
            continue;
        };
        for dep in prog.program.call_targets() {
            if objects.contains_key(&dep) && !origins.contains_key(&dep) {
                let mut inherited = origin.clone();
                inherited.imported_root = None;
                origins.insert(dep, inherited.clone());
                unverified_claims.entry(dep).or_insert(inherited);
                unverified_queue.push_back(dep);
            }
        }
    }

    packages.sort_by(|a, b| {
        (
            &a.record.name,
            a.record.seq,
            a.record.author.pubkey_sha256(),
            a.record.bundle_id,
        )
            .cmp(&(
                &b.record.name,
                b.record.seq,
                b.record.author.pubkey_sha256(),
                b.record.bundle_id,
            ))
    });

    StoreProvenance {
        origins,
        author_keys,
        packages,
        unverified_claims,
        has_invalid,
    }
}

/// Collects package provenance for objects in `objects`, tagging both directly imported roots and
/// their transitive package-internal callees from `.binaric/provenance/`.
pub fn collect_store_provenance(
    store: &Store,
    objects: &BTreeMap<SubgraphHash, CommittedProgram>,
) -> BTreeMap<SubgraphHash, CellOrigin> {
    collect_store_provenance_detailed(store, objects).origins
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootImports {
    pub contracts: Vec<String>,
    pub entry_caps: Vec<String>,
    pub effects: EffectMask,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleRoot {
    pub name: String,
    pub hash: SubgraphHash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleNameEntry {
    pub name: String,
    pub hash: SubgraphHash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleIndexEntry {
    pub hash: SubgraphHash,
    pub offset: u64,
    pub len: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleSignature {
    pub alg: u16,
    pub pubkey: Vec<u8>,
    pub sig: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureVerdict {
    Valid,
    Invalid,
    UnknownAlg,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedSignature {
    pub alg: u16,
    pub alg_name: String,
    pub pubkey: Vec<u8>,
    pub pubkey_sha256: String,
    pub verdict: SignatureVerdict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedPubKey {
    pub alg: u16,
    pub pubkey: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleKeyFile {
    pub format: String,
    pub alg: String,
    pub alg_id: u16,
    pub pubkey_hex: String,
    pub pubkey_sha256: String,
    pub seckey_hex: String,
    /// v0.25: optional ML-KEM-1024 decapsulation key for private disclosure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disclosure_kem_seckey_hex: Option<String>,
}

impl Drop for BundleKeyFile {
    fn drop(&mut self) {
        self.seckey_hex.zeroize();
        self.disclosure_kem_seckey_hex.zeroize();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundlePubKeyFile {
    pub format: String,
    pub alg: String,
    pub alg_id: u16,
    pub pubkey_hex: String,
    pub pubkey_sha256: String,
    /// v0.25: optional ML-KEM-1024 encapsulation key for private disclosure. The three
    /// `disclosure_kem_*` fields are either all present or all absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disclosure_kem_alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disclosure_kem_pubkey_hex: Option<String>,
    /// Lowercase hex SHA-256 of the encapsulation key bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disclosure_kem_sha256: Option<String>,
}

impl BundlePubKeyFile {
    /// The validated disclosure encapsulation key, or `None` when the file has none.
    pub fn disclosure_kem_pubkey(&self) -> Result<Option<Vec<u8>>, BundleError> {
        let invalid = |m: &str| BundleError::InvalidArgument(format!("disclosure KEM key: {m}"));
        let (alg, hex, digest) = match (
            &self.disclosure_kem_alg,
            &self.disclosure_kem_pubkey_hex,
            &self.disclosure_kem_sha256,
        ) {
            (None, None, None) => return Ok(None),
            (Some(a), Some(h), Some(d)) => (a, h, d),
            _ => return Err(invalid("incomplete disclosure_kem_* fields")),
        };
        if alg != DISCLOSURE_KEM_ALG {
            return Err(invalid("unsupported disclosure_kem_alg"));
        }
        let ek = decode_hex_bytes(hex).map_err(BundleError::InvalidArgument)?;
        if ek.len() != ML_KEM_1024_EK_LEN {
            return Err(invalid("wrong public key length"));
        }
        if *digest != encode_hex_bytes(&sha256_digest(&ek)) {
            return Err(invalid(
                "disclosure_kem_sha256 does not match sha256(pubkey)",
            ));
        }
        Ok(Some(ek))
    }

    pub fn to_trusted(&self) -> Result<TrustedPubKey, BundleError> {
        if self.format != "binaric-pubkey-v1" {
            return Err(BundleError::InvalidArgument(format!(
                "unexpected public key format '{}'",
                self.format
            )));
        }
        let pubkey = decode_hex_bytes(&self.pubkey_hex).map_err(BundleError::InvalidArgument)?;
        Ok(TrustedPubKey {
            alg: self.alg_id,
            pubkey,
        })
    }
}

impl BundleKeyFile {
    /// The length-checked disclosure decapsulation key, or `None` when the file has none.
    pub fn disclosure_kem_seckey(&self) -> Result<Option<Zeroizing<Vec<u8>>>, BundleError> {
        let Some(hex) = &self.disclosure_kem_seckey_hex else {
            return Ok(None);
        };
        // The decode error is dropped: it would quote bytes of the secret.
        let dk = Zeroizing::new(decode_hex_bytes(hex).map_err(|_| {
            BundleError::InvalidArgument("disclosure KEM secret key: invalid hex".to_string())
        })?);
        if dk.len() != ML_KEM_1024_DK_LEN {
            return Err(BundleError::InvalidArgument(
                "disclosure KEM secret key: wrong length".to_string(),
            ));
        }
        Ok(Some(dk))
    }

    #[allow(clippy::type_complexity)]
    pub fn decoded_keys(&self) -> Result<(u16, Vec<u8>, Zeroizing<Vec<u8>>), BundleError> {
        if self.format != "binaric-key-v1" {
            return Err(BundleError::InvalidArgument(format!(
                "unexpected secret key format '{}'",
                self.format
            )));
        }
        let pubkey = decode_hex_bytes(&self.pubkey_hex).map_err(BundleError::InvalidArgument)?;
        let seckey = Zeroizing::new(
            decode_hex_bytes(&self.seckey_hex).map_err(BundleError::InvalidArgument)?,
        );
        Ok((self.alg_id, pubkey, seckey))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    pub objects_imported: usize,
    pub roots_mapped: BTreeMap<String, SubgraphHash>,
    pub names_mapped: BTreeMap<String, SubgraphHash>,
    pub skipped_identical: Vec<String>,
    pub namespaced: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleInspectRoot {
    pub name: String,
    pub hash: SubgraphHash,
    pub imports: RootImports,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleInspectReport {
    pub bundle_id: String,
    pub bundle_version: u16,
    pub hash_version: u32,
    pub file_bytes: usize,
    pub object_count: usize,
    pub objects_bytes: usize,
    pub roots: Vec<BundleInspectRoot>,
    pub names: Vec<BundleNameEntry>,
    pub sidecars_present: Vec<String>,
    pub signature_status: String,
    pub provenance_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum BundleError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("invalid bundle magic (expected BINARIC\\0)")]
    InvalidMagic,
    #[error("unsupported bundle version {found} (expected {expected})")]
    UnsupportedBundleVersion { found: u16, expected: u16 },
    #[error("unsupported hash_version {found} in bundle (expected {expected})")]
    UnsupportedHashVersion { found: u32, expected: u32 },
    #[error("container hygiene error: {0}")]
    Hygiene(String),
    #[error("unknown critical section 0x{0:04x}")]
    UnknownCriticalSection(u16),
    #[error("missing critical section {0}")]
    MissingCriticalSection(&'static str),
    #[error("object hash mismatch for #{hash}")]
    HashMismatch { hash: String },
    #[error("failed decoding object #{hash}: {source}")]
    ObjectDecode { hash: String, source: DecodeError },
    #[error("missing callee object #{target} referenced by #{caller}")]
    MissingCallee { caller: String, target: String },
    #[error("link mismatch in #{caller} calling #{target}: {reason}")]
    LinkMismatch {
        caller: String,
        target: String,
        reason: String,
    },
    #[error("call cycle detected involving #{0}")]
    CallCycle(String),
    #[error("unreachable object #{0} not reachable from ROOTS")]
    UnreachableObject(String),
    #[error("IMPORTS section mismatch against recomputed closure imports")]
    ImportsMismatch,
    #[error("untrusted or invalid bundle signature: {0}")]
    UntrustedSignature(String),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}

/// Computes canonical `IMPORTS` (contracts, entry caps in signature order with multiplicity,
/// and least-privilege effect mask) for `root` across its transitive call closure.
pub fn derive_root_imports(
    root: &CommittedProgram,
    resolver: &dyn SubgraphResolver,
) -> Result<RootImports, String> {
    let root_hash = SubgraphHash(root.hash);
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    let mut contracts = BTreeSet::new();
    let mut effects = EffectMask::PURE;

    visited.insert(root_hash);
    queue.push_back(root_hash);

    while let Some(curr) = queue.pop_front() {
        let owned: CommittedProgram;
        let prog = if curr == root_hash {
            root
        } else {
            owned = resolver
                .resolve(curr)
                .map_err(|e| format!("failed to resolve callee #{}: {e}", curr.to_hex()))?;
            if owned.hash != curr.0 {
                return Err(format!(
                    "callee hash mismatch: expected #{}, got #{}",
                    curr.to_hex(),
                    owned.hash_hex()
                ));
            }
            &owned
        };
        for node in prog.program.nodes.values() {
            match &node.kind {
                NodeKind::BedrockCall(id) => {
                    contracts.insert(id.contract_id().to_string());
                    effects = effects.union(id.effect());
                }
                NodeKind::PeriphCall { op, .. } => {
                    contracts.insert(op.contract_id().to_string());
                    effects = effects.union(op.effect());
                }
                NodeKind::ChanTyped { op, msg_ty } => {
                    contracts.insert(crate::hash::chan_typed_contract_id(*op, msg_ty));
                    effects = effects.union(op.effect());
                }
                NodeKind::Call { target, .. } => {
                    if visited.insert(*target) {
                        queue.push_back(*target);
                    }
                }
                // v0.9b: the task's graph is a dependency like a callee; spawning is SCHED.
                NodeKind::Spawn { target, .. } => {
                    effects = effects.union(EffectMask::SCHED);
                    if visited.insert(*target) {
                        queue.push_back(*target);
                    }
                }
                _ => {}
            }
        }
    }

    let entry_caps = entry_caps_from_program(root);

    Ok(RootImports {
        contracts: contracts.into_iter().collect(),
        entry_caps,
        effects,
    })
}

pub fn derive_root_imports_from_map(
    root_hash: SubgraphHash,
    objects: &BTreeMap<SubgraphHash, CommittedProgram>,
) -> Result<RootImports, String> {
    let root = objects
        .get(&root_hash)
        .ok_or_else(|| format!("missing root object #{}", root_hash.to_hex()))?;
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    let mut contracts = BTreeSet::new();
    let mut effects = EffectMask::PURE;

    visited.insert(root_hash);
    queue.push_back(root_hash);

    while let Some(curr) = queue.pop_front() {
        let prog = objects
            .get(&curr)
            .ok_or_else(|| format!("missing object #{}", curr.to_hex()))?;
        for node in prog.program.nodes.values() {
            match &node.kind {
                NodeKind::BedrockCall(id) => {
                    contracts.insert(id.contract_id().to_string());
                    effects = effects.union(id.effect());
                }
                NodeKind::PeriphCall { op, .. } => {
                    contracts.insert(op.contract_id().to_string());
                    effects = effects.union(op.effect());
                }
                NodeKind::ChanTyped { op, msg_ty } => {
                    contracts.insert(crate::hash::chan_typed_contract_id(*op, msg_ty));
                    effects = effects.union(op.effect());
                }
                NodeKind::Call { target, .. } => {
                    if visited.insert(*target) {
                        queue.push_back(*target);
                    }
                }
                // v0.9b: the task's graph is a dependency like a callee; spawning is SCHED.
                NodeKind::Spawn { target, .. } => {
                    effects = effects.union(EffectMask::SCHED);
                    if visited.insert(*target) {
                        queue.push_back(*target);
                    }
                }
                _ => {}
            }
        }
    }

    Ok(RootImports {
        contracts: contracts.into_iter().collect(),
        entry_caps: entry_caps_from_program(root),
        effects,
    })
}

fn entry_caps_from_program(prog: &CommittedProgram) -> Vec<String> {
    prog.program
        .regions
        .get(&prog.program.body)
        .map(|body| {
            body.args
                .iter()
                .filter_map(|ty| match ty {
                    Type::Cap(res) => Some(res.name().to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

pub fn encode_imports_section(imports: &[RootImports]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(imports.len() as u32).to_le_bytes());
    for imp in imports {
        out.extend_from_slice(&(imp.contracts.len() as u32).to_le_bytes());
        for c in &imp.contracts {
            out.extend_from_slice(&(c.len() as u32).to_le_bytes());
            out.extend_from_slice(c.as_bytes());
        }
        out.extend_from_slice(&(imp.entry_caps.len() as u32).to_le_bytes());
        for cap in &imp.entry_caps {
            out.extend_from_slice(&(cap.len() as u32).to_le_bytes());
            out.extend_from_slice(cap.as_bytes());
        }
        out.extend_from_slice(&imp.effects.bits().to_le_bytes());
    }
    out
}

fn encode_name_hash_section(entries: &[(String, SubgraphHash)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (name, hash) in entries {
        out.extend_from_slice(&(name.len() as u32).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&hash.0);
    }
    out
}

struct SecCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> SecCursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], BundleError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| BundleError::Hygiene("unexpected end of section".to_string()))?;
        if end > self.buf.len() {
            return Err(BundleError::Hygiene(
                "unexpected end of section".to_string(),
            ));
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn read_u16(&mut self) -> Result<u16, BundleError> {
        let s = self.read_slice(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, BundleError> {
        let s = self.read_slice(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, BundleError> {
        let s = self.read_slice(8)?;
        Ok(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_hash(&mut self) -> Result<SubgraphHash, BundleError> {
        let s = self.read_slice(32)?;
        let mut h = [0u8; 32];
        h.copy_from_slice(s);
        Ok(SubgraphHash(h))
    }

    fn read_nonempty_name(&mut self) -> Result<String, BundleError> {
        let len = self.read_u32()? as usize;
        if len == 0 {
            return Err(BundleError::Hygiene("empty name entry".to_string()));
        }
        if len > MAX_BUNDLE_STRING_LEN || len > self.remaining() {
            return Err(BundleError::Hygiene(format!("invalid name length {len}")));
        }
        let raw = self.read_slice(len)?;
        std::str::from_utf8(raw)
            .map(str::to_string)
            .map_err(|_| BundleError::Hygiene("invalid UTF-8 name entry".to_string()))
    }
}

fn parse_name_hash_section(
    bytes: &[u8],
    section_name: &'static str,
    require_non_empty: bool,
) -> Result<Vec<(String, SubgraphHash)>, BundleError> {
    let mut cur = SecCursor::new(bytes);
    let count = cur.read_u32()? as usize;
    if require_non_empty && count == 0 {
        return Err(BundleError::Hygiene(format!(
            "{section_name} must contain at least one entry"
        )));
    }
    // Min size per entry: 4 (len) + 1 (char) + 32 (hash) = 37 bytes.
    if count.saturating_mul(37) > cur.remaining() {
        return Err(BundleError::Hygiene(format!(
            "{section_name} count {count} exceeds section length"
        )));
    }
    let mut out = Vec::with_capacity(count);
    let mut prev: Option<String> = None;
    for _ in 0..count {
        let name = cur.read_nonempty_name()?;
        let hash = cur.read_hash()?;
        if let Some(ref p) = prev {
            if name.as_bytes() <= p.as_bytes() {
                return Err(BundleError::Hygiene(format!(
                    "{section_name} entries not strictly sorted and unique ('{name}' after '{p}')"
                )));
            }
        }
        prev = Some(name.clone());
        out.push((name, hash));
    }
    if cur.remaining() != 0 {
        return Err(BundleError::Hygiene(format!(
            "trailing {} byte(s) in {section_name}",
            cur.remaining()
        )));
    }
    Ok(out)
}

pub fn encode_hex_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, String> {
    let trimmed = hex.trim();
    if !trimmed.len().is_multiple_of(2) {
        return Err(format!("hex string has odd length {}", trimmed.len()));
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    for (i, pair) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(pair).map_err(|e| format!("invalid hex UTF-8: {e}"))?;
        let byte = u8::from_str_radix(s, 16)
            .map_err(|_| format!("invalid hex byte '{s}' at offset {i}"))?;
        out.push(byte);
    }
    Ok(out)
}

pub fn parse_sig_alg_name(name: &str) -> Result<u16, BundleError> {
    match name.trim().to_ascii_lowercase().as_str() {
        "ml-dsa-87" | "mldsa87" | "ml_dsa_87" => Ok(SIG_ALG_ML_DSA_87),
        "ed25519" => Ok(SIG_ALG_ED25519),
        other => Err(BundleError::InvalidArgument(format!(
            "unknown signature algorithm '{other}' (expected 'ml-dsa-87' or 'ed25519')"
        ))),
    }
}

pub fn write_keypair_files(
    prefix: &Path,
    alg: u16,
) -> Result<(BundleKeyFile, BundlePubKeyFile), BundleError> {
    write_keypair_files_with(prefix, alg, false)
}

/// [`write_keypair_files`], optionally adding an ML-KEM-1024 disclosure pair to the same files.
pub fn write_keypair_files_with(
    prefix: &Path,
    alg: u16,
    with_disclosure_kem: bool,
) -> Result<(BundleKeyFile, BundlePubKeyFile), BundleError> {
    let alg_str = alg_name(alg).ok_or_else(|| {
        BundleError::InvalidArgument(format!("unsupported keygen alg id 0x{alg:04x}"))
    })?;
    let (pubkey, seckey) = match alg {
        SIG_ALG_ML_DSA_87 => mldsa87_keygen().map_err(BundleError::InvalidArgument)?,
        SIG_ALG_ED25519 => ed25519_keygen(),
        _ => unreachable!(),
    };
    let pubkey_hex = encode_hex_bytes(&pubkey);
    let pubkey_sha256 = encode_hex_bytes(&sha256_digest(&pubkey));
    let seckey_hex = Zeroizing::new(encode_hex_bytes(&seckey));

    let mut sk_file = BundleKeyFile {
        format: "binaric-key-v1".to_string(),
        alg: alg_str.to_string(),
        alg_id: alg,
        pubkey_hex: pubkey_hex.clone(),
        pubkey_sha256: pubkey_sha256.clone(),
        seckey_hex: (*seckey_hex).clone(),
        disclosure_kem_seckey_hex: None,
    };
    let mut pk_file = BundlePubKeyFile {
        format: "binaric-pubkey-v1".to_string(),
        alg: alg_str.to_string(),
        alg_id: alg,
        pubkey_hex,
        pubkey_sha256,
        disclosure_kem_alg: None,
        disclosure_kem_pubkey_hex: None,
        disclosure_kem_sha256: None,
    };
    if with_disclosure_kem {
        let (ek, dk) = mlkem1024_keygen().map_err(BundleError::InvalidArgument)?;
        sk_file.disclosure_kem_seckey_hex = Some(encode_hex_bytes(&dk));
        pk_file.disclosure_kem_alg = Some(DISCLOSURE_KEM_ALG.to_string());
        pk_file.disclosure_kem_pubkey_hex = Some(encode_hex_bytes(&ek));
        pk_file.disclosure_kem_sha256 = Some(encode_hex_bytes(&sha256_digest(&ek)));
    }

    let base_str = prefix.display().to_string();
    let sk_path = Path::new(&format!("{base_str}.bkey.json")).to_path_buf();
    let pk_path = Path::new(&format!("{base_str}.bpub.json")).to_path_buf();
    if let Some(parent) = sk_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let sk_json = Zeroizing::new(
        serde_json::to_string_pretty(&sk_file)
            .map_err(|e| BundleError::InvalidArgument(e.to_string()))?,
    );
    let pk_json = serde_json::to_string_pretty(&pk_file)
        .map_err(|e| BundleError::InvalidArgument(e.to_string()))?;

    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&sk_path)?;
        f.write_all(sk_json.as_bytes())?;
    }
    #[cfg(not(unix))]
    {
        use std::io::Write as _;
        let mut f = std::fs::File::create(&sk_path)?;
        #[cfg(windows)]
        binaric_crypto_rt::os_private::restrict_to_user(&sk_path)?;
        f.write_all(sk_json.as_bytes())?;
    }
    std::fs::write(&pk_path, pk_json)?;
    Ok((sk_file, pk_file))
}

fn decode_base64_secret(input: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let cleaned = Zeroizing::new(
        input
            .bytes()
            .filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            .collect::<Vec<u8>>(),
    );
    if cleaned.is_empty() {
        return Err("empty base64 secret".to_string());
    }
    if cleaned.len() % 4 == 1 {
        return Err("invalid base64 length".to_string());
    }
    let mut vals: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(cleaned.len()));
    let mut pad = 0usize;
    for (idx, &b) in cleaned.iter().enumerate() {
        if b == b'=' {
            if idx + 2 < cleaned.len() {
                return Err("invalid base64 padding position".to_string());
            }
            pad += 1;
            continue;
        }
        if pad > 0 {
            return Err("invalid base64 padding position".to_string());
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err("invalid base64 character".to_string()),
        };
        vals.push(v);
    }
    if pad > 0 && cleaned.len() % 4 != 0 {
        return Err("invalid base64 length with '=' padding".to_string());
    }
    let mut out = Zeroizing::new(Vec::with_capacity((vals.len() * 3) / 4));
    let mut i = 0usize;
    while i + 4 <= vals.len() {
        let n = ((vals[i] as u32) << 18)
            | ((vals[i + 1] as u32) << 12)
            | ((vals[i + 2] as u32) << 6)
            | (vals[i + 3] as u32);
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
        i += 4;
    }
    match vals.len() - i {
        0 => {}
        2 => {
            if (vals[i + 1] & 0x0f) != 0 {
                return Err("non-zero base64 trailing pad bits".to_string());
            }
            let n = ((vals[i] as u32) << 18) | ((vals[i + 1] as u32) << 12);
            out.push(((n >> 16) & 0xff) as u8);
        }
        3 => {
            if (vals[i + 2] & 0x03) != 0 {
                return Err("non-zero base64 trailing pad bits".to_string());
            }
            let n = ((vals[i] as u32) << 18)
                | ((vals[i + 1] as u32) << 12)
                | ((vals[i + 2] as u32) << 6);
            out.push(((n >> 16) & 0xff) as u8);
            out.push(((n >> 8) & 0xff) as u8);
        }
        _ => return Err("invalid base64 tail quantum".to_string()),
    }
    Ok(out)
}

fn parse_key_payload(raw: &str, label: &str) -> Result<BundleKeyFile, BundleError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BundleError::InvalidArgument(format!(
            "invalid key '{label}': empty key payload"
        )));
    }
    let checked = |file: BundleKeyFile| {
        file.disclosure_kem_seckey()
            .map_err(|e| BundleError::InvalidArgument(format!("invalid key '{label}': {e}")))?;
        Ok(file)
    };
    if trimmed.starts_with('{') {
        return serde_json::from_str(trimmed)
            .map_err(|e| BundleError::InvalidArgument(format!("invalid key file '{label}': {e}")))
            .and_then(checked);
    }
    let decoded = decode_base64_secret(trimmed).map_err(|e| {
        BundleError::InvalidArgument(format!(
            "invalid key '{label}': not valid JSON or base64 ({e})"
        ))
    })?;
    let json_str = std::str::from_utf8(&decoded).map_err(|_| {
        BundleError::InvalidArgument(format!(
            "invalid key '{label}': decoded base64 payload is not valid UTF-8"
        ))
    })?;
    serde_json::from_str(json_str)
        .map_err(|e| BundleError::InvalidArgument(format!("invalid key '{label}': {e}")))
        .and_then(checked)
}

pub fn load_key_file(path: &Path) -> Result<BundleKeyFile, BundleError> {
    match path.to_str() {
        Some("-") => {
            let mut raw = Zeroizing::new(String::new());
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut raw)?;
            parse_key_payload(&raw, "-")
        }
        Some(spec) if spec.starts_with("env:") => {
            let var = &spec["env:".len()..];
            if var.is_empty() || var.contains('=') || var.contains('\0') {
                return Err(BundleError::InvalidArgument(
                    "env: key spec requires a valid environment variable name".to_string(),
                ));
            }
            let raw = Zeroizing::new(std::env::var(var).map_err(|e| match e {
                std::env::VarError::NotPresent => {
                    BundleError::InvalidArgument(format!("environment variable '{var}' is not set"))
                }
                std::env::VarError::NotUnicode(_) => BundleError::InvalidArgument(format!(
                    "environment variable '{var}' is not valid UTF-8"
                )),
            })?);
            parse_key_payload(&raw, spec)
        }
        _ => {
            let raw = Zeroizing::new(std::fs::read_to_string(path)?);
            parse_key_payload(&raw, &path.display().to_string())
        }
    }
}

pub fn load_pubkey_file(path: &Path) -> Result<BundlePubKeyFile, BundleError> {
    let raw = std::fs::read_to_string(path)?;
    let invalid = |e: String| {
        BundleError::InvalidArgument(format!("invalid public key file '{}': {e}", path.display()))
    };
    let file: BundlePubKeyFile = serde_json::from_str(&raw).map_err(|e| invalid(e.to_string()))?;
    file.disclosure_kem_pubkey()
        .map_err(|e| invalid(e.to_string()))?;
    Ok(file)
}

pub fn encode_signatures_section(sigs: &[BundleSignature]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(sigs.len() as u32).to_le_bytes());
    for sig in sigs {
        out.extend_from_slice(&sig.alg.to_le_bytes());
        out.extend_from_slice(&(sig.pubkey.len() as u32).to_le_bytes());
        out.extend_from_slice(&sig.pubkey);
        out.extend_from_slice(&(sig.sig.len() as u32).to_le_bytes());
        out.extend_from_slice(&sig.sig);
    }
    out
}

#[derive(Debug, Clone)]
pub struct Bundle {
    pub bundle_version: u16,
    pub hash_version: u32,
    pub bundle_id: [u8; 32],
    pub roots: Vec<BundleRoot>,
    pub index: Vec<BundleIndexEntry>,
    pub objects: BTreeMap<SubgraphHash, CommittedProgram>,
    pub imports: Vec<(String, RootImports)>,
    pub names: Vec<BundleNameEntry>,
    pub signatures: Vec<BundleSignature>,
    pub signature_verifications: Vec<VerifiedSignature>,
    pub meta: Option<String>,
    pub cell_provenance: BTreeMap<SubgraphHash, CellOrigin>,
    pub provenance_author_keys: BTreeMap<SubgraphHash, TrustedPubKey>,
    pub invalid_provenance_count: usize,
    pub debug_names: BTreeMap<SubgraphHash, DebugVarNames>,
    pub sidecars_present: Vec<String>,
    pub raw_bytes_len: usize,
    /// BLAKE3 of the whole `.bnr` file. Unlike `bundle_id` (ROOTS only), it covers every section.
    pub raw_blake3: [u8; 32],
}

impl Bundle {
    pub fn bundle_id_hex(&self) -> String {
        self.bundle_id.iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn has_invalid_signature(&self) -> bool {
        self.signature_verifications
            .iter()
            .any(|v| v.verdict == SignatureVerdict::Invalid)
    }

    pub fn verified_signers(&self) -> Vec<&VerifiedSignature> {
        self.signature_verifications
            .iter()
            .filter(|v| v.verdict == SignatureVerdict::Valid)
            .collect()
    }

    pub fn signature_status(&self) -> String {
        if self.signatures.is_empty() {
            return "unsigned".to_string();
        }
        if self.has_invalid_signature() {
            return "invalid signature (treated as unsigned)".to_string();
        }
        let algs: BTreeSet<&str> = self
            .verified_signers()
            .into_iter()
            .map(|v| v.alg_name.as_str())
            .collect();
        if !algs.is_empty() {
            let joined: Vec<&str> = algs.into_iter().collect();
            return format!("verified ({})", joined.join(", "));
        }
        "signature present, not verified (treated as unsigned)".to_string()
    }

    pub fn is_verified_signed(&self) -> bool {
        !self.has_invalid_signature()
            && self
                .signature_verifications
                .iter()
                .any(|v| v.verdict == SignatureVerdict::Valid)
    }

    pub fn has_invalid_provenance(&self) -> bool {
        self.invalid_provenance_count > 0
            || self
                .cell_provenance
                .values()
                .any(|o| o.verification == "invalid")
    }

    pub fn has_unverified_provenance(&self) -> bool {
        self.cell_provenance
            .values()
            .any(|o| o.verification == "unverified")
    }

    pub fn provenance_status(&self) -> &'static str {
        if self.has_invalid_provenance() {
            "invalid"
        } else if self.cell_provenance.is_empty() {
            "none"
        } else if self.has_unverified_provenance() {
            "unverified"
        } else {
            "verified"
        }
    }

    pub fn verify_provenance_strict(&self, trusted: &[TrustedPubKey]) -> Result<(), BundleError> {
        if self.has_invalid_provenance() {
            return Err(BundleError::UntrustedSignature(
                "bundle contains an invalid package provenance signature".to_string(),
            ));
        }
        if self.has_unverified_provenance() {
            return Err(BundleError::UntrustedSignature(
                "bundle contains unverified package provenance claims (re-export with current binaric)".to_string(),
            ));
        }
        if !trusted.is_empty() {
            for (hash, origin) in &self.cell_provenance {
                let matched = self.provenance_author_keys.get(hash).is_some_and(|k| {
                    trusted
                        .iter()
                        .any(|t| t.alg == k.alg && t.pubkey == k.pubkey)
                });
                if !matched {
                    return Err(BundleError::UntrustedSignature(format!(
                        "provenance author '{}' for package '{}' seq {} did not match any trusted public key",
                        origin.author_fingerprint, origin.package, origin.seq
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn verify_against_trusted(
        &self,
        trusted: &[TrustedPubKey],
    ) -> Result<Vec<VerifiedSignature>, BundleError> {
        if self.has_invalid_signature() {
            return Err(BundleError::UntrustedSignature(
                "bundle contains an invalid signature".to_string(),
            ));
        }
        let valid = self.verified_signers();
        if valid.is_empty() {
            return Err(BundleError::UntrustedSignature(
                "bundle has no verified signature".to_string(),
            ));
        }
        if trusted.is_empty() {
            return Ok(valid.into_iter().cloned().collect());
        }
        let matched: Vec<VerifiedSignature> = valid
            .into_iter()
            .filter(|v| {
                trusted
                    .iter()
                    .any(|t| t.alg == v.alg && t.pubkey == v.pubkey)
            })
            .cloned()
            .collect();
        if matched.is_empty() {
            return Err(BundleError::UntrustedSignature(
                "bundle signature did not match any trusted public key".to_string(),
            ));
        }
        Ok(matched)
    }

    /// The trust gate of `binaric bundle run`, shared with other shells (binaric-ui): an
    /// invalid signature or package provenance signature is always refused; with trusted
    /// keys, `require_signed` or `strict`, a verified (and, given keys, trusted) signature is
    /// required, and `strict` also checks provenance. Returns the signatures that counted.
    pub fn enforce_trust(
        &self,
        trusted: &[TrustedPubKey],
        require_signed: bool,
        strict: bool,
    ) -> Result<Vec<VerifiedSignature>, String> {
        if self.has_invalid_signature() {
            return Err(
                "untrusted or invalid bundle signature: bundle contains an invalid signature"
                    .to_string(),
            );
        }
        if self.has_invalid_provenance() {
            return Err(
                "untrusted or invalid bundle signature: bundle contains an invalid package provenance signature"
                    .to_string(),
            );
        }
        if !trusted.is_empty() || require_signed || strict {
            let matched = self
                .verify_against_trusted(trusted)
                .map_err(|e| e.to_string())?;
            if strict {
                self.verify_provenance_strict(trusted)
                    .map_err(|e| e.to_string())?;
            }
            Ok(matched)
        } else {
            Ok(self.verified_signers().into_iter().cloned().collect())
        }
    }

    pub fn sign_bundle_bytes(
        raw: &[u8],
        alg: u16,
        pubkey: &[u8],
        seckey: &[u8],
    ) -> Result<(Vec<u8>, Self), BundleError> {
        let existing = Self::from_bytes(raw)?;
        if existing.has_invalid_signature() {
            return Err(BundleError::UntrustedSignature(
                "refusing to add signature to bundle with existing invalid signature".to_string(),
            ));
        }
        if existing.has_invalid_provenance() {
            return Err(BundleError::UntrustedSignature(
                "refusing to add signature to bundle with invalid package provenance".to_string(),
            ));
        }
        let sig = sign_bundle_id(alg, seckey, &existing.bundle_id)
            .map_err(BundleError::InvalidArgument)?;
        if verify_bundle_id(alg, pubkey, &existing.bundle_id, &sig) != Some(true) {
            return Err(BundleError::InvalidArgument(
                "secret key does not match provided public key".to_string(),
            ));
        }

        let mut sigs: Vec<BundleSignature> = existing
            .signatures
            .iter()
            .filter(|s| !(s.alg == alg && s.pubkey == pubkey))
            .cloned()
            .collect();
        sigs.push(BundleSignature {
            alg,
            pubkey: pubkey.to_vec(),
            sig,
        });

        let mut extra = extract_preserved_ancillary(raw)?;
        extra.push((SEC_SIGNATURES, encode_signatures_section(&sigs)));

        let roots: Vec<(String, SubgraphHash)> = existing
            .roots
            .iter()
            .map(|r| (r.name.clone(), r.hash))
            .collect();
        let names: Option<Vec<(String, SubgraphHash)>> = if existing.names.is_empty() {
            None
        } else {
            Some(
                existing
                    .names
                    .iter()
                    .map(|n| (n.name.clone(), n.hash))
                    .collect(),
            )
        };
        let signed_bytes = Self::serialize_with_sections(
            &roots,
            &existing.objects,
            names.as_deref(),
            existing.meta.as_deref(),
            &extra,
        )?;
        let parsed = Self::from_bytes(&signed_bytes)?;
        if !parsed.is_verified_signed() {
            return Err(BundleError::UntrustedSignature(
                "newly signed bundle failed self-verification".to_string(),
            ));
        }
        Ok((signed_bytes, parsed))
    }

    pub fn serialize(
        roots: &[(String, SubgraphHash)],
        objects: &BTreeMap<SubgraphHash, CommittedProgram>,
        names: Option<&[(String, SubgraphHash)]>,
        meta: Option<&str>,
    ) -> Result<Vec<u8>, BundleError> {
        Self::serialize_with_sections(roots, objects, names, meta, &[])
    }

    fn serialize_with_sections(
        roots: &[(String, SubgraphHash)],
        objects: &BTreeMap<SubgraphHash, CommittedProgram>,
        names: Option<&[(String, SubgraphHash)]>,
        meta: Option<&str>,
        extra_ancillary: &[(u16, Vec<u8>)],
    ) -> Result<Vec<u8>, BundleError> {
        if roots.is_empty() {
            return Err(BundleError::InvalidArgument(
                "bundle requires at least one root".to_string(),
            ));
        }

        let mut sorted_roots = roots.to_vec();
        sorted_roots.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        for w in sorted_roots.windows(2) {
            if w[0].0 == w[1].0 {
                return Err(BundleError::InvalidArgument(format!(
                    "duplicate root name '{}'",
                    w[0].0
                )));
            }
        }
        for (name, h) in &sorted_roots {
            if name.is_empty() {
                return Err(BundleError::InvalidArgument("empty root name".to_string()));
            }
            if !objects.contains_key(h) {
                return Err(BundleError::UnreachableObject(h.to_hex()));
            }
        }
        let root_name_set: BTreeSet<&str> = sorted_roots.iter().map(|(n, _)| n.as_str()).collect();

        // Build canonical INDEX + OBJECTS (already sorted ascending by SubgraphHash because BTreeMap).
        let mut index_bytes = Vec::new();
        index_bytes.extend_from_slice(&(objects.len() as u32).to_le_bytes());
        let mut objects_bytes = Vec::new();
        let entries_vec: Vec<(&SubgraphHash, &CommittedProgram)> = objects.iter().collect();
        for (idx, (&hash, prog)) in entries_vec.iter().enumerate() {
            if prog.hash != hash.0 {
                return Err(BundleError::HashMismatch {
                    hash: hash.to_hex(),
                });
            }
            let offset = objects_bytes.len() as u64;
            let len = u32::try_from(prog.canonical_bytes.len())
                .map_err(|_| BundleError::Hygiene("object exceeds u32 length".to_string()))?;
            index_bytes.extend_from_slice(&hash.0);
            index_bytes.extend_from_slice(&offset.to_le_bytes());
            index_bytes.extend_from_slice(&len.to_le_bytes());

            objects_bytes.extend_from_slice(&prog.canonical_bytes);
            if idx + 1 < entries_vec.len() {
                let pad = (8 - (prog.canonical_bytes.len() % 8)) % 8;
                objects_bytes.extend(std::iter::repeat_n(0u8, pad));
            }
        }

        let roots_bytes = encode_name_hash_section(&sorted_roots);

        let mut derived_imports = Vec::with_capacity(sorted_roots.len());
        for (_, root_hash) in &sorted_roots {
            let imp = derive_root_imports_from_map(*root_hash, objects)
                .map_err(BundleError::InvalidArgument)?;
            derived_imports.push(imp);
        }
        let imports_bytes = encode_imports_section(&derived_imports);

        let mut sections: Vec<(u16, Vec<u8>)> = vec![
            (SEC_ROOTS, roots_bytes),
            (SEC_INDEX, index_bytes),
            (SEC_OBJECTS, objects_bytes),
            (SEC_IMPORTS, imports_bytes),
        ];

        if let Some(raw_names) = names {
            let mut sorted_names: Vec<(String, SubgraphHash)> = raw_names
                .iter()
                .filter(|(n, _)| !root_name_set.contains(n.as_str()))
                .cloned()
                .collect();
            sorted_names.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            for w in sorted_names.windows(2) {
                if w[0].0 == w[1].0 {
                    return Err(BundleError::InvalidArgument(format!(
                        "duplicate name '{}'",
                        w[0].0
                    )));
                }
            }
            for (name, h) in &sorted_names {
                if name.is_empty() {
                    return Err(BundleError::InvalidArgument("empty name".to_string()));
                }
                if !objects.contains_key(h) {
                    return Err(BundleError::Hygiene(format!(
                        "name '{name}' references hash #{} outside closure",
                        h.to_hex()
                    )));
                }
            }
            if !sorted_names.is_empty() {
                sections.push((SEC_NAMES, encode_name_hash_section(&sorted_names)));
            }
        }

        if let Some(meta_text) = meta {
            sections.push((SEC_META, meta_text.as_bytes().to_vec()));
        }

        for (kind, payload) in extra_ancillary {
            if is_critical_section(*kind) {
                return Err(BundleError::InvalidArgument(format!(
                    "extra_ancillary section 0x{kind:04x} must have high bit 0x8000 set"
                )));
            }
            sections.push((*kind, payload.clone()));
        }

        let section_count = u16::try_from(sections.len())
            .map_err(|_| BundleError::Hygiene("too many sections".to_string()))?;
        let header_len = 16usize + (sections.len() * 18);

        let mut out = Vec::new();
        out.extend_from_slice(&BUNDLE_MAGIC);
        out.extend_from_slice(&BUNDLE_VERSION.to_le_bytes());
        out.extend_from_slice(&HASH_FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&section_count.to_le_bytes());

        let mut cursor = header_len as u64;
        for (kind, payload) in &sections {
            let len = payload.len() as u64;
            out.extend_from_slice(&kind.to_le_bytes());
            out.extend_from_slice(&cursor.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            cursor = cursor
                .checked_add(len)
                .ok_or_else(|| BundleError::Hygiene("bundle size overflow".to_string()))?;
        }
        for (_, payload) in &sections {
            out.extend_from_slice(payload);
        }

        // Self-verify every serialized bundle before returning.
        Self::from_bytes(&out)?;
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BundleError> {
        // Step 1: Header (magic, bundle_version, hash_version).
        if bytes.len() < 16 || bytes[..8] != BUNDLE_MAGIC {
            return Err(BundleError::InvalidMagic);
        }
        let bundle_version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if bundle_version != BUNDLE_VERSION {
            return Err(BundleError::UnsupportedBundleVersion {
                found: bundle_version,
                expected: BUNDLE_VERSION,
            });
        }
        let hash_version = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]);
        if hash_version != HASH_FORMAT_VERSION {
            return Err(BundleError::UnsupportedHashVersion {
                found: hash_version,
                expected: HASH_FORMAT_VERSION,
            });
        }
        let section_count = u16::from_le_bytes([bytes[14], bytes[15]]) as usize;
        if section_count > MAX_SECTIONS {
            return Err(BundleError::Hygiene(format!(
                "section count {section_count} exceeds limit {MAX_SECTIONS}"
            )));
        }
        let table_bytes = section_count
            .checked_mul(18)
            .ok_or_else(|| BundleError::Hygiene("section table overflow".to_string()))?;
        let table_end = 16usize
            .checked_add(table_bytes)
            .ok_or_else(|| BundleError::Hygiene("section table end overflow".to_string()))?;
        if bytes.len() < table_end {
            return Err(BundleError::Hygiene("truncated section table".to_string()));
        }

        // Step 2: Container hygiene.
        let mut seen_kinds: HashMap<u16, (usize, usize)> = HashMap::new();
        let mut spans: Vec<(usize, usize, u16)> = Vec::with_capacity(section_count);
        let mut sidecars_present = Vec::new();

        for idx in 0..section_count {
            let base = 16 + idx * 18;
            let kind = u16::from_le_bytes([bytes[base], bytes[base + 1]]);
            let offset_u64 = u64::from_le_bytes(bytes[base + 2..base + 10].try_into().unwrap());
            let len_u64 = u64::from_le_bytes(bytes[base + 10..base + 18].try_into().unwrap());

            if seen_kinds.contains_key(&kind) {
                return Err(BundleError::Hygiene(format!(
                    "duplicate section kind 0x{kind:04x}"
                )));
            }
            if is_critical_section(kind)
                && !matches!(kind, SEC_ROOTS | SEC_INDEX | SEC_OBJECTS | SEC_IMPORTS)
            {
                return Err(BundleError::UnknownCriticalSection(kind));
            }
            if !is_critical_section(kind) {
                sidecars_present.push(section_label(kind));
            }

            let end_u64 = offset_u64
                .checked_add(len_u64)
                .ok_or_else(|| BundleError::Hygiene("section span overflow".to_string()))?;
            let offset = usize::try_from(offset_u64)
                .map_err(|_| BundleError::Hygiene("section offset exceeds usize".to_string()))?;
            let end = usize::try_from(end_u64)
                .map_err(|_| BundleError::Hygiene("section end exceeds usize".to_string()))?;
            if offset < table_end || end > bytes.len() {
                return Err(BundleError::Hygiene(format!(
                    "section 0x{kind:04x} span [{offset}..{end}) out of bounds [{table_end}..{})",
                    bytes.len()
                )));
            }

            seen_kinds.insert(kind, (offset, end));
            spans.push((offset, end, kind));
        }

        spans.sort_by_key(|&(start, end, _)| (start, end));
        let mut expected_start = table_end;
        for (start, end, kind) in &spans {
            if *start < expected_start {
                return Err(BundleError::Hygiene(format!(
                    "overlapping section 0x{kind:04x} at offset {start} (previous ended at {expected_start})"
                )));
            }
            if *start > expected_start {
                return Err(BundleError::Hygiene(format!(
                    "covert gap of {} byte(s) before section 0x{kind:04x}",
                    start - expected_start
                )));
            }
            expected_start = *end;
        }
        if expected_start != bytes.len() {
            return Err(BundleError::Hygiene(format!(
                "trailing {} byte(s) after last section",
                bytes.len() - expected_start
            )));
        }

        let roots_span = seen_kinds
            .get(&SEC_ROOTS)
            .copied()
            .ok_or(BundleError::MissingCriticalSection("ROOTS"))?;
        let index_span = seen_kinds
            .get(&SEC_INDEX)
            .copied()
            .ok_or(BundleError::MissingCriticalSection("INDEX"))?;
        let objects_span = seen_kinds
            .get(&SEC_OBJECTS)
            .copied()
            .ok_or(BundleError::MissingCriticalSection("OBJECTS"))?;
        let imports_span = seen_kinds
            .get(&SEC_IMPORTS)
            .copied()
            .ok_or(BundleError::MissingCriticalSection("IMPORTS"))?;

        let roots_bytes = &bytes[roots_span.0..roots_span.1];
        let index_bytes = &bytes[index_span.0..index_span.1];
        let objects_bytes = &bytes[objects_span.0..objects_span.1];
        let imports_bytes = &bytes[imports_span.0..imports_span.1];

        let parsed_roots = parse_name_hash_section(roots_bytes, "ROOTS", true)?;
        let roots: Vec<BundleRoot> = parsed_roots
            .into_iter()
            .map(|(name, hash)| BundleRoot { name, hash })
            .collect();
        let root_names: BTreeSet<&str> = roots.iter().map(|r| r.name.as_str()).collect();

        let mut bundle_id_preimage = Vec::with_capacity(BUNDLE_ID_DOMAIN.len() + roots_bytes.len());
        bundle_id_preimage.extend_from_slice(BUNDLE_ID_DOMAIN);
        bundle_id_preimage.extend_from_slice(roots_bytes);
        let bundle_id = *blake3::hash(&bundle_id_preimage).as_bytes();

        // Parse INDEX & check OBJECTS layout + alignment + zero padding.
        let mut idx_cur = SecCursor::new(index_bytes);
        let obj_count = idx_cur.read_u32()? as usize;
        if obj_count == 0 {
            return Err(BundleError::Hygiene("INDEX cannot be empty".to_string()));
        }
        if obj_count.saturating_mul(44) != idx_cur.remaining() {
            return Err(BundleError::Hygiene(format!(
                "INDEX size mismatch: count {obj_count}, remaining {}",
                idx_cur.remaining()
            )));
        }
        let mut index = Vec::with_capacity(obj_count);
        let mut prev_hash: Option<SubgraphHash> = None;
        for _ in 0..obj_count {
            let hash = idx_cur.read_hash()?;
            let offset = idx_cur.read_u64()?;
            let len = idx_cur.read_u32()?;
            if let Some(ph) = prev_hash {
                if hash.0 <= ph.0 {
                    return Err(BundleError::Hygiene(format!(
                        "INDEX hashes not strictly ascending (#{} <= #{})",
                        hash.to_hex(),
                        ph.to_hex()
                    )));
                }
            }
            prev_hash = Some(hash);
            index.push(BundleIndexEntry { hash, offset, len });
        }

        let mut expected_obj_off = 0u64;
        for (i, entry) in index.iter().enumerate() {
            if entry.offset != expected_obj_off {
                return Err(BundleError::Hygiene(format!(
                    "INDEX entry {i} offset {} != expected {expected_obj_off}",
                    entry.offset
                )));
            }
            if entry.len == 0 {
                return Err(BundleError::Hygiene(format!(
                    "INDEX entry {i} has zero length"
                )));
            }
            let end_u64 = entry
                .offset
                .checked_add(u64::from(entry.len))
                .ok_or_else(|| BundleError::Hygiene("object span overflow".to_string()))?;
            let end = usize::try_from(end_u64)
                .map_err(|_| BundleError::Hygiene("object end exceeds usize".to_string()))?;
            if end > objects_bytes.len() {
                return Err(BundleError::Hygiene(format!(
                    "INDEX entry {i} exceeds OBJECTS len {}",
                    objects_bytes.len()
                )));
            }
            if i + 1 < index.len() {
                let pad = (8 - (usize::try_from(end_u64 % 8).unwrap_or(0))) % 8;
                let next_start = end + pad;
                if next_start > objects_bytes.len() {
                    return Err(BundleError::Hygiene(
                        "OBJECTS truncated inside alignment padding".to_string(),
                    ));
                }
                if objects_bytes[end..next_start].iter().any(|&b| b != 0) {
                    return Err(BundleError::Hygiene(format!(
                        "non-zero alignment padding after INDEX entry {i}"
                    )));
                }
                expected_obj_off = next_start as u64;
            } else if end != objects_bytes.len() {
                return Err(BundleError::Hygiene(format!(
                    "trailing {} byte(s) in OBJECTS after last entry",
                    objects_bytes.len() - end
                )));
            }
        }

        let index_set: BTreeSet<SubgraphHash> = index.iter().map(|e| e.hash).collect();
        for r in &roots {
            if !index_set.contains(&r.hash) {
                return Err(BundleError::Hygiene(format!(
                    "root '{}' hash #{} missing from INDEX",
                    r.name,
                    r.hash.to_hex()
                )));
            }
        }

        let names = if let Some((s, e)) = seen_kinds.get(&SEC_NAMES).copied() {
            let parsed = parse_name_hash_section(&bytes[s..e], "NAMES", false)?;
            let mut out = Vec::with_capacity(parsed.len());
            for (name, hash) in parsed {
                if root_names.contains(name.as_str()) {
                    return Err(BundleError::Hygiene(format!(
                        "name '{name}' appears in both ROOTS and NAMES"
                    )));
                }
                if !index_set.contains(&hash) {
                    return Err(BundleError::Hygiene(format!(
                        "NAMES entry '{name}' hash #{} missing from INDEX",
                        hash.to_hex()
                    )));
                }
                out.push(BundleNameEntry { name, hash });
            }
            out
        } else {
            Vec::new()
        };

        let signatures = if let Some((s, e)) = seen_kinds.get(&SEC_SIGNATURES).copied() {
            parse_signatures_section(&bytes[s..e])?
        } else {
            Vec::new()
        };

        let signature_verifications: Vec<VerifiedSignature> = signatures
            .iter()
            .map(|sig| {
                let verdict = match verify_bundle_id(sig.alg, &sig.pubkey, &bundle_id, &sig.sig) {
                    Some(true) => SignatureVerdict::Valid,
                    Some(false) => SignatureVerdict::Invalid,
                    None => SignatureVerdict::UnknownAlg,
                };
                VerifiedSignature {
                    alg: sig.alg,
                    alg_name: alg_name(sig.alg)
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("0x{:04x}", sig.alg)),
                    pubkey: sig.pubkey.clone(),
                    pubkey_sha256: encode_hex_bytes(&sha256_digest(&sig.pubkey)),
                    verdict,
                }
            })
            .collect();

        let meta = if let Some((s, e)) = seen_kinds.get(&SEC_META).copied() {
            let s = std::str::from_utf8(&bytes[s..e])
                .map_err(|_| BundleError::Hygiene("META section is not valid UTF-8".to_string()))?;
            Some(s.to_string())
        } else {
            None
        };

        let debug_names = if let Some((s, e)) = seen_kinds.get(&SEC_DEBUG_NAMES).copied() {
            let raw_map: BTreeMap<String, DebugVarNames> = serde_json::from_slice(&bytes[s..e])
                .map_err(|err| BundleError::Hygiene(format!("invalid DEBUG_NAMES JSON: {err}")))?;
            let mut decoded = BTreeMap::new();
            for (hex, dn) in raw_map {
                let hash = SubgraphHash::from_hex(&hex).map_err(|err| {
                    BundleError::Hygiene(format!("invalid DEBUG_NAMES hash '{hex}': {err}"))
                })?;
                if !index_set.contains(&hash) {
                    return Err(BundleError::Hygiene(format!(
                        "DEBUG_NAMES entry #{hex} missing from INDEX"
                    )));
                }
                decoded.insert(hash, dn);
            }
            decoded
        } else {
            BTreeMap::new()
        };

        // Steps 3–6: BLAKE3 hash check BEFORE parse, then bounded decode + canonical fixed-point + check_commit.
        let mut objects = BTreeMap::new();
        for entry in &index {
            let off = entry.offset as usize;
            let len = entry.len as usize;
            let raw_obj = &objects_bytes[off..off + len];
            if *blake3::hash(raw_obj).as_bytes() != entry.hash.0 {
                return Err(BundleError::HashMismatch {
                    hash: entry.hash.to_hex(),
                });
            }
            let committed = decode_and_verify_canonical(hash_version, raw_obj).map_err(|e| {
                BundleError::ObjectDecode {
                    hash: entry.hash.to_hex(),
                    source: e,
                }
            })?;
            if committed.hash != entry.hash.0 {
                return Err(BundleError::HashMismatch {
                    hash: entry.hash.to_hex(),
                });
            }
            objects.insert(entry.hash, committed);
        }

        // Decode and cryptographically verify optional SEC_PROVENANCE against verified objects.
        let mut cell_provenance: BTreeMap<SubgraphHash, CellOrigin> = BTreeMap::new();
        let mut provenance_author_keys: BTreeMap<SubgraphHash, TrustedPubKey> = BTreeMap::new();
        let mut invalid_provenance_count = 0usize;
        if let Some((s, e)) = seen_kinds.get(&SEC_PROVENANCE).copied() {
            let sec_bytes = &bytes[s..e];
            if sec_bytes.len() > MAX_PROVENANCE_SECTION_BYTES {
                return Err(BundleError::Hygiene(format!(
                    "PROVENANCE section exceeds {MAX_PROVENANCE_SECTION_BYTES} bytes ({} bytes)",
                    sec_bytes.len()
                )));
            }
            let val: serde_json::Value = serde_json::from_slice(sec_bytes)
                .map_err(|err| BundleError::Hygiene(format!("invalid PROVENANCE JSON: {err}")))?;
            if val.get("format").and_then(|v| v.as_str()) == Some(PROVENANCE_SECTION_FORMAT_V2) {
                let mut v2: ProvenanceSectionV2 =
                    serde_json::from_slice(sec_bytes).map_err(|err| {
                        BundleError::Hygiene(format!("invalid PROVENANCE v2 JSON: {err}"))
                    })?;
                if v2.packages.len() > MAX_PROVENANCE_PACKAGES {
                    return Err(BundleError::Hygiene(format!(
                        "PROVENANCE package count {} exceeds max {MAX_PROVENANCE_PACKAGES}",
                        v2.packages.len()
                    )));
                }
                v2.packages.sort_by(|a, b| {
                    (
                        &a.record.name,
                        a.record.seq,
                        a.record.author.pubkey_sha256(),
                        a.record.bundle_id,
                    )
                        .cmp(&(
                            &b.record.name,
                            b.record.seq,
                            b.record.author.pubkey_sha256(),
                            b.record.bundle_id,
                        ))
                });

                let mut bfs_queue = VecDeque::new();
                for pkg_proof in v2.packages {
                    let matching_roots: Vec<(&String, SubgraphHash)> = pkg_proof
                        .record
                        .root_hashes
                        .iter()
                        .filter_map(|(root_name, root_hash_bytes)| {
                            let h = SubgraphHash(*root_hash_bytes);
                            objects.contains_key(&h).then_some((root_name, h))
                        })
                        .collect();
                    if matching_roots.is_empty() {
                        return Err(BundleError::Hygiene(format!(
                            "PROVENANCE package '{}' references no object in bundle",
                            pkg_proof.record.name
                        )));
                    }

                    let sig_ok = matches!(crate::pkg::verify_record(&pkg_proof.record), Ok(true));
                    if !sig_ok {
                        invalid_provenance_count += 1;
                    }
                    let fp = pkg_proof.record.author.pubkey_sha256();
                    let bhex = encode_hex_bytes(&pkg_proof.record.bundle_id);
                    for (root_name, h) in matching_roots {
                        let origin = CellOrigin {
                            kind: "package".to_string(),
                            package: pkg_proof.record.name.clone(),
                            seq: pkg_proof.record.seq,
                            author_fingerprint: fp.clone(),
                            bundle_id: bhex.clone(),
                            license: pkg_proof.record.license.clone(),
                            imported_root: Some(root_name.clone()),
                            mirror_url: pkg_proof.mirror_url.clone(),
                            verification: if sig_ok {
                                "verified".to_string()
                            } else {
                                "invalid".to_string()
                            },
                            trusted: None,
                        };
                        let should_insert = match cell_provenance.get(&h) {
                            None => true,
                            Some(existing) => existing.verification == "unverified",
                        };
                        if should_insert {
                            cell_provenance.insert(h, origin);
                        }
                        if sig_ok {
                            provenance_author_keys
                                .entry(h)
                                .or_insert_with(|| TrustedPubKey {
                                    alg: pkg_proof.record.author.alg_id,
                                    pubkey: pkg_proof.record.author.pubkey.clone(),
                                });
                            bfs_queue.push_back(h);
                        }
                    }
                }

                while let Some(curr) = bfs_queue.pop_front() {
                    let origin = cell_provenance[&curr].clone();
                    let author_key = provenance_author_keys.get(&curr).cloned();
                    let Some(prog) = objects.get(&curr) else {
                        continue;
                    };
                    for dep in prog.program.call_targets() {
                        if objects.contains_key(&dep) && !cell_provenance.contains_key(&dep) {
                            let mut inherited = origin.clone();
                            inherited.imported_root = None;
                            cell_provenance.insert(dep, inherited);
                            if let Some(ref k) = author_key {
                                provenance_author_keys.insert(dep, k.clone());
                            }
                            bfs_queue.push_back(dep);
                        }
                    }
                }

                for (hex, mut origin) in v2.unverified_claims {
                    let hash = SubgraphHash::from_hex(&hex).map_err(|err| {
                        BundleError::Hygiene(format!("invalid PROVENANCE hash '{hex}': {err}"))
                    })?;
                    if !index_set.contains(&hash) {
                        return Err(BundleError::Hygiene(format!(
                            "PROVENANCE entry #{hex} missing from INDEX"
                        )));
                    }
                    origin.verification = "unverified".to_string();
                    origin.trusted = None;
                    cell_provenance.entry(hash).or_insert(origin);
                }
            } else {
                let raw_map: BTreeMap<String, CellOrigin> = serde_json::from_slice(sec_bytes)
                    .map_err(|err| {
                        BundleError::Hygiene(format!("invalid PROVENANCE JSON: {err}"))
                    })?;
                for (hex, mut origin) in raw_map {
                    let hash = SubgraphHash::from_hex(&hex).map_err(|err| {
                        BundleError::Hygiene(format!("invalid PROVENANCE hash '{hex}': {err}"))
                    })?;
                    if !index_set.contains(&hash) {
                        return Err(BundleError::Hygiene(format!(
                            "PROVENANCE entry #{hex} missing from INDEX"
                        )));
                    }
                    origin.verification = "unverified".to_string();
                    origin.trusted = None;
                    cell_provenance.insert(hash, origin);
                }
            }
        }

        // Step 7: Cross-subgraph link check & call-graph DAG acyclicity.
        for (&caller_hash, caller) in &objects {
            for node in caller.program.nodes.values() {
                // A `spawn` links like a call, except that a task may return anything (v0.9b).
                let link = match &node.kind {
                    NodeKind::Call {
                        target,
                        arg_types,
                        result_types,
                        effects,
                    } => Some((target, arg_types, Some(result_types), effects)),
                    NodeKind::Spawn {
                        target,
                        arg_types,
                        effects,
                    } => Some((target, arg_types, None, effects)),
                    _ => None,
                };
                if let Some((target, arg_types, result_types, effects)) = link {
                    let callee = objects
                        .get(target)
                        .ok_or_else(|| BundleError::MissingCallee {
                            caller: caller_hash.to_hex(),
                            target: target.to_hex(),
                        })?;
                    let callee_body = callee
                        .program
                        .regions
                        .get(&callee.program.body)
                        .ok_or_else(|| BundleError::LinkMismatch {
                            caller: caller_hash.to_hex(),
                            target: target.to_hex(),
                            reason: "callee missing root body".to_string(),
                        })?;
                    if callee_body.args != *arg_types {
                        return Err(BundleError::LinkMismatch {
                            caller: caller_hash.to_hex(),
                            target: target.to_hex(),
                            reason: format!(
                                "arg_types mismatch: expected {:?}, got {:?}",
                                arg_types, callee_body.args
                            ),
                        });
                    }
                    if result_types.is_some_and(|r| callee_body.results != *r) {
                        return Err(BundleError::LinkMismatch {
                            caller: caller_hash.to_hex(),
                            target: target.to_hex(),
                            reason: format!(
                                "result_types mismatch: expected {:?}, got {:?}",
                                result_types.map(Vec::as_slice).unwrap_or(&[]),
                                callee_body.results
                            ),
                        });
                    }
                    if callee.program.declared_effects != *effects {
                        return Err(BundleError::LinkMismatch {
                            caller: caller_hash.to_hex(),
                            target: target.to_hex(),
                            reason: format!(
                                "effects mismatch: call expects {:?}, callee declares {:?}",
                                effects, callee.program.declared_effects
                            ),
                        });
                    }
                }
            }
        }
        check_call_dag(&objects)?;

        // Step 8: Exact closure (every object in INDEX reachable from ROOTS).
        let mut reachable = BTreeSet::new();
        let mut queue = VecDeque::new();
        for r in &roots {
            if reachable.insert(r.hash) {
                queue.push_back(r.hash);
            }
        }
        while let Some(curr) = queue.pop_front() {
            for dep in objects[&curr].program.call_targets() {
                if reachable.insert(dep) {
                    queue.push_back(dep);
                }
            }
        }
        for h in objects.keys() {
            if !reachable.contains(h) {
                return Err(BundleError::UnreachableObject(h.to_hex()));
            }
        }

        // Step 9: Recompute IMPORTS and verify byte-for-byte against stored section.
        let mut recomputed = Vec::with_capacity(roots.len());
        let mut imports = Vec::with_capacity(roots.len());
        for r in &roots {
            let imp =
                derive_root_imports_from_map(r.hash, &objects).map_err(BundleError::Hygiene)?;
            recomputed.push(imp.clone());
            imports.push((r.name.clone(), imp));
        }
        if encode_imports_section(&recomputed) != imports_bytes {
            return Err(BundleError::ImportsMismatch);
        }

        Ok(Self {
            bundle_version,
            hash_version,
            bundle_id,
            roots,
            index,
            objects,
            imports,
            names,
            signatures,
            signature_verifications,
            meta,
            cell_provenance,
            provenance_author_keys,
            invalid_provenance_count,
            debug_names,
            sidecars_present,
            raw_bytes_len: bytes.len(),
            raw_blake3: *blake3::hash(bytes).as_bytes(),
        })
    }

    pub fn export_from_store(
        store: &Store,
        root_specs: &[String],
        strip_names: bool,
        meta: Option<&str>,
    ) -> Result<(Vec<u8>, Self), BundleError> {
        if root_specs.is_empty() {
            return Err(BundleError::InvalidArgument(
                "export requires at least one root name".to_string(),
            ));
        }
        let manifest = store.load_manifest()?;
        let mut roots = Vec::with_capacity(root_specs.len());
        let mut seen_root_names = BTreeSet::new();
        let mut queue = VecDeque::new();
        let mut objects: BTreeMap<SubgraphHash, CommittedProgram> = BTreeMap::new();

        for spec in root_specs {
            let hash = store.resolve_name(spec)?;
            if !seen_root_names.insert(spec.clone()) {
                return Err(BundleError::InvalidArgument(format!(
                    "duplicate root '{spec}'"
                )));
            }
            roots.push((spec.clone(), hash));
            if let std::collections::btree_map::Entry::Vacant(e) = objects.entry(hash) {
                let prog = store.get(hash)?;
                e.insert(prog);
                queue.push_back(hash);
            }
        }

        while let Some(curr) = queue.pop_front() {
            let deps = objects[&curr].program.call_targets();
            for dep in deps {
                if let std::collections::btree_map::Entry::Vacant(e) = objects.entry(dep) {
                    let callee = store.get(dep)?;
                    e.insert(callee);
                    queue.push_back(dep);
                }
            }
        }

        let names = if strip_names {
            None
        } else {
            let list: Vec<(String, SubgraphHash)> = manifest
                .names
                .iter()
                .filter(|(n, h)| !seen_root_names.contains(n.as_str()) && objects.contains_key(h))
                .map(|(n, h)| (n.clone(), *h))
                .collect();
            Some(list)
        };

        let mut extra_ancillary: Vec<(u16, Vec<u8>)> = Vec::new();
        if !strip_names {
            let store_prov = collect_store_provenance_detailed(store, &objects);
            if store_prov.has_invalid {
                return Err(BundleError::UntrustedSignature(
                    "refusing to export bundle: store .binaric/provenance contains an invalid or tampered package signature".to_string(),
                ));
            }
            if !store_prov.packages.is_empty() || !store_prov.unverified_claims.is_empty() {
                let section = ProvenanceSectionV2 {
                    format: PROVENANCE_SECTION_FORMAT_V2.to_string(),
                    packages: store_prov.packages,
                    unverified_claims: store_prov
                        .unverified_claims
                        .into_iter()
                        .map(|(h, o)| (h.to_hex(), o))
                        .collect(),
                };
                let payload = serde_json::to_vec(&section).map_err(|err| {
                    BundleError::Hygiene(format!("failed to encode PROVENANCE JSON: {err}"))
                })?;
                extra_ancillary.push((SEC_PROVENANCE, payload));
            }

            let mut dn_map: BTreeMap<String, DebugVarNames> = BTreeMap::new();
            for &h in objects.keys() {
                if let Some(dn) = store.load_debug_names(h) {
                    dn_map.insert(h.to_hex(), dn);
                }
            }
            if !dn_map.is_empty() {
                let payload = serde_json::to_vec(&dn_map).map_err(|err| {
                    BundleError::Hygiene(format!("failed to encode DEBUG_NAMES JSON: {err}"))
                })?;
                extra_ancillary.push((SEC_DEBUG_NAMES, payload));
            }
        }

        let raw = Self::serialize_with_sections(
            &roots,
            &objects,
            names.as_deref(),
            meta,
            &extra_ancillary,
        )?;
        let parsed = Self::from_bytes(&raw)?;
        Ok((raw, parsed))
    }

    pub fn import_into_store(
        &self,
        store: &Store,
        force_namespace: Option<&str>,
    ) -> Result<ImportReport, BundleError> {
        // Put objects in topological order (callees before callers) so Store::put link check passes.
        let order = topo_order_objects(&self.objects)?;
        let mut objects_imported = 0usize;
        for hash in order {
            let prog = &self.objects[&hash];
            let existed = store
                .root()
                .join("objects")
                .join(format!("{}.bin", hash.to_hex()))
                .exists();
            store.put(prog)?;
            if !existed {
                objects_imported += 1;
            }
        }

        // Map names under the store lock so a concurrent `store put --name` is not lost (#41).
        let (roots_mapped, names_mapped, skipped_identical, namespaced) =
            store.update_manifest(|manifest| self.map_names(manifest, force_namespace))?;
        for (&h, dn) in &self.debug_names {
            if store.load_debug_names(h).is_none() {
                let _ = store.save_debug_names(h, dn);
            }
        }
        Ok(ImportReport {
            objects_imported,
            roots_mapped,
            names_mapped,
            skipped_identical,
            namespaced,
        })
    }

    /// Bind this bundle's roots and names into `manifest`, namespacing on conflict.
    #[allow(clippy::type_complexity)]
    fn map_names(
        &self,
        manifest: &mut Manifest,
        force_namespace: Option<&str>,
    ) -> Result<
        (
            BTreeMap<String, SubgraphHash>,
            BTreeMap<String, SubgraphHash>,
            Vec<String>,
            Vec<(String, String)>,
        ),
        BundleError,
    > {
        let default_ns = force_namespace.unwrap_or_else(|| self.roots[0].name.as_str());
        let mut roots_mapped = BTreeMap::new();
        let mut names_mapped = BTreeMap::new();
        let mut skipped_identical = Vec::new();
        let mut namespaced = Vec::new();

        let all_incoming: Vec<(bool, &str, SubgraphHash)> = self
            .roots
            .iter()
            .map(|r| (true, r.name.as_str(), r.hash))
            .chain(self.names.iter().map(|n| (false, n.name.as_str(), n.hash)))
            .collect();

        for (is_root, orig_name, hash) in all_incoming {
            let target_name = if let Some(ns) = force_namespace {
                let candidate = format!("{ns}/{orig_name}");
                if let Some(&existing) = manifest.names.get(&candidate) {
                    if existing == hash {
                        skipped_identical.push(candidate.clone());
                        if is_root {
                            roots_mapped.insert(orig_name.to_string(), existing);
                        } else {
                            names_mapped.insert(orig_name.to_string(), existing);
                        }
                        continue;
                    }
                    return Err(BundleError::InvalidArgument(format!(
                        "import conflict: namespaced name '{candidate}' already points to #{}",
                        existing.to_hex()
                    )));
                }
                namespaced.push((orig_name.to_string(), candidate.clone()));
                candidate
            } else if let Some(&existing) = manifest.names.get(orig_name) {
                if existing == hash {
                    skipped_identical.push(orig_name.to_string());
                    if is_root {
                        roots_mapped.insert(orig_name.to_string(), existing);
                    } else {
                        names_mapped.insert(orig_name.to_string(), existing);
                    }
                    continue;
                }
                let candidate = format!("{default_ns}/{orig_name}");
                if let Some(&ns_existing) = manifest.names.get(&candidate) {
                    if ns_existing == hash {
                        skipped_identical.push(candidate.clone());
                        if is_root {
                            roots_mapped.insert(orig_name.to_string(), ns_existing);
                        } else {
                            names_mapped.insert(orig_name.to_string(), ns_existing);
                        }
                        continue;
                    }
                    return Err(BundleError::InvalidArgument(format!(
                        "import conflict: '{orig_name}' and fallback '{candidate}' both map to other hashes"
                    )));
                }
                namespaced.push((orig_name.to_string(), candidate.clone()));
                candidate
            } else {
                orig_name.to_string()
            };

            manifest.names.insert(target_name.clone(), hash);
            // Fresh 1-element history for newly imported names (never reaches into publisher history).
            manifest.history.insert(target_name, vec![hash]);
            if is_root {
                roots_mapped.insert(orig_name.to_string(), hash);
            } else {
                names_mapped.insert(orig_name.to_string(), hash);
            }
        }

        Ok((roots_mapped, names_mapped, skipped_identical, namespaced))
    }

    pub fn known_names_map(&self) -> BTreeMap<SubgraphHash, String> {
        let mut map = BTreeMap::new();
        for r in &self.roots {
            map.entry(r.hash).or_insert_with(|| r.name.clone());
        }
        for n in &self.names {
            map.entry(n.hash).or_insert_with(|| n.name.clone());
        }
        map
    }

    pub fn select_root(
        &self,
        root_name: Option<&str>,
    ) -> Result<(&BundleRoot, &CommittedProgram, &RootImports), BundleError> {
        let chosen = match root_name {
            Some(name) => self.roots.iter().find(|r| r.name == name).ok_or_else(|| {
                BundleError::InvalidArgument(format!("root '{name}' not found in bundle"))
            })?,
            None => {
                if self.roots.len() == 1 {
                    &self.roots[0]
                } else {
                    let names: Vec<&str> = self.roots.iter().map(|r| r.name.as_str()).collect();
                    return Err(BundleError::InvalidArgument(format!(
                        "bundle has {} roots ({}); specify --root <name>",
                        self.roots.len(),
                        names.join(", ")
                    )));
                }
            }
        };
        let prog = &self.objects[&chosen.hash];
        let imp = &self
            .imports
            .iter()
            .find(|(n, _)| n == &chosen.name)
            .expect("imports matches roots")
            .1;
        Ok((chosen, prog, imp))
    }

    pub fn resolve_name_or_hash(&self, spec: &str) -> Result<SubgraphHash, BundleError> {
        if let Some(r) = self.roots.iter().find(|r| r.name == spec) {
            return Ok(r.hash);
        }
        if let Some(n) = self.names.iter().find(|n| n.name == spec) {
            return Ok(n.hash);
        }
        if spec.len() == 64 {
            if let Ok(h) = SubgraphHash::from_hex(spec) {
                if self.objects.contains_key(&h) {
                    return Ok(h);
                }
            }
        }
        if spec.len() >= 8 && spec.len() < 64 && spec.chars().all(|c| c.is_ascii_hexdigit()) {
            let prefix = spec.to_ascii_lowercase();
            let matches: Vec<SubgraphHash> = self
                .objects
                .keys()
                .copied()
                .filter(|h| h.to_hex().starts_with(&prefix))
                .collect();
            if matches.len() == 1 {
                return Ok(matches[0]);
            }
            if matches.len() > 1 {
                return Err(BundleError::InvalidArgument(format!(
                    "ambiguous hash prefix '{prefix}'"
                )));
            }
        }
        Err(BundleError::InvalidArgument(format!(
            "'{spec}' not found in bundle"
        )))
    }

    pub fn inspect_report(&self) -> BundleInspectReport {
        let roots = self
            .roots
            .iter()
            .zip(self.imports.iter())
            .map(|(r, (_, imp))| BundleInspectRoot {
                name: r.name.clone(),
                hash: r.hash,
                imports: imp.clone(),
            })
            .collect();
        let objects_bytes: usize = self.index.iter().map(|e| e.len as usize).sum();
        BundleInspectReport {
            bundle_id: self.bundle_id_hex(),
            bundle_version: self.bundle_version,
            hash_version: self.hash_version,
            file_bytes: self.raw_bytes_len,
            object_count: self.index.len(),
            objects_bytes,
            roots,
            names: self.names.clone(),
            sidecars_present: self.sidecars_present.clone(),
            signature_status: self.signature_status().to_string(),
            provenance_status: self.provenance_status().to_string(),
            meta: self.meta.clone(),
        }
    }

    /// Test/builder hook for constructing bundles with arbitrary extra ancillary sections.
    pub fn build_with_ancillary_for_test(
        roots: &[(String, SubgraphHash)],
        objects: &BTreeMap<SubgraphHash, CommittedProgram>,
        names: Option<&[(String, SubgraphHash)]>,
        meta: Option<&str>,
        extra_ancillary: &[(u16, Vec<u8>)],
    ) -> Result<Vec<u8>, BundleError> {
        Self::serialize_with_sections(roots, objects, names, meta, extra_ancillary)
    }
}

impl SubgraphResolver for Bundle {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, crate::interp::InterpError> {
        self.objects.get(&hash).cloned().ok_or_else(|| {
            crate::interp::InterpError::RuntimeError(format!(
                "missing bundle object #{}",
                hash.to_hex()
            ))
        })
    }
}

fn parse_signatures_section(bytes: &[u8]) -> Result<Vec<BundleSignature>, BundleError> {
    let mut cur = SecCursor::new(bytes);
    let count = cur.read_u32()? as usize;
    // Min size: alg (2) + pk_len (4) + sig_len (4) = 10 bytes.
    if count.saturating_mul(10) > cur.remaining() {
        return Err(BundleError::Hygiene(format!(
            "SIGNATURES count {count} exceeds section length"
        )));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let alg = cur.read_u16()?;
        let pk_len = cur.read_u32()? as usize;
        if pk_len > MAX_BUNDLE_SIG_BYTES || pk_len > cur.remaining() {
            return Err(BundleError::Hygiene(format!(
                "invalid signature pubkey len {pk_len}"
            )));
        }
        let pubkey = cur.read_slice(pk_len)?.to_vec();
        let sig_len = cur.read_u32()? as usize;
        if sig_len > MAX_BUNDLE_SIG_BYTES || sig_len > cur.remaining() {
            return Err(BundleError::Hygiene(format!(
                "invalid signature len {sig_len}"
            )));
        }
        let sig = cur.read_slice(sig_len)?.to_vec();
        out.push(BundleSignature { alg, pubkey, sig });
    }
    if cur.remaining() != 0 {
        return Err(BundleError::Hygiene(format!(
            "trailing {} byte(s) in SIGNATURES",
            cur.remaining()
        )));
    }
    Ok(out)
}

fn extract_preserved_ancillary(raw: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, BundleError> {
    if raw.len() < 16 {
        return Err(BundleError::InvalidMagic);
    }
    let section_count = u16::from_le_bytes([raw[14], raw[15]]) as usize;
    let mut out = Vec::new();
    for idx in 0..section_count {
        let base = 16 + idx * 18;
        let kind = u16::from_le_bytes([raw[base], raw[base + 1]]);
        let offset = u64::from_le_bytes(raw[base + 2..base + 10].try_into().unwrap()) as usize;
        let len = u64::from_le_bytes(raw[base + 10..base + 18].try_into().unwrap()) as usize;
        if !is_critical_section(kind) && !matches!(kind, SEC_NAMES | SEC_SIGNATURES | SEC_META) {
            out.push((kind, raw[offset..offset + len].to_vec()));
        }
    }
    Ok(out)
}

fn check_call_dag(objects: &BTreeMap<SubgraphHash, CommittedProgram>) -> Result<(), BundleError> {
    let _ = topo_order_objects(objects)?;
    Ok(())
}

fn topo_order_objects(
    objects: &BTreeMap<SubgraphHash, CommittedProgram>,
) -> Result<Vec<SubgraphHash>, BundleError> {
    // Emit callees before callers via Kahn's algorithm.
    let mut in_deg: BTreeMap<SubgraphHash, usize> = BTreeMap::new();
    let mut callers_of: BTreeMap<SubgraphHash, Vec<SubgraphHash>> = BTreeMap::new();
    for (&h, prog) in objects {
        let deps = prog.program.call_targets();
        if deps.contains(&h) {
            return Err(BundleError::CallCycle(h.to_hex()));
        }
        in_deg.insert(h, deps.len());
        for d in deps {
            callers_of.entry(d).or_default().push(h);
        }
    }

    let mut ready: BTreeSet<SubgraphHash> = in_deg
        .iter()
        .filter_map(|(&h, &deg)| if deg == 0 { Some(h) } else { None })
        .collect();
    let mut order = Vec::with_capacity(objects.len());
    while let Some(curr) = ready.pop_first() {
        order.push(curr);
        if let Some(callers) = callers_of.get(&curr) {
            for &caller in callers {
                if let Some(d) = in_deg.get_mut(&caller) {
                    *d -= 1;
                    if *d == 0 {
                        ready.insert(caller);
                    }
                }
            }
        }
    }
    if order.len() != objects.len() {
        let stuck = in_deg
            .into_iter()
            .find(|(_, d)| *d > 0)
            .map(|(h, _)| h.to_hex())
            .unwrap_or_default();
        return Err(BundleError::CallCycle(stuck));
    }
    Ok(order)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::canonicalize_and_hash;
    use crate::ir::{Node, NodeId, Program, SrcPort};

    #[test]
    fn check_call_dag_rejects_self_and_mutual_cycles() {
        let h_a = SubgraphHash([0xA1; 32]);
        let h_b = SubgraphHash([0xB2; 32]);

        let make_caller = |callee: SubgraphHash, my_hash: SubgraphHash| {
            let mut p = Program::new_with_holes(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
            let b = p.body;
            p.nodes.clear();
            let cid = NodeId(0);
            p.nodes.insert(
                cid,
                Node {
                    id: cid,
                    region: b,
                    kind: NodeKind::Call {
                        target: callee,
                        arg_types: vec![Type::I64],
                        result_types: vec![Type::I64],
                        effects: EffectMask::PURE,
                    },
                    inputs: vec![SrcPort::RegionArg(b, 0)],
                },
            );
            let reg = p.regions.get_mut(&b).unwrap();
            reg.nodes = vec![cid];
            reg.result_srcs = vec![SrcPort::NodeOut(cid, 0)];
            let mut c = canonicalize_and_hash(&p).unwrap();
            c.hash = my_hash.0;
            c
        };

        let mut map = BTreeMap::new();
        map.insert(h_a, make_caller(h_b, h_a));
        map.insert(h_b, make_caller(h_a, h_b));
        assert!(matches!(
            check_call_dag(&map),
            Err(BundleError::CallCycle(_))
        ));
    }

    #[test]
    fn import_into_store_v2_preserves_existing_names_and_multi_bundle_imports() {
        use crate::sexpr::parse_program;
        use std::sync::atomic::{AtomicU64, Ordering};

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "binaric_bundle_v2_import_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let make_add = |k: i64| {
            let src = format!(
                "(program [] ((%x i64)) -> (i64)\n  (%k (const i64 {k}))\n  (%r (prim add %x %k))\n  (results %r))\n"
            );
            canonicalize_and_hash(&parse_program(&src).unwrap()).unwrap()
        };

        let c_local = make_add(1);
        let c_alpha = make_add(10);
        let c_beta = make_add(20);

        let store_a = Store::open(dir.join("src_a")).unwrap();
        let h_alpha = store_a.put(&c_alpha).unwrap();
        store_a.bind_name("alpha", h_alpha).unwrap();
        let (_, bundle_a) =
            Bundle::export_from_store(&store_a, &["alpha".to_string()], false, None).unwrap();

        let store_b = Store::open(dir.join("src_b")).unwrap();
        let h_beta = store_b.put(&c_beta).unwrap();
        store_b.bind_name("beta", h_beta).unwrap();
        let (_, bundle_b) =
            Bundle::export_from_store(&store_b, &["beta".to_string()], false, None).unwrap();

        let target = Store::open(dir.join("consumer/.binaric")).unwrap();
        target.init_v2().unwrap();
        let h_local = target.put(&c_local).unwrap();
        target.bind_name("local_fn", h_local).unwrap();

        bundle_a.import_into_store(&target, Some("ns_a")).unwrap();
        bundle_b.import_into_store(&target, Some("ns_b")).unwrap();

        assert!(!target.root().join("manifest.json").exists());
        assert!(target.root().join("format.json").exists());

        let names = target.list_names().unwrap();
        assert_eq!(names.get("local_fn"), Some(&h_local));
        assert_eq!(names.get("ns_a/alpha"), Some(&h_alpha));
        assert_eq!(names.get("ns_b/beta"), Some(&h_beta));

        let manifest = target.load_manifest().unwrap();
        assert!(manifest.history.contains_key("local_fn"));
        assert!(manifest.history.contains_key("ns_a/alpha"));
        assert!(manifest.history.contains_key("ns_b/beta"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn test_encode_base64(bytes: &[u8]) -> String {
        const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = *chunk.get(1).unwrap_or(&0) as u32;
            let b2 = *chunk.get(2).unwrap_or(&0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TBL[((n >> 18) & 0x3f) as usize] as char);
            out.push(TBL[((n >> 12) & 0x3f) as usize] as char);
            out.push(if chunk.len() > 1 {
                TBL[((n >> 6) & 0x3f) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TBL[(n & 0x3f) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    #[test]
    fn parse_key_payload_accepts_raw_json_and_wrapped_base64() {
        let alg = SIG_ALG_ED25519;
        let (pk, sk) = ed25519_keygen();
        let kf = BundleKeyFile {
            format: "binaric-key-v1".to_string(),
            alg: alg_name(alg).unwrap().to_string(),
            alg_id: alg,
            pubkey_hex: encode_hex_bytes(&pk),
            pubkey_sha256: encode_hex_bytes(&sha256_digest(&pk)),
            seckey_hex: encode_hex_bytes(&sk),
            disclosure_kem_seckey_hex: None,
        };
        let json = serde_json::to_string_pretty(&kf).unwrap();
        let b64 = test_encode_base64(json.as_bytes());
        let wrapped = b64
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\n");

        let from_raw = parse_key_payload(&json, "env:TEST").unwrap();
        let from_b64 = parse_key_payload(&b64, "env:TEST").unwrap();
        let from_wrapped = parse_key_payload(&format!("  {wrapped}\n"), "env:TEST").unwrap();
        assert_eq!(from_raw.pubkey_sha256, kf.pubkey_sha256);
        assert_eq!(from_b64.pubkey_sha256, kf.pubkey_sha256);
        assert_eq!(from_wrapped.pubkey_sha256, kf.pubkey_sha256);
        assert_eq!(
            &*from_wrapped.decoded_keys().unwrap().2,
            &*from_raw.decoded_keys().unwrap().2
        );

        assert!(matches!(
            parse_key_payload("   ", "env:EMPTY"),
            Err(BundleError::InvalidArgument(_))
        ));
        let bad_b64 = parse_key_payload("not!valid!secret!payload!", "env:BAD").unwrap_err();
        let err_s = bad_b64.to_string();
        assert!(!err_s.contains("payload"), "error leaked input: {err_s}");
        assert!(matches!(
            parse_key_payload("{\"format\":", "env:BAD_JSON"),
            Err(BundleError::InvalidArgument(_))
        ));
        assert!(matches!(
            load_key_file(Path::new("env:")),
            Err(BundleError::InvalidArgument(_))
        ));
    }
}
