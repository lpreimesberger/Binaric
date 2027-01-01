//! Unified local Canon cache: directory feeds, signed catalog mirrors, federated relays,
//! and advisories.

use crate::advisory::{
    check_auditor, parse_payload, Advisory, Messages, Retraction, KIND_ADVISORY, KIND_RESPONSE,
    KIND_RETRACT, KIND_RUNTIME_ADVISORY, MAX_ADVISORY_FILES, MAX_ADVISORY_FILE_LEN,
};
use crate::advisory_sync::{self, SyncOptions, DEFAULT_RUNTIME_REPO};
use crate::bundle::{
    decode_hex_bytes, encode_hex_bytes, load_pubkey_file, Bundle, TrustedPubKey, SIG_ALG_ML_DSA_87,
};
use crate::cloud::format_effect_names;
use crate::license::{license_allowed, validate_spdx_license};
use crate::msg::{read_bounded, Envelope, SEALED_FORMAT};
use crate::pkg::{self, CatalogHead, CatalogSnapshot, DirectoryCell, SignedPackageRecord};
use crate::pkg_http::{
    fetch_conditional, fetch_conditional_with_gone, post_url_bytes, FetchError, FetchOutcome,
    GoneOutcome, HttpReply,
};
use crate::trust::{self, TrustRing, ML_DSA_87_PK_LEN};
use binaric_crypto_rt::tls::TlsConfig;
use binaric_crypto_rt::{mldsa87_verify, sha256_digest, RUNTIME_CRYPTO_CTX};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_FEED_BYTES: usize = 16 * 1024 * 1024;
const SOURCES_FORMAT: &str = "binaric-canon-sources/1";
const INDEX_FORMAT: &str = "binaric-canon-index/1";

/// `verified_source` of a cell from a record in a trusted catalog snapshot.
const CATALOG_SIGNED: &str = "catalog_signed";
/// `verified_source` of a cell from an author-signed record in a pinned relay's log.
const RELAY_SIGNED: &str = "relay_signed";

fn is_signed_source(verified_source: &str) -> bool {
    matches!(verified_source, CATALOG_SIGNED | RELAY_SIGNED)
}

/// `$BINARIC_CANON_CACHE`, else the platform cache directory.
pub fn default_cache_dir() -> Result<PathBuf, String> {
    if let Some(dir) = std::env::var_os("BINARIC_CANON_CACHE") {
        if !dir.is_empty() {
            return Ok(PathBuf::from(dir));
        }
    }
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            if !local.is_empty() {
                return Ok(PathBuf::from(local).join("binaric").join("canon"));
            }
        }
    }
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME") {
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg).join("binaric").join("canon"));
        }
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .ok_or_else(|| "cannot resolve the canon cache directory: HOME is unset".to_string())?;
    Ok(PathBuf::from(home)
        .join(".cache")
        .join("binaric")
        .join("canon"))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CanonSource {
    pub id: String,
    pub kind: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct SourcesFile {
    format: String,
    sources: Vec<CanonSource>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct SourceState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    etag: Option<String>,
    #[serde(default)]
    last_sync: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// The newest state of one relay that passed every check.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct RelayState {
    last_seq: u64,
    last_head_sha256: String,
    last_timestamp_unix: u64,
    #[serde(default)]
    last_verified_chunk_index: Option<u32>,
    #[serde(default)]
    last_verified_chunk_sha256: Option<String>,
    /// Objects the relay withdrew with a receipt that verified, keyed by `<kind>:<id>`.
    #[serde(default)]
    takedowns: Takedowns,
}

type Takedowns = BTreeMap<String, CachedTakedown>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CachedTakedown {
    removed_at: u64,
    reason: String,
    receipt_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StateFile {
    #[serde(default)]
    sources: BTreeMap<String, SourceState>,
    /// Keyed by relay key fingerprint, so every URL of one relay shares its rollback state.
    #[serde(default)]
    relays: BTreeMap<String, RelayState>,
    #[serde(default)]
    last_sync: u64,
    #[serde(default)]
    index_written: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdvisorySummary {
    pub kind: String,
    pub severity: String,
    pub reason: String,
    pub signer_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonEntry {
    pub cell: String,
    pub package: String,
    pub seq: u64,
    pub author_fp: String,
    pub bundle_id: String,
    pub signature: String,
    pub args: Vec<String>,
    pub results: Vec<String>,
    pub effects: Vec<String>,
    pub is_pure: bool,
    pub entry_caps: Vec<String>,
    pub license: Option<String>,
    pub summary: Option<String>,
    pub keywords: Vec<String>,
    pub core_hash: Option<String>,
    pub verified_source: String,
    pub author_trusted: bool,
    pub author_label: Option<String>,
    pub advisory_status: String,
    pub advisories: Vec<AdvisorySummary>,
    pub superseded_by: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IndexFile {
    format: String,
    last_sync: u64,
    cells: Vec<CanonEntry>,
}

#[derive(Debug, Clone, Default)]
pub struct CanonSearchFilter {
    pub query: Option<String>,
    pub pure: bool,
    pub effects: Vec<String>,
    pub args_csv: Option<String>,
    pub results_csv: Option<String>,
    pub caps: Vec<String>,
    pub name: Option<String>,
    pub license: Option<String>,
    pub author: Option<String>,
    pub trusted_only: bool,
    pub include_advised: bool,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Default)]
pub struct SyncRequest {
    pub directories: Vec<String>,
    pub indexes: Vec<(String, String)>,
    /// `(url, pinned public key file)` of each relay.
    pub relays: Vec<(String, String)>,
    /// Warn when a relay head is older than this; `None` means [`DEFAULT_MAX_HEAD_AGE_SECS`].
    pub max_head_age_secs: Option<u64>,
    pub advisory_sources: Vec<String>,
    pub advisory_dirs: Vec<PathBuf>,
    pub force: bool,
    pub tls_ca: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncReport {
    pub cache: String,
    pub cells: usize,
    pub wrote_index: bool,
    pub not_modified: usize,
    pub warnings: Vec<String>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create '{}': {e}", parent.display()))?;
    }
    let tmp = path.with_extension(format!(
        "{}.tmp.{}",
        path.extension().and_then(|s| s.to_str()).unwrap_or("tmp"),
        std::process::id()
    ));
    std::fs::write(&tmp, bytes).map_err(|e| format!("failed to write '{}': {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("failed to replace '{}': {e}", path.display())
    })
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Option<T>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let bytes =
        std::fs::read(path).map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| format!("invalid JSON '{}': {e}", path.display()))
}

fn sources_path(cache: &Path) -> PathBuf {
    cache.join("sources.json")
}
fn state_path(cache: &Path) -> PathBuf {
    cache.join("state.json")
}
fn save_state(cache: &Path, state: &StateFile) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
    atomic_write(&state_path(cache), &bytes)
}
fn index_path(cache: &Path) -> PathBuf {
    cache.join("index.json")
}
fn raw_path(cache: &Path, id: &str) -> PathBuf {
    cache.join("raw").join(format!("{id}.json"))
}

pub fn load_sources(cache: &Path) -> Result<Vec<CanonSource>, String> {
    Ok(read_json::<SourcesFile>(&sources_path(cache))?
        .map(|f| f.sources)
        .unwrap_or_default())
}

fn save_sources(cache: &Path, sources: &[CanonSource]) -> Result<(), String> {
    let file = SourcesFile {
        format: SOURCES_FORMAT.to_string(),
        sources: sources.to_vec(),
    };
    let bytes = serde_json::to_vec_pretty(&file).map_err(|e| e.to_string())?;
    atomic_write(&sources_path(cache), &bytes)
}

fn next_id(sources: &[CanonSource], prefix: &str) -> String {
    let mut n = 1u32;
    loop {
        let id = format!("{prefix}-{n}");
        if !sources.iter().any(|s| s.id == id) {
            return id;
        }
        n += 1;
    }
}

pub fn add_source(cache: &Path, source: CanonSource) -> Result<CanonSource, String> {
    let mut sources = load_sources(cache)?;
    if let Some(existing) = sources
        .iter()
        .find(|s| s.kind == source.kind && s.url == source.url && s.trust == source.trust)
    {
        return Ok(existing.clone());
    }
    sources.push(source.clone());
    save_sources(cache, &sources)?;
    Ok(source)
}

pub fn remove_source(cache: &Path, id: &str) -> Result<bool, String> {
    let mut sources = load_sources(cache)?;
    let before = sources.len();
    sources.retain(|s| s.id != id);
    let removed = sources.len() != before;
    if removed {
        save_sources(cache, &sources)?;
        // Otherwise a sync where everything else is unchanged keeps the removed source's cells.
        if let Some(mut state) = read_json::<StateFile>(&state_path(cache))? {
            state.index_written = false;
            save_state(cache, &state)?;
        }
    }
    Ok(removed)
}

fn tls_from(path: Option<&Path>) -> Result<Option<TlsConfig>, String> {
    match path {
        Some(path) => {
            let mut cfg = TlsConfig::new();
            cfg.add_ca_pem_file(&path.to_string_lossy())
                .map_err(|e| format!("--tls-ca: {e}"))?;
            Ok(Some(cfg))
        }
        None => Ok(None),
    }
}

fn file_url(path: &Path) -> String {
    let abs = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    format!("file://{}", abs.display())
}

/// Saved sources outlive the directory the command ran in.
fn absolute_path(raw: &str) -> String {
    Path::new(raw)
        .canonicalize()
        .map_or_else(|_| raw.to_string(), |p| p.display().to_string())
}

fn as_fetch_url(raw: &str) -> String {
    let raw = raw.trim();
    if raw.starts_with("https://") || raw.starts_with("http://") || raw.starts_with("file://") {
        raw.trim_end_matches('/').to_string()
    } else {
        file_url(Path::new(raw))
    }
}

fn join_url(base: &str, rel: &str) -> String {
    format!(
        "{}/{}",
        base.trim_end_matches('/'),
        rel.trim_start_matches('/')
    )
}

fn directory_cells_url(origin: &str) -> String {
    let origin = as_fetch_url(origin);
    if origin.ends_with("/v1/cells.json") {
        origin
    } else {
        join_url(&origin, "v1/cells.json")
    }
}

struct FetchCounts {
    not_modified: usize,
    modified: usize,
}

fn fetch_cached(
    cache: &Path,
    id: &str,
    url: &str,
    state: &mut StateFile,
    force: bool,
    tls: Option<&TlsConfig>,
    counts: &mut FetchCounts,
) -> Result<Vec<u8>, String> {
    let prev = state.sources.get(url).and_then(|s| s.etag.clone());
    let etag = if force { None } else { prev.as_deref() };
    match fetch_conditional(url, etag, MAX_FEED_BYTES, tls) {
        Ok(FetchOutcome::NotModified) => {
            counts.not_modified += 1;
            let entry = state.sources.entry(url.to_string()).or_default();
            entry.last_sync = now_secs();
            entry.error = None;
            std::fs::read(raw_path(cache, id))
                .map_err(|e| format!("cached body for '{url}' is missing: {e}"))
        }
        Ok(FetchOutcome::Modified { body, etag }) => {
            counts.modified += 1;
            atomic_write(&raw_path(cache, id), &body)?;
            let entry = state.sources.entry(url.to_string()).or_default();
            entry.etag = etag;
            entry.last_sync = now_secs();
            entry.error = None;
            Ok(body)
        }
        Err(e) => {
            let entry = state.sources.entry(url.to_string()).or_default();
            entry.error = Some(e.to_string());
            Err(format!("fetch '{url}': {e}"))
        }
    }
}

fn entry_from_directory(cell: &DirectoryCell) -> CanonEntry {
    CanonEntry {
        cell: cell.cell.clone(),
        package: cell.package.clone(),
        seq: cell.seq,
        author_fp: cell.author_fp.clone(),
        bundle_id: cell.bundle_id.clone(),
        signature: cell.signature.clone(),
        args: cell.args.clone(),
        results: cell.results.clone(),
        effects: cell.effects.clone(),
        is_pure: cell.effects.is_empty(),
        entry_caps: cell.entry_caps.clone(),
        license: cell.license.clone(),
        summary: cell.summary.clone(),
        keywords: cell.keywords.clone(),
        core_hash: cell.core_hash.clone().filter(|h| h.len() == 64),
        verified_source: "directory_unverified".to_string(),
        author_trusted: false,
        author_label: None,
        advisory_status: "unknown_hash".to_string(),
        advisories: Vec::new(),
        superseded_by: None,
    }
}

fn catalog_trust_key(trust_path: &Path) -> Result<TrustedPubKey, String> {
    let key = load_pubkey_file(trust_path).map_err(|e| e.to_string())?;
    key.to_trusted().map_err(|e| e.to_string())
}

fn entries_from_record(rec: &SignedPackageRecord, verified_source: &str) -> Vec<CanonEntry> {
    let mut out = Vec::new();
    for (cell, hash) in &rec.root_hashes {
        let sig = rec.root_signatures.get(cell);
        let args = sig.map(|s| s.args.clone()).unwrap_or_default();
        let results = sig.map(|s| s.results.clone()).unwrap_or_default();
        let effects = sig
            .map(|s| format_effect_names(s.declared_effects))
            .unwrap_or_else(|| format_effect_names(rec.effects));
        let caps = sig
            .map(|s| s.entry_caps.clone())
            .unwrap_or_else(|| rec.entry_caps.clone());
        out.push(CanonEntry {
            cell: cell.clone(),
            package: rec.name.clone(),
            seq: rec.seq,
            author_fp: rec.author.pubkey_sha256(),
            bundle_id: encode_hex_bytes(&rec.bundle_id),
            signature: format!("({}) -> ({})", args.join(" "), results.join(" ")),
            args,
            results,
            is_pure: effects.is_empty(),
            effects,
            entry_caps: caps,
            license: if rec.license.is_empty() {
                None
            } else {
                Some(rec.license.clone())
            },
            summary: if rec.summary.is_empty() {
                None
            } else {
                Some(rec.summary.clone())
            },
            keywords: Vec::new(),
            core_hash: Some(encode_hex_bytes(hash)),
            verified_source: verified_source.to_string(),
            author_trusted: false,
            author_label: None,
            advisory_status: "unknown_hash".to_string(),
            advisories: Vec::new(),
            superseded_by: None,
        });
    }
    out
}

fn merge_key(entry: &CanonEntry) -> (String, String, String, u64) {
    (
        entry.author_fp.clone(),
        entry.package.clone(),
        entry.cell.clone(),
        entry.seq,
    )
}

fn merge_entries(entries: Vec<CanonEntry>) -> Vec<CanonEntry> {
    let mut map: BTreeMap<(String, String, String, u64), CanonEntry> = BTreeMap::new();
    for entry in entries {
        let key = merge_key(&entry);
        match map.get(&key) {
            None => {
                map.insert(key, entry);
            }
            Some(old) => {
                let prefer_new = is_signed_source(&entry.verified_source)
                    && !is_signed_source(&old.verified_source);
                let mut kept = if prefer_new {
                    entry.clone()
                } else {
                    old.clone()
                };
                if kept.core_hash.is_none() {
                    kept.core_hash = entry.core_hash.clone().or_else(|| old.core_hash.clone());
                }
                if kept.summary.is_none() {
                    kept.summary = entry.summary.clone().or_else(|| old.summary.clone());
                }
                map.insert(key, kept);
            }
        }
    }
    map.into_values().collect()
}

fn fingerprint_bytes(hex: &str) -> Option<[u8; 32]> {
    let bytes = decode_hex_bytes(hex).ok()?;
    bytes.try_into().ok()
}

pub fn load_trust_ring(trust_dir: Option<&Path>, use_store: bool) -> Result<TrustRing, String> {
    if let Some(dir) = trust_dir {
        return trust::load_trust_dir_or_empty(dir);
    }
    if use_store {
        let dir = trust::default_trust_dir()?;
        return trust::load_trust_dir_or_empty(&dir);
    }
    Ok(TrustRing::empty())
}

fn apply_trust(entries: &mut [CanonEntry], ring: &TrustRing) {
    for entry in entries {
        if let Some(fp) = fingerprint_bytes(&entry.author_fp) {
            if let Some(found) = ring.lookup(&fp) {
                entry.author_trusted = true;
                entry.author_label = Some(found.label.clone());
            }
        }
    }
}

fn load_messages(cache: &Path, extra_dirs: &[PathBuf]) -> Result<Messages, String> {
    let mut messages = Messages::default();
    let local = cache.join("advisories").join("messages");
    if local.is_dir() {
        messages.load_dir(&local)?;
    }
    if let Ok(dir) = advisory_sync::default_advisory_cache_dir() {
        let msgs = advisory_sync::messages_dir(&dir);
        if msgs.is_dir() && msgs != local {
            messages.load_dir(&msgs)?;
        }
    }
    for dir in extra_dirs {
        if dir.is_dir() {
            messages.load_dir(dir)?;
        }
    }
    Ok(messages)
}

fn severity_rank(status: &str) -> u8 {
    match status {
        "critical" => 4,
        "security" => 3,
        "bug" => 2,
        "retracted" => 5,
        _ => 0,
    }
}

struct ChosenRetract {
    seq: u64,
    severity: crate::advisory::Severity,
    message_id: String,
    superseded_by: Option<String>,
    summary: AdvisorySummary,
}

fn retract_is_newer(new: &ChosenRetract, old: &ChosenRetract) -> bool {
    (new.seq, new.severity, new.message_id.as_str())
        > (old.seq, old.severity, old.message_id.as_str())
}

fn apply_advisories(entries: &mut [CanonEntry], messages: &Messages, ring: &TrustRing) {
    let enforce_trust = !ring.is_empty();
    let mut by_hash: BTreeMap<String, Vec<AdvisorySummary>> = BTreeMap::new();
    let mut retractions: BTreeMap<(String, String), ChosenRetract> = BTreeMap::new();
    let mut worst: BTreeMap<String, String> = BTreeMap::new();

    for (_file, envelope) in &messages.envelopes {
        let Ok(verified) = envelope.verify() else {
            continue;
        };
        match verified.kind.as_str() {
            KIND_RETRACT => {
                if enforce_trust
                    && crate::msg::check_trust(&verified, ring, Some("author")).is_err()
                {
                    continue;
                }
                let Ok(payload) = parse_payload::<Retraction>(&verified) else {
                    continue;
                };
                let signer = verified.fingerprint_hex();
                let chosen = ChosenRetract {
                    seq: payload.seq,
                    severity: payload.severity,
                    message_id: verified.message_id_hex(),
                    superseded_by: payload.superseded_by.clone(),
                    summary: AdvisorySummary {
                        kind: "retract".to_string(),
                        severity: payload.severity.as_str().to_string(),
                        reason: payload.reason.clone(),
                        signer_fingerprint: signer.clone(),
                    },
                };
                let key = (signer, payload.target_hash.clone());
                let newer = retractions
                    .get(&key)
                    .is_none_or(|old| retract_is_newer(&chosen, old));
                if newer {
                    retractions.insert(key, chosen);
                }
            }
            KIND_ADVISORY => {
                if enforce_trust && check_auditor(&verified, ring, &[]).is_err() {
                    continue;
                }
                let Ok(payload) = parse_payload::<Advisory>(&verified) else {
                    continue;
                };
                let status = payload.severity.as_str().to_string();
                let slot = worst.entry(payload.target_hash.clone()).or_default();
                if severity_rank(&status) > severity_rank(slot) {
                    *slot = status;
                }
                by_hash
                    .entry(payload.target_hash.clone())
                    .or_default()
                    .push(AdvisorySummary {
                        kind: "advisory".to_string(),
                        severity: payload.severity.as_str().to_string(),
                        reason: payload.title.clone(),
                        signer_fingerprint: verified.fingerprint_hex(),
                    });
            }
            _ => {}
        }
    }

    for entry in entries {
        let Some(hash) = entry.core_hash.clone() else {
            entry.advisory_status = "unknown_hash".to_string();
            entry.advisories.clear();
            entry.superseded_by = None;
            continue;
        };
        let mut summaries = by_hash.get(&hash).cloned().unwrap_or_default();
        let author_retract = retractions.get(&(entry.author_fp.clone(), hash.clone()));
        if let Some(retract) = author_retract {
            summaries.push(retract.summary.clone());
        }
        entry.advisories = summaries;
        if let Some(retract) = author_retract {
            entry.advisory_status = "retracted".to_string();
            entry.superseded_by = retract.superseded_by.clone();
        } else if let Some(status) = worst.get(&hash) {
            entry.advisory_status = status.clone();
            entry.superseded_by = None;
        } else {
            entry.advisory_status = "clean".to_string();
            entry.superseded_by = None;
        }
    }
}

fn advisory_fingerprint(cache: &Path) -> String {
    let mut hasher = blake3::Hasher::new();
    let mut dirs = vec![cache.join("advisories").join("messages")];
    if let Ok(dir) = advisory_sync::default_advisory_cache_dir() {
        let msgs = advisory_sync::messages_dir(&dir);
        if !dirs.contains(&msgs) {
            dirs.push(msgs);
        }
    }
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .is_some_and(|n| n.to_string_lossy().ends_with(".bmsg.json"))
            })
            .collect();
        paths.sort();
        for path in paths {
            hasher.update(path.to_string_lossy().as_bytes());
            if let Ok(bytes) = std::fs::read(&path) {
                hasher.update(&bytes);
            }
        }
    }
    hasher.finalize().to_hex().to_string()
}

fn effective_sources(cache: &Path, req: &SyncRequest) -> Result<Vec<CanonSource>, String> {
    let mut sources = load_sources(cache)?;
    for url in &req.directories {
        let src = CanonSource {
            id: next_id(&sources, "dir"),
            kind: "directory".to_string(),
            url: url.clone(),
            trust: None,
        };
        if !sources
            .iter()
            .any(|s| s.kind == "directory" && s.url == src.url)
        {
            sources.push(src);
        }
    }
    for (url, trust) in &req.indexes {
        if !sources
            .iter()
            .any(|s| s.kind == "catalog" && s.url == *url && s.trust.as_deref() == Some(trust))
        {
            let id = next_id(&sources, "idx");
            sources.push(CanonSource {
                id,
                kind: "catalog".to_string(),
                url: url.clone(),
                trust: Some(trust.clone()),
            });
        }
    }
    for (url, trust) in &req.relays {
        let trust = absolute_path(trust);
        if !sources
            .iter()
            .any(|s| s.kind == "relay" && s.url == *url && s.trust.as_ref() == Some(&trust))
        {
            let id = next_id(&sources, "relay");
            sources.push(CanonSource {
                id,
                kind: "relay".to_string(),
                url: url.clone(),
                trust: Some(trust),
            });
        }
    }
    for spec in &req.advisory_sources {
        if !sources
            .iter()
            .any(|s| s.kind == "advisory" && s.url == *spec)
        {
            let id = next_id(&sources, "adv");
            sources.push(CanonSource {
                id,
                kind: "advisory".to_string(),
                url: spec.clone(),
                trust: None,
            });
        }
    }
    if !sources.iter().any(|s| s.kind == "directory") && req.directories.is_empty() {
        sources.push(CanonSource {
            id: "dir-default".to_string(),
            kind: "directory".to_string(),
            url: pkg::DEFAULT_DIRECTORY_URL.to_string(),
            trust: None,
        });
    }
    if !sources.iter().any(|s| s.kind == "advisory") {
        sources.push(CanonSource {
            id: "adv-default".to_string(),
            kind: "advisory".to_string(),
            url: DEFAULT_RUNTIME_REPO.to_string(),
            trust: None,
        });
    }
    save_sources(cache, &sources)?;
    Ok(sources)
}

// ---- federated relay client (`binaric-canon-relay/1`) ---------------------------------------

const RELAY_HEAD_FORMAT: &str = "binaric-canon-head/1";
const RELAY_CHUNK_FORMAT: &str = "binaric-canon-chunk-header/1";
const RELAY_ENTRY_FORMAT: &str = "binaric-canon-log-entry/1";
const RELAY_HEAD_DOMAIN: &[u8; 22] = b"binaric-canon-head-v1\0";
const RELAY_KEY_ALG: &str = "ml-dsa-87";
const RELAY_CHUNK_SIZE: u32 = 100;
/// Chunk file names have six digits.
const MAX_RELAY_CHUNK_INDEX: u32 = 999_999;
/// Chunks one sync will walk, so a relay cannot make the client buffer without limit.
const MAX_RELAY_WALK: usize = 10_000;
const MAX_RELAY_HEAD_BYTES: usize = 64 * 1024;
const MAX_RELAY_CHUNK_BYTES: usize = 64 * 1024;
const TAKEDOWN_FORMAT: &str = "binaric-canon-takedown/1";
const TAKEDOWN_DOMAIN: &[u8; 26] = b"binaric-canon-takedown-v1\0";
const MAX_TAKEDOWN_REASON_BYTES: usize = 512;
/// Body of a submit response. The largest is a takedown receipt, about 16 KiB.
const MAX_SUBMIT_REPLY_BYTES: usize = 64 * 1024;
/// The relay's fixed limits for submitted JSON. Its bundle limit is configurable.
const MAX_SUBMIT_RECORD_BYTES: usize = 256 * 1024;
const MAX_SUBMIT_MSG_BYTES: usize = 1024 * 1024;
const MAX_RELAY_RECORD_BYTES: usize = 1024 * 1024;
/// `Messages::load_dir` refuses a directory above `MAX_ADVISORY_FILES`. Relays stop short of
/// that, so they can neither break every search nor crowd out GHSA messages.
const MAX_RELAY_ADVISORY_FILES: usize = MAX_ADVISORY_FILES - 512;
/// Tolerated clock skew before a head counts as dated in the future.
const RELAY_CLOCK_SKEW_SECS: u64 = 24 * 60 * 60;

/// FIPS 204 context of a relay's signature on a takedown receipt.
pub const TAKEDOWN_SIG_CTX: &[u8] = b"binaric-canon-takedown-v1";

/// Default `--max-head-age-secs`: seven days.
pub const DEFAULT_MAX_HEAD_AGE_SECS: u64 = 7 * 24 * 60 * 60;

/// The signed relay head served at `GET /v1/log/head`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonRelayHead {
    pub format: String,
    pub relay_pubkey_alg: String,
    pub relay_pubkey_hex: String,
    pub relay_fp: String,
    pub seq: u64,
    pub timestamp_unix: u64,
    pub chunk_size: u32,
    pub total_entries: u64,
    pub head_chunk_index: u32,
    pub head_chunk_sha256: Option<String>,
    pub prev_head_sha256: Option<String>,
    pub head_sha256: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayChunkHeader {
    format: String,
    chunk_index: u32,
    prev_chunk_sha256: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
enum RelayKind {
    Record,
    Msg,
    Bundle,
}

impl RelayKind {
    fn name(self) -> &'static str {
        match self {
            Self::Record => "record",
            Self::Msg => "msg",
            Self::Bundle => "bundle",
        }
    }
}

/// The signed reason a relay no longer serves an object: the body of its `410 Gone`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonTakedownReceipt {
    pub format: String,
    pub relay_pubkey_alg: String,
    pub relay_pubkey_hex: String,
    pub relay_fp: String,
    pub kind: String,
    pub id: String,
    pub removed_at: u64,
    pub reason: String,
    pub receipt_sha256: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayLogEntry {
    format: String,
    log_seq: u64,
    kind: RelayKind,
    id: String,
    /// Required on the wire; the relay's claim, so nothing here relies on it.
    #[serde(rename = "ingested_at")]
    _ingested_at: u64,
}

/// A parsed log chunk together with the exact bytes its hash covers.
struct RelayChunk {
    sha256: String,
    raw: Vec<u8>,
    prev_chunk_sha256: Option<String>,
    entries: Vec<RelayLogEntry>,
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn lower_hex32(what: &str, s: &str) -> Result<[u8; 32], String> {
    if !is_lower_hex(s, 64) {
        return Err(format!("{what} is not 64 lowercase hex characters"));
    }
    fingerprint_bytes(s).ok_or_else(|| format!("{what} is not valid hex"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    encode_hex_bytes(&sha256_digest(bytes))
}

/// The exact bytes `head_sha256` and `signature_hex` cover.
pub fn canonical_head_bytes(head: &CanonRelayHead) -> Result<Vec<u8>, String> {
    let mut out = RELAY_HEAD_DOMAIN.to_vec();
    out.extend_from_slice(&lower_hex32("relay_fp", &head.relay_fp)?);
    out.extend_from_slice(&head.seq.to_le_bytes());
    out.extend_from_slice(&head.timestamp_unix.to_le_bytes());
    out.extend_from_slice(&head.chunk_size.to_le_bytes());
    out.extend_from_slice(&head.total_entries.to_le_bytes());
    out.extend_from_slice(&head.head_chunk_index.to_le_bytes());
    for (what, hash) in [
        ("head_chunk_sha256", &head.head_chunk_sha256),
        ("prev_head_sha256", &head.prev_head_sha256),
    ] {
        match hash {
            None => out.push(0),
            Some(hex) => {
                out.push(1);
                out.extend_from_slice(&lower_hex32(what, hex)?);
            }
        }
    }
    Ok(out)
}

/// Checks a relay head's fields, its pinned key, its hash and its signature. Says nothing about
/// how it relates to heads seen earlier.
pub fn verify_relay_head(head: &CanonRelayHead, trusted: &TrustedPubKey) -> Result<(), String> {
    if head.format != RELAY_HEAD_FORMAT {
        return Err("unexpected relay head format".to_string());
    }
    if head.relay_pubkey_alg != RELAY_KEY_ALG {
        return Err(format!("relay_pubkey_alg must be '{RELAY_KEY_ALG}'"));
    }
    if head.chunk_size != RELAY_CHUNK_SIZE {
        return Err(format!("relay chunk_size must be {RELAY_CHUNK_SIZE}"));
    }
    if head.seq == 0 {
        return Err("relay head seq must be at least 1".to_string());
    }
    if head.prev_head_sha256.is_none() != (head.seq == 1) {
        return Err("prev_head_sha256 must be null exactly when seq is 1".to_string());
    }
    if head.head_chunk_sha256.is_none() != (head.total_entries == 0) {
        return Err("head_chunk_sha256 must be null exactly when the log is empty".to_string());
    }
    let last_index = head.total_entries.saturating_sub(1) / u64::from(RELAY_CHUNK_SIZE);
    if u64::from(head.head_chunk_index) != last_index
        || head.head_chunk_index > MAX_RELAY_CHUNK_INDEX
    {
        return Err("head_chunk_index does not match total_entries".to_string());
    }
    if !is_lower_hex(&head.relay_pubkey_hex, 2 * ML_DSA_87_PK_LEN) {
        return Err("relay_pubkey_hex is not a lowercase hex ML-DSA-87 key".to_string());
    }
    let pubkey = decode_hex_bytes(&head.relay_pubkey_hex)?;
    if lower_hex32("relay_fp", &head.relay_fp)? != sha256_digest(&pubkey) {
        return Err("relay_fp does not match the relay public key".to_string());
    }
    if trusted.alg != SIG_ALG_ML_DSA_87 || trusted.pubkey != pubkey {
        return Err("relay public key does not match the pinned --trust key".to_string());
    }
    let preimage = canonical_head_bytes(head)?;
    if lower_hex32("head_sha256", &head.head_sha256)? != sha256_digest(&preimage) {
        return Err("head_sha256 does not match the head contents".to_string());
    }
    if !is_lower_hex(&head.signature_hex, head.signature_hex.len()) {
        return Err("signature_hex is not lowercase hex".to_string());
    }
    let sig = decode_hex_bytes(&head.signature_hex)?;
    if !mldsa87_verify(&pubkey, &preimage, &sig, RUNTIME_CRYPTO_CTX) {
        return Err("relay head signature verification failed".to_string());
    }
    Ok(())
}

/// The exact bytes `receipt_sha256` and `signature_hex` of a takedown receipt cover.
pub fn canonical_takedown_bytes(receipt: &CanonTakedownReceipt) -> Result<Vec<u8>, String> {
    let kind = match receipt.kind.as_str() {
        "record" => 1,
        "msg" => 2,
        "bundle" => 3,
        _ => return Err("unknown kind".to_string()),
    };
    let reason = receipt.reason.as_bytes();
    let reason_len = u32::try_from(reason.len()).map_err(|_| "reason is too long".to_string())?;
    let mut out = TAKEDOWN_DOMAIN.to_vec();
    out.extend_from_slice(&lower_hex32("relay_fp", &receipt.relay_fp)?);
    out.push(kind);
    out.extend_from_slice(&lower_hex32("id", &receipt.id)?);
    out.extend_from_slice(&receipt.removed_at.to_le_bytes());
    out.extend_from_slice(&reason_len.to_le_bytes());
    out.extend_from_slice(reason);
    Ok(out)
}

/// Checks that `trusted`, the pinned relay key, signed the removal of exactly this object.
pub fn verify_takedown_receipt(
    receipt: &CanonTakedownReceipt,
    trusted: &TrustedPubKey,
    expected_kind: &str,
    expected_id: &str,
) -> Result<(), String> {
    if receipt.format != TAKEDOWN_FORMAT {
        return Err("unexpected receipt format".to_string());
    }
    if receipt.relay_pubkey_alg != RELAY_KEY_ALG {
        return Err(format!("relay_pubkey_alg must be '{RELAY_KEY_ALG}'"));
    }
    if !is_lower_hex(&receipt.relay_pubkey_hex, 2 * ML_DSA_87_PK_LEN) {
        return Err("relay_pubkey_hex is not a lowercase hex ML-DSA-87 key".to_string());
    }
    if !is_lower_hex(&receipt.signature_hex, receipt.signature_hex.len()) {
        return Err("signature_hex is not lowercase hex".to_string());
    }
    if receipt.kind != expected_kind || receipt.id != expected_id {
        return Err("the receipt is for a different object".to_string());
    }
    if !(1..=MAX_TAKEDOWN_REASON_BYTES).contains(&receipt.reason.len())
        || receipt.reason.bytes().any(|b| b.is_ascii_control())
    {
        return Err(format!(
            "reason must be 1 to {MAX_TAKEDOWN_REASON_BYTES} bytes without control characters"
        ));
    }
    let pubkey = decode_hex_bytes(&receipt.relay_pubkey_hex)?;
    if lower_hex32("relay_fp", &receipt.relay_fp)? != sha256_digest(&pubkey) {
        return Err("relay_fp does not match the relay public key".to_string());
    }
    if trusted.alg != SIG_ALG_ML_DSA_87 || trusted.pubkey != pubkey {
        return Err("relay public key does not match the pinned --trust key".to_string());
    }
    let preimage = canonical_takedown_bytes(receipt)?;
    if lower_hex32("receipt_sha256", &receipt.receipt_sha256)? != sha256_digest(&preimage) {
        return Err("receipt_sha256 does not match the receipt contents".to_string());
    }
    let sig = decode_hex_bytes(&receipt.signature_hex)?;
    if !mldsa87_verify(&pubkey, &preimage, &sig, TAKEDOWN_SIG_CTX) {
        return Err("signature verification failed".to_string());
    }
    Ok(())
}

/// Parses and verifies the body of a `410 Gone`.
fn open_takedown(
    body: &[u8],
    trusted: &TrustedPubKey,
    kind: RelayKind,
    id: &str,
) -> Result<CanonTakedownReceipt, String> {
    serde_json::from_slice(body)
        .map_err(|e| e.to_string())
        .and_then(|receipt| {
            verify_takedown_receipt(&receipt, trusted, kind.name(), id)?;
            Ok(receipt)
        })
        .map_err(|e| {
            format!(
                "forged or invalid 410 takedown receipt for {} {id}: {e}",
                kind.name()
            )
        })
}

/// Refuses a correctly signed head that contradicts what this relay signed before.
fn check_relay_history(head: &CanonRelayHead, prev: &RelayState) -> Result<(), String> {
    if head.seq < prev.last_seq {
        return Err(format!(
            "ROLLBACK refused: head seq {} is older than the verified seq {}",
            head.seq, prev.last_seq
        ));
    }
    if head.seq == prev.last_seq && head.head_sha256 != prev.last_head_sha256 {
        return Err(format!(
            "EQUIVOCATION: the relay signed two different heads for seq {} ({} and {})",
            head.seq, prev.last_head_sha256, head.head_sha256
        ));
    }
    if prev.last_seq.checked_add(1) == Some(head.seq)
        && head.prev_head_sha256.as_deref() != Some(prev.last_head_sha256.as_str())
    {
        return Err(format!(
            "EQUIVOCATION: head seq {} does not follow the verified head {}",
            head.seq, prev.last_head_sha256
        ));
    }
    Ok(())
}

fn relay_age_warning(timestamp: u64, now: u64, max_age: u64) -> Option<String> {
    if now > timestamp.saturating_add(max_age) {
        return Some(format!(
            "stale head: signed {} seconds ago (limit {max_age}); newer advisories may be withheld",
            now - timestamp
        ));
    }
    if timestamp > now.saturating_add(RELAY_CLOCK_SKEW_SECS) {
        return Some(
            "head timestamp is in the future, so its freshness cannot be judged".to_string(),
        );
    }
    None
}

/// Parses chunk `index`, which must hold exactly the next contiguous run of log entries.
fn parse_relay_chunk(raw: Vec<u8>, index: u32) -> Result<RelayChunk, String> {
    let bad = |m: String| format!("log chunk {index:06}: {m}");
    let text = std::str::from_utf8(&raw).map_err(|_| bad("not UTF-8".to_string()))?;
    let body = text
        .strip_suffix('\n')
        .ok_or_else(|| bad("missing final newline".to_string()))?;
    let mut lines = body.split('\n');
    let header: RelayChunkHeader = serde_json::from_str(lines.next().unwrap_or_default())
        .map_err(|e| bad(format!("bad header: {e}")))?;
    if header.format != RELAY_CHUNK_FORMAT || header.chunk_index != index {
        return Err(bad("header format or chunk_index mismatch".to_string()));
    }
    if header.prev_chunk_sha256.is_none() != (index == 0) {
        return Err(bad(
            "prev_chunk_sha256 must be null exactly for chunk 0".to_string()
        ));
    }
    if let Some(prev) = &header.prev_chunk_sha256 {
        lower_hex32("prev_chunk_sha256", prev).map_err(bad)?;
    }
    let first = u64::from(index) * u64::from(RELAY_CHUNK_SIZE);
    let mut entries = Vec::new();
    for (n, line) in (0u64..).zip(lines) {
        if n >= u64::from(RELAY_CHUNK_SIZE) {
            return Err(bad(format!("more than {RELAY_CHUNK_SIZE} entries")));
        }
        let entry: RelayLogEntry =
            serde_json::from_str(line).map_err(|e| bad(format!("bad entry {n}: {e}")))?;
        if entry.format != RELAY_ENTRY_FORMAT {
            return Err(bad(format!("entry {n} has an unexpected format")));
        }
        if entry.log_seq != first + n {
            return Err(bad(format!(
                "log_seq {} where {} was expected",
                entry.log_seq,
                first + n
            )));
        }
        lower_hex32("entry id", &entry.id).map_err(bad)?;
        entries.push(entry);
    }
    Ok(RelayChunk {
        sha256: sha256_hex(&raw),
        prev_chunk_sha256: header.prev_chunk_sha256,
        entries,
        raw,
    })
}

/// True when the chunk hashing to `pinned` is `raw` cut at a line end: a log only ever appends.
fn chunk_extends(raw: &[u8], pinned: &str) -> bool {
    raw.iter()
        .enumerate()
        .filter(|(_, b)| **b == b'\n')
        .any(|(at, _)| sha256_hex(&raw[..=at]) == pinned)
}

fn relay_chunk_path(cache: &Path, relay_fp: &str, index: u32) -> PathBuf {
    cache
        .join("raw")
        .join(format!("relay-{relay_fp}-chunk-{index:06}.jsonl"))
}

/// The verified chunks saved for a relay, or `None` when a file is missing or damaged.
fn load_relay_chunks(cache: &Path, relay_fp: &str, prev: &RelayState) -> Option<Vec<RelayChunk>> {
    let (Some(last), Some(sha)) = (
        prev.last_verified_chunk_index,
        &prev.last_verified_chunk_sha256,
    ) else {
        return Some(Vec::new());
    };
    let mut want = Some(sha.clone());
    let mut chunks = Vec::new();
    for index in (0..=last).rev() {
        let raw = std::fs::read(relay_chunk_path(cache, relay_fp, index)).ok()?;
        let chunk = parse_relay_chunk(raw, index).ok()?;
        if Some(&chunk.sha256) != want.as_ref() {
            return None;
        }
        want = chunk.prev_chunk_sha256.clone();
        chunks.push(chunk);
    }
    chunks.reverse();
    Some(chunks)
}

/// Walks back from the head chunk to one that is already verified (or to chunk 0). Returns the
/// whole chain and the index of its first newly fetched chunk.
fn walk_relay_chunks(
    base: &str,
    head: &CanonRelayHead,
    prev: Option<&RelayState>,
    mut cached: Vec<RelayChunk>,
    tls: Option<&TlsConfig>,
) -> Result<(Vec<RelayChunk>, usize), String> {
    let pinned = prev.and_then(|p| {
        p.last_verified_chunk_index
            .zip(p.last_verified_chunk_sha256.as_deref())
    });
    if pinned.is_some_and(|(at, _)| head.head_chunk_index < at || head.total_entries == 0) {
        return Err("the log is shorter than the part already verified".to_string());
    }
    let Some(mut want) = head.head_chunk_sha256.clone() else {
        return Ok((Vec::new(), 0));
    };
    let chunk_size = u64::from(RELAY_CHUNK_SIZE);
    let mut fresh = Vec::new();
    let mut index = head.head_chunk_index;
    let keep = loop {
        let expected = if index == head.head_chunk_index {
            head.total_entries - u64::from(index) * chunk_size
        } else {
            chunk_size
        };
        let count_ok = |chunk: &RelayChunk| {
            if chunk.entries.len() as u64 == expected {
                return Ok(());
            }
            Err(format!(
                "log chunk {index:06} has {} entries where the head implies {expected}",
                chunk.entries.len()
            ))
        };
        if let Some(known) = cached.get(index as usize).filter(|c| c.sha256 == want) {
            count_ok(known)?;
            break index as usize + 1;
        }
        if fresh.len() >= MAX_RELAY_WALK {
            return Err(format!("more than {MAX_RELAY_WALK} new log chunks"));
        }
        let url = join_url(base, &format!("v1/log/{index:06}.jsonl"));
        let raw = match fetch_conditional(&url, None, MAX_RELAY_CHUNK_BYTES, tls) {
            Ok(FetchOutcome::Modified { body, .. }) => body,
            Ok(FetchOutcome::NotModified) => {
                return Err(format!("log chunk {index:06}: unexpected 304"))
            }
            Err(e) => return Err(format!("log chunk {index:06}: {e}")),
        };
        if sha256_hex(&raw) != want {
            return Err(format!(
                "log chunk {index:06} does not match its signed SHA-256"
            ));
        }
        let chunk = parse_relay_chunk(raw, index)?;
        count_ok(&chunk)?;
        if pinned.is_some_and(|(at, sha)| at == index && !chunk_extends(&chunk.raw, sha)) {
            return Err(format!(
                "EQUIVOCATION: log chunk {index:06} rewrites entries that were already verified"
            ));
        }
        let link = chunk.prev_chunk_sha256.clone();
        fresh.push(chunk);
        match link {
            Some(sha) => {
                want = sha;
                index -= 1;
            }
            None => break 0,
        }
    };
    cached.truncate(keep);
    cached.extend(fresh.into_iter().rev());
    Ok((cached, keep))
}

/// A record whose author signature is valid, and its digest in hex.
fn open_record(bytes: &[u8]) -> Result<(SignedPackageRecord, String), String> {
    let rec: SignedPackageRecord = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    let digest = pkg::record_digest(&rec).map_err(|e| e.to_string())?;
    if !pkg::verify_record(&rec).map_err(|e| e.to_string())? {
        return Err("invalid author signature".to_string());
    }
    Ok((rec, encode_hex_bytes(&digest)))
}

fn verify_relay_record(bytes: &[u8], id: &str) -> Result<SignedPackageRecord, String> {
    let (rec, digest) = open_record(bytes).map_err(|e| format!("record {id}: {e}"))?;
    if digest != id {
        return Err(format!("record {id}: contents do not match the digest"));
    }
    Ok(rec)
}

/// A public message whose signature is valid, and its id in hex.
fn open_msg(bytes: &[u8]) -> Result<(Envelope, String), String> {
    #[derive(Deserialize)]
    struct Probe {
        format: String,
    }
    if serde_json::from_slice::<Probe>(bytes).is_ok_and(|p| p.format == SEALED_FORMAT) {
        return Err(format!("{SEALED_FORMAT} is not allowed"));
    }
    let env = Envelope::from_json(bytes).map_err(|e| e.to_string())?;
    let id = env.verify().map_err(|e| e.to_string())?.message_id_hex();
    Ok((env, id))
}

fn verify_relay_msg(bytes: &[u8], id: &str) -> Result<Envelope, String> {
    let (env, found) = open_msg(bytes).map_err(|e| format!("message {id}: {e}"))?;
    if found != id {
        return Err(format!("message {id}: contents do not match the id"));
    }
    Ok(env)
}

/// Only these kinds are read from the advisory directory, which has a limited size.
fn is_advisory_kind(kind: &str) -> bool {
    matches!(
        kind,
        KIND_RETRACT | KIND_ADVISORY | KIND_RESPONSE | KIND_RUNTIME_ADVISORY
    )
}

enum RelayFetch {
    Body(Vec<u8>),
    /// 404: the relay lists the object but does not serve it.
    Missing,
    /// 410, with a body that should be a takedown receipt.
    Gone(Vec<u8>),
}

fn fetch_relay_object(
    base: &str,
    rel: &str,
    max_bytes: usize,
    tls: Option<&TlsConfig>,
) -> Result<RelayFetch, String> {
    match fetch_conditional_with_gone(&join_url(base, rel), None, max_bytes, tls) {
        Ok(GoneOutcome::Fetched(FetchOutcome::Modified { body, .. })) => Ok(RelayFetch::Body(body)),
        Ok(GoneOutcome::Fetched(FetchOutcome::NotModified)) => {
            Err(format!("{rel}: unexpected 304"))
        }
        Ok(GoneOutcome::Gone { body, .. }) => Ok(RelayFetch::Gone(body)),
        Err(FetchError::Http(m)) if m == "HTTP status 404" => Ok(RelayFetch::Missing),
        Err(FetchError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            Ok(RelayFetch::Missing)
        }
        Err(e) => Err(format!("{rel}: {e}")),
    }
}

fn relay_record_path(cache: &Path, id: &str) -> PathBuf {
    cache.join("raw").join(format!("relay-record-{id}.json"))
}

/// Index entries for the records already in the cache. Never touches the network.
fn cached_relay_records(cache: &Path, chunks: &[RelayChunk]) -> Vec<CanonEntry> {
    relay_ids(chunks, RelayKind::Record)
        .into_iter()
        .filter_map(|id| {
            let bytes = std::fs::read(relay_record_path(cache, id)).ok()?;
            verify_relay_record(&bytes, id).ok()
        })
        .flat_map(|rec| entries_from_record(&rec, RELAY_SIGNED))
        .collect()
}

fn relay_ids(chunks: &[RelayChunk], kind: RelayKind) -> BTreeSet<&str> {
    chunks
        .iter()
        .flat_map(|c| &c.entries)
        .filter(|e| e.kind == kind)
        .map(|e| e.id.as_str())
        .collect()
}

/// Everything one relay sync needs besides the mutable state.
struct RelaySync<'a> {
    cache: &'a Path,
    base: String,
    fp: String,
    trusted: TrustedPubKey,
    force: bool,
    max_head_age: u64,
    tls: Option<&'a TlsConfig>,
}

impl RelaySync<'_> {
    /// Handles a `410 Gone`. A receipt that verifies is saved and noted in `takedowns`, so the
    /// object is not asked for again; returns false for any other answer. Objects already in the
    /// cache are never touched: a relay must not be able to recall a retraction.
    fn accept_takedown(
        &self,
        body: &[u8],
        kind: RelayKind,
        id: &str,
        takedowns: &mut Takedowns,
        warnings: &mut Vec<String>,
    ) -> Result<bool, String> {
        let receipt = match open_takedown(body, &self.trusted, kind, id) {
            Ok(receipt) => receipt,
            Err(e) => {
                warnings.push(e);
                return Ok(false);
            }
        };
        let kind = kind.name();
        let name = format!("relay-{}-takedown-{kind}-{id}.json", self.fp);
        atomic_write(&self.cache.join("raw").join(name), body)?;
        warnings.push(format!(
            "the relay took down {kind} {id}: {}",
            receipt.reason
        ));
        takedowns.insert(
            format!("{kind}:{id}"),
            CachedTakedown {
                removed_at: receipt.removed_at,
                reason: receipt.reason,
                receipt_sha256: receipt.receipt_sha256,
            },
        );
        Ok(true)
    }

    fn sync_objects(
        &self,
        chunks: &[RelayChunk],
        takedowns: &mut Takedowns,
        counts: &mut FetchCounts,
        warnings: &mut Vec<String>,
    ) -> Result<Vec<CanonEntry>, String> {
        self.sync_messages(chunks, takedowns, counts, warnings)?;
        self.sync_records(chunks, takedowns, counts, warnings)
    }

    /// Adds newly verified takedowns to the saved state of a relay that did not advance.
    fn save_takedowns(&self, state: &mut StateFile, takedowns: Takedowns) -> Result<(), String> {
        match state.relays.get_mut(&self.fp) {
            Some(relay) if relay.takedowns != takedowns => {
                relay.takedowns = takedowns;
                state.index_written = false;
                save_state(self.cache, state)
            }
            _ => Ok(()),
        }
    }

    /// Fetches, verifies and stores the messages `chunks` list. Messages are authenticated by
    /// their own signatures, so each valid one is kept even when another object is bad: a broken
    /// object must not hold back a retraction. The first bad object is still an error.
    fn sync_messages(
        &self,
        chunks: &[RelayChunk],
        takedowns: &mut Takedowns,
        counts: &mut FetchCounts,
        warnings: &mut Vec<String>,
    ) -> Result<(), String> {
        let dir = self.cache.join("advisories").join("messages");
        let mut stored = std::fs::read_dir(&dir).map(|d| d.count()).unwrap_or(0);
        let mut missing = Vec::new();
        let mut dropped = 0usize;
        let mut first_bad = None;
        for id in relay_ids(chunks, RelayKind::Msg) {
            let advisory_path = dir.join(format!("{id}.bmsg.json"));
            let other_path = self
                .cache
                .join("raw")
                .join(format!("relay-msg-{id}.bmsg.json"));
            let have = [&advisory_path, &other_path].into_iter().any(|path| {
                std::fs::read(path).is_ok_and(|bytes| verify_relay_msg(&bytes, id).is_ok())
            });
            if have || takedowns.contains_key(&format!("msg:{id}")) {
                continue;
            }
            let rel = format!("v1/msg/{id}");
            let body = match fetch_relay_object(&self.base, &rel, MAX_ADVISORY_FILE_LEN, self.tls) {
                Ok(RelayFetch::Body(body)) => body,
                Ok(RelayFetch::Missing) => {
                    missing.push(id);
                    continue;
                }
                Ok(RelayFetch::Gone(body)) => {
                    if !self.accept_takedown(&body, RelayKind::Msg, id, takedowns, warnings)? {
                        missing.push(id);
                    }
                    continue;
                }
                // Further requests would most likely fail the same way, each after a timeout.
                Err(e) => return Err(first_bad.unwrap_or(e)),
            };
            let env = match verify_relay_msg(&body, id) {
                Ok(env) => env,
                Err(e) => {
                    first_bad.get_or_insert(e);
                    continue;
                }
            };
            let json = env.to_json().map_err(|e| e.to_string())?;
            if is_advisory_kind(&env.kind) {
                if stored >= MAX_RELAY_ADVISORY_FILES || json.len() > MAX_ADVISORY_FILE_LEN {
                    dropped += 1;
                    continue;
                }
                atomic_write(&advisory_path, json.as_bytes())?;
                stored += 1;
            } else {
                atomic_write(&other_path, json.as_bytes())?;
            }
            counts.modified += 1;
        }
        warn_missing("message", &missing, warnings);
        if dropped > 0 {
            warnings.push(format!(
                "{dropped} advisory messages were not stored: the local advisory cache is full"
            ));
        }
        first_bad.map_or(Ok(()), Err)
    }

    /// Fetches and verifies the package records `chunks` list and returns their index entries.
    fn sync_records(
        &self,
        chunks: &[RelayChunk],
        takedowns: &mut Takedowns,
        counts: &mut FetchCounts,
        warnings: &mut Vec<String>,
    ) -> Result<Vec<CanonEntry>, String> {
        let mut out = Vec::new();
        let mut missing = Vec::new();
        for id in relay_ids(chunks, RelayKind::Record) {
            let path = relay_record_path(self.cache, id);
            let cached = std::fs::read(&path)
                .ok()
                .and_then(|bytes| verify_relay_record(&bytes, id).ok());
            let rec = match cached {
                Some(rec) => rec,
                None if takedowns.contains_key(&format!("record:{id}")) => continue,
                None => {
                    let rel = format!("v1/record/{id}");
                    match fetch_relay_object(&self.base, &rel, MAX_RELAY_RECORD_BYTES, self.tls)? {
                        RelayFetch::Missing => {
                            missing.push(id);
                            continue;
                        }
                        RelayFetch::Gone(body) => {
                            let kind = RelayKind::Record;
                            if !self.accept_takedown(&body, kind, id, takedowns, warnings)? {
                                missing.push(id);
                            }
                            continue;
                        }
                        RelayFetch::Body(body) => {
                            let rec = verify_relay_record(&body, id)?;
                            atomic_write(&path, &body)?;
                            counts.modified += 1;
                            rec
                        }
                    }
                }
            };
            out.extend(entries_from_record(&rec, RELAY_SIGNED));
        }
        warn_missing("record", &missing, warnings);
        Ok(out)
    }

    /// Verifies the relay's current head, log and objects, then saves them as the new verified
    /// state. On any error the state saved earlier is left as it was, apart from takedown receipts
    /// that verified: each is authenticated by its own signature.
    fn advance(
        &self,
        state: &mut StateFile,
        counts: &mut FetchCounts,
        warnings: &mut Vec<String>,
    ) -> Result<Vec<CanonEntry>, String> {
        let prev = state.relays.get(&self.fp).cloned();
        let mut takedowns = prev
            .as_ref()
            .map_or_else(Takedowns::new, |p| p.takedowns.clone());
        let cached = match &prev {
            Some(prev) => load_relay_chunks(self.cache, &self.fp, prev),
            None => Some(Vec::new()),
        };
        // A damaged cache needs a full head to walk from again.
        let known = prev.as_ref().filter(|_| cached.is_some());
        let etag = known
            .filter(|_| !self.force)
            .map(|p| format!("\"{}\"", p.last_head_sha256));
        let url = join_url(&self.base, "v1/log/head");
        let fetched = fetch_conditional(&url, etag.as_deref(), MAX_RELAY_HEAD_BYTES, self.tls)
            .map_err(|e| format!("log head: {e}"))?;
        let head: CanonRelayHead = match (fetched, known) {
            (FetchOutcome::NotModified, Some(known)) if etag.is_some() => {
                warnings.extend(relay_age_warning(
                    known.last_timestamp_unix,
                    now_secs(),
                    self.max_head_age,
                ));
                counts.not_modified += 1;
                let chunks = cached.unwrap_or_default();
                let synced = self.sync_objects(&chunks, &mut takedowns, counts, warnings);
                self.save_takedowns(state, takedowns)?;
                return synced;
            }
            (FetchOutcome::NotModified, _) => return Err("log head: unexpected 304".to_string()),
            (FetchOutcome::Modified { body, .. }, _) => {
                serde_json::from_slice(&body).map_err(|e| format!("bad log head: {e}"))?
            }
        };
        verify_relay_head(&head, &self.trusted)?;
        if let Some(prev) = &prev {
            check_relay_history(&head, prev)?;
        }
        warnings.extend(relay_age_warning(
            head.timestamp_unix,
            now_secs(),
            self.max_head_age,
        ));
        if known.is_some_and(|p| p.last_head_sha256 == head.head_sha256) {
            counts.not_modified += 1;
        } else {
            counts.modified += 1;
        }
        let (chunks, first_new) = walk_relay_chunks(
            &self.base,
            &head,
            prev.as_ref(),
            cached.unwrap_or_default(),
            self.tls,
        )?;
        let entries = match self.sync_objects(&chunks, &mut takedowns, counts, warnings) {
            Ok(entries) => entries,
            Err(e) => {
                self.save_takedowns(state, takedowns)?;
                return Err(e);
            }
        };

        for (index, chunk) in (0u32..).zip(&chunks).skip(first_new) {
            atomic_write(&relay_chunk_path(self.cache, &self.fp, index), &chunk.raw)?;
        }
        state.relays.insert(
            self.fp.clone(),
            RelayState {
                last_seq: head.seq,
                last_head_sha256: head.head_sha256,
                last_timestamp_unix: head.timestamp_unix,
                last_verified_chunk_index: chunks.last().map(|_| head.head_chunk_index),
                last_verified_chunk_sha256: chunks.last().map(|c| c.sha256.clone()),
                takedowns,
            },
        );
        // Saved now so that a later failure in this sync cannot undo rollback protection. The
        // index is marked out of date until it has been rebuilt.
        state.index_written = false;
        save_state(self.cache, state)?;
        Ok(entries)
    }
}

fn warn_missing(what: &str, ids: &[&str], warnings: &mut Vec<String>) {
    if let Some(first) = ids.first() {
        warnings.push(format!(
            "the log lists {} {what}(s) the relay does not serve (first: {first})",
            ids.len()
        ));
    }
}

/// The pinned relay key: relays sign with ML-DSA-87 only.
fn relay_trust_key(path: &Path) -> Result<TrustedPubKey, String> {
    let key = catalog_trust_key(path)?;
    if key.alg != SIG_ALG_ML_DSA_87 || key.pubkey.len() != ML_DSA_87_PK_LEN {
        return Err(format!(
            "relay key '{}' is not an ML-DSA-87 public key",
            path.display()
        ));
    }
    Ok(key)
}

/// Syncs one relay. Returns its index entries, and its fingerprint when its current head
/// verified. A relay that fails still contributes the records verified earlier.
fn sync_relay(
    cache: &Path,
    source: &CanonSource,
    state: &mut StateFile,
    req: &SyncRequest,
    tls: Option<&TlsConfig>,
    counts: &mut FetchCounts,
    warnings: &mut Vec<String>,
) -> (Vec<CanonEntry>, Option<String>) {
    let mut found = Vec::new();
    let trusted = source
        .trust
        .as_deref()
        .ok_or_else(|| "missing --trust".to_string())
        .and_then(|path| relay_trust_key(Path::new(path)));
    let outcome = match trusted {
        Err(e) => {
            found.push(e);
            (Vec::new(), None)
        }
        Ok(trusted) => {
            let relay = RelaySync {
                cache,
                base: as_fetch_url(&source.url),
                fp: sha256_hex(&trusted.pubkey),
                trusted,
                force: req.force,
                max_head_age: req.max_head_age_secs.unwrap_or(DEFAULT_MAX_HEAD_AGE_SECS),
                tls,
            };
            match relay.advance(state, counts, &mut found) {
                Ok(entries) => (entries, Some(relay.fp)),
                Err(e) => {
                    found.push(e);
                    let chunks = state
                        .relays
                        .get(&relay.fp)
                        .and_then(|prev| load_relay_chunks(cache, &relay.fp, prev))
                        .unwrap_or_default();
                    (cached_relay_records(cache, &chunks), None)
                }
            }
        }
    };
    // Parse errors can quote relay bytes; keep control characters away from the terminal.
    warnings.extend(
        found
            .into_iter()
            .map(|w| format!("relay {} ({}): {}", source.id, source.url, printable(&w))),
    );
    outcome
}

fn printable(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

// ---- submitting to a relay ------------------------------------------------------------------

/// One locally verified object, ready to be posted.
struct Submission {
    kind: RelayKind,
    id: String,
    body: Vec<u8>,
}

/// What the relay did with one object. `status` is `accepted`, `duplicate`, `gone` (taken down,
/// with a receipt that verified) or `failed`.
#[derive(Debug, Clone, Serialize)]
pub struct SubmitResult {
    pub kind: String,
    pub id: String,
    pub status: String,
    /// `None` when there was no usable HTTP response.
    pub http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub takedown: Option<CanonTakedownReceipt>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Deserialize)]
struct SubmitReply {
    status: String,
    kind: String,
    id: String,
    log_seq: Option<u64>,
    head_seq: u64,
    head_sha256: String,
}

fn submission_record(path: &Path) -> Result<(Submission, SignedPackageRecord), String> {
    let bad = |e: String| format!("--record '{}': {e}", path.display());
    let bytes = read_bounded(path, MAX_RELAY_RECORD_BYTES).map_err(|e| bad(e.to_string()))?;
    let (rec, id) = open_record(&bytes).map_err(bad)?;
    let body = serde_json::to_vec(&rec).map_err(|e| bad(e.to_string()))?;
    if body.len() > MAX_SUBMIT_RECORD_BYTES {
        return Err(bad(format!(
            "relays accept at most {MAX_SUBMIT_RECORD_BYTES} bytes"
        )));
    }
    let kind = RelayKind::Record;
    Ok((Submission { kind, id, body }, rec))
}

fn submission_msg(path: &Path) -> Result<Submission, String> {
    let bad = |e: String| format!("--msg '{}': {e}", path.display());
    let bytes = read_bounded(path, 2 * MAX_SUBMIT_MSG_BYTES).map_err(|e| bad(e.to_string()))?;
    let (env, id) = open_msg(&bytes).map_err(bad)?;
    let body = serde_json::to_vec(&env).map_err(|e| bad(e.to_string()))?;
    if body.len() > MAX_SUBMIT_MSG_BYTES {
        return Err(bad(format!(
            "relays accept at most {MAX_SUBMIT_MSG_BYTES} bytes"
        )));
    }
    let kind = RelayKind::Msg;
    Ok(Submission { kind, id, body })
}

/// The id is the bundle's own `bundle_id`, the one its record names. That hash covers the ROOTS
/// section, not the whole file: a signature added later must not change it.
fn submission_bundle(path: &Path) -> Result<Submission, String> {
    let bad = |e: String| format!("--bundle '{}': {e}", path.display());
    let body = std::fs::read(path).map_err(|e| bad(e.to_string()))?;
    let bundle = Bundle::from_bytes(&body).map_err(|e| bad(e.to_string()))?;
    Ok(Submission {
        kind: RelayKind::Bundle,
        id: bundle.bundle_id_hex(),
        body,
    })
}

/// Reads the relay's answer about `item` into `out`, or explains why it is not a success.
fn read_submit_reply(
    reply: &HttpReply,
    item: &Submission,
    trusted: &TrustedPubKey,
    out: &mut SubmitResult,
) -> Result<(), String> {
    #[derive(Deserialize)]
    struct ErrorReply {
        error: String,
    }
    let want = match reply.status {
        200 => "duplicate",
        201 => "accepted",
        410 => {
            let receipt = open_takedown(&reply.body, trusted, item.kind, &item.id)?;
            let error = format!("taken down by the relay: {}", receipt.reason);
            out.status = "gone".to_string();
            out.takedown = Some(receipt);
            return Err(error);
        }
        code => {
            return Err(match serde_json::from_slice::<ErrorReply>(&reply.body) {
                Ok(e) => format!(
                    "HTTP status {code}: {}",
                    e.error.chars().take(512).collect::<String>()
                ),
                Err(_) => format!("HTTP status {code}"),
            })
        }
    };
    let answer: SubmitReply = serde_json::from_slice(&reply.body)
        .map_err(|e| format!("HTTP status {}: bad answer: {e}", reply.status))?;
    if answer.status != want
        || answer.kind != item.kind.name()
        || answer.id != item.id
        || answer.log_seq.is_none() != (want == "duplicate")
        || !is_lower_hex(&answer.head_sha256, 64)
    {
        return Err(format!(
            "HTTP status {}: the answer does not match the submitted object",
            reply.status
        ));
    }
    out.status = answer.status;
    out.log_seq = answer.log_seq;
    out.head_seq = Some(answer.head_seq);
    out.head_sha256 = Some(answer.head_sha256);
    Ok(())
}

fn submit_one(
    base: &str,
    item: &Submission,
    trusted: &TrustedPubKey,
    tls: Option<&TlsConfig>,
) -> SubmitResult {
    let mut out = SubmitResult {
        kind: item.kind.name().to_string(),
        id: item.id.clone(),
        status: "failed".to_string(),
        http_status: None,
        log_seq: None,
        head_seq: None,
        head_sha256: None,
        takedown: None,
        error: None,
    };
    let url = join_url(base, &format!("v1/submit/{}", item.kind.name()));
    let content_type = match item.kind {
        RelayKind::Bundle => "application/octet-stream",
        RelayKind::Record | RelayKind::Msg => "application/json",
    };
    let sent = post_url_bytes(&url, content_type, &item.body, MAX_SUBMIT_REPLY_BYTES, tls)
        .map_err(|e| e.to_string())
        .and_then(|reply| {
            out.http_status = Some(reply.status);
            read_submit_reply(&reply, item, trusted, &mut out)
        });
    out.error = sent.err().map(|e| printable(&e));
    out
}

/// Sync configured sources into `cache` and rebuild the derived index.
pub fn sync_cache(cache: &Path, req: &SyncRequest) -> Result<SyncReport, String> {
    std::fs::create_dir_all(cache.join("advisories").join("messages"))
        .map_err(|e| format!("failed to create canon cache: {e}"))?;
    std::fs::create_dir_all(cache.join("raw"))
        .map_err(|e| format!("failed to create canon raw cache: {e}"))?;
    let tls = tls_from(req.tls_ca.as_deref())?;
    let sources = effective_sources(cache, req)?;
    let mut state = read_json::<StateFile>(&state_path(cache))?.unwrap_or_default();
    let mut warnings = Vec::new();
    let mut collected = Vec::new();
    let mut counts = FetchCounts {
        not_modified: 0,
        modified: 0,
    };
    // Relays store messages too, so this has to precede them.
    let before_advisories = advisory_fingerprint(cache);
    let mut verified_relays = BTreeSet::new();

    for source in &sources {
        match source.kind.as_str() {
            "directory" => {
                let url = directory_cells_url(&source.url);
                match fetch_cached(
                    cache,
                    &source.id,
                    &url,
                    &mut state,
                    req.force,
                    tls.as_ref(),
                    &mut counts,
                )
                .and_then(|body| pkg::parse_directory_cells(&body))
                {
                    Ok(cells) => collected.extend(cells.iter().map(entry_from_directory)),
                    Err(e) => warnings.push(e),
                }
            }
            "catalog" => {
                let origin = as_fetch_url(&source.url);
                let head_url = join_url(&origin, "catalog/head.json");
                let trust = source
                    .trust
                    .as_deref()
                    .ok_or_else(|| format!("catalog source {} is missing --trust", source.id))?;
                let head_body = match fetch_cached(
                    cache,
                    &format!("{}-head", source.id),
                    &head_url,
                    &mut state,
                    req.force,
                    tls.as_ref(),
                    &mut counts,
                ) {
                    Ok(b) => b,
                    Err(e) => {
                        warnings.push(e);
                        continue;
                    }
                };
                let head: CatalogHead = match serde_json::from_slice(&head_body) {
                    Ok(h) => h,
                    Err(e) => {
                        warnings.push(format!("bad catalog head: {e}"));
                        continue;
                    }
                };
                let trusted = match catalog_trust_key(Path::new(trust)) {
                    Ok(key) => key,
                    Err(e) => {
                        warnings.push(e);
                        continue;
                    }
                };
                if let Err(e) = pkg::verify_trusted_head(&head, std::slice::from_ref(&trusted)) {
                    warnings.push(e);
                    continue;
                }
                let snap_url = join_url(
                    &origin,
                    &format!("catalog/{}.json", encode_hex_bytes(&head.snapshot_hash)),
                );
                let snap_body = match fetch_cached(
                    cache,
                    &format!("{}-snap", source.id),
                    &snap_url,
                    &mut state,
                    req.force,
                    tls.as_ref(),
                    &mut counts,
                ) {
                    Ok(b) => b,
                    Err(e) => {
                        warnings.push(e);
                        continue;
                    }
                };
                match serde_json::from_slice::<CatalogSnapshot>(&snap_body) {
                    Ok(snapshot) => {
                        if let Err(e) = snapshot.verify_self() {
                            warnings.push(e.to_string());
                            continue;
                        }
                        if snapshot.head != head {
                            warnings.push(
                                "catalog snapshot embedded head does not match trusted head"
                                    .to_string(),
                            );
                            continue;
                        }
                        collected.extend(
                            snapshot
                                .records
                                .iter()
                                .flat_map(|rec| entries_from_record(rec, CATALOG_SIGNED)),
                        );
                    }
                    Err(e) => warnings.push(format!("bad catalog snapshot: {e}")),
                }
            }
            "relay" => {
                let (entries, verified) = sync_relay(
                    cache,
                    source,
                    &mut state,
                    req,
                    tls.as_ref(),
                    &mut counts,
                    &mut warnings,
                );
                collected.extend(entries);
                verified_relays.extend(verified);
            }
            _ => {}
        }
    }

    let mut advisory_specs: Vec<String> = sources
        .iter()
        .filter(|s| s.kind == "advisory")
        .map(|s| s.url.clone())
        .collect();
    if advisory_specs.is_empty() {
        advisory_specs.push(DEFAULT_RUNTIME_REPO.to_string());
    }
    let adv_cache = cache.join("advisories");
    let opts = SyncOptions::interactive(&adv_cache, tls.as_ref(), req.force);
    let mut advisory_sync_failed = false;
    match advisory_sync::sync_sources(&advisory_specs, &opts) {
        Ok(summary) => warnings.extend(summary.warnings),
        Err(e) => {
            advisory_sync_failed = true;
            warnings.push(format!("advisory sync: {e}"));
        }
    }
    if sources.iter().any(|s| s.kind == "relay") {
        let feeds: BTreeSet<&str> = if advisory_sync_failed {
            BTreeSet::new()
        } else {
            advisory_specs.iter().map(|s| s.trim()).collect()
        };
        let total = verified_relays.len() + feeds.len();
        if total < 2 {
            warnings.push(format!(
                "only {total} advisory source(s) verified in this sync: a single source can omit \
                 advisories and retractions; add another relay or advisory source"
            ));
        }
    }
    for dir in &req.advisory_dirs {
        if let Err(e) = copy_advisory_messages(dir, &cache.join("advisories").join("messages")) {
            warnings.push(e);
        }
    }
    let advisories_changed =
        advisory_sync_failed || advisory_fingerprint(cache) != before_advisories;

    let all_cached =
        counts.not_modified > 0 && counts.modified == 0 && !req.force && !advisories_changed;
    let index_exists = index_path(cache).exists();
    if all_cached && index_exists && state.index_written {
        state.last_sync = now_secs();
        save_state(cache, &state)?;
        let cells = load_index(cache)?.len();
        return Ok(SyncReport {
            cache: cache.display().to_string(),
            cells,
            wrote_index: false,
            not_modified: counts.not_modified,
            warnings,
        });
    }

    let mut merged = merge_entries(collected);
    let ring = TrustRing::empty();
    apply_trust(&mut merged, &ring);
    let messages = load_messages(cache, &req.advisory_dirs)?;
    apply_advisories(&mut merged, &messages, &ring);
    merged.sort_by(|a, b| {
        (&a.package, &a.cell, &a.author_fp, a.seq).cmp(&(&b.package, &b.cell, &b.author_fp, b.seq))
    });
    let index = IndexFile {
        format: INDEX_FORMAT.to_string(),
        last_sync: now_secs(),
        cells: merged,
    };
    let bytes = serde_json::to_vec_pretty(&index).map_err(|e| e.to_string())?;
    atomic_write(&index_path(cache), &bytes)?;
    state.last_sync = index.last_sync;
    state.index_written = true;
    save_state(cache, &state)?;
    Ok(SyncReport {
        cache: cache.display().to_string(),
        cells: index.cells.len(),
        wrote_index: true,
        not_modified: counts.not_modified,
        warnings,
    })
}

pub fn load_index(cache: &Path) -> Result<Vec<CanonEntry>, String> {
    let Some(index) = read_json::<IndexFile>(&index_path(cache))? else {
        return Ok(Vec::new());
    };
    Ok(index.cells)
}

fn copy_advisory_messages(src: &Path, dst: &Path) -> Result<(), String> {
    if !src.is_dir() {
        return Err(format!("advisory directory '{}' is missing", src.display()));
    }
    std::fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    for entry in std::fs::read_dir(src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.ends_with(".bmsg.json") {
            continue;
        }
        let bytes = std::fs::read(entry.path()).map_err(|e| e.to_string())?;
        atomic_write(&dst.join(name.as_ref()), &bytes)?;
    }
    Ok(())
}

fn hidden_status(status: &str) -> bool {
    matches!(status, "retracted" | "security" | "critical")
}

fn csv_match(have: &[String], csv: &str) -> bool {
    let wanted: Vec<&str> = csv
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    have.len() == wanted.len() && have.iter().zip(wanted).all(|(a, b)| a == b)
}

fn license_ok(license: Option<&str>, want: &str) -> bool {
    let Some(license) = license else {
        return false;
    };
    match validate_spdx_license(license) {
        Ok(expr) => license_allowed(&expr, &[want.to_string()], &[]).unwrap_or(false),
        Err(_) => false,
    }
}

fn query_match(query: &str, entry: &CanonEntry) -> bool {
    let hay = format!(
        "{} {} {} {} {} {} {}",
        entry.cell,
        entry.package,
        entry.summary.as_deref().unwrap_or(""),
        entry.keywords.join(" "),
        entry.signature,
        entry.license.as_deref().unwrap_or(""),
        entry.author_fp
    )
    .to_ascii_lowercase();
    query
        .split_ascii_whitespace()
        .all(|tok| hay.contains(&tok.to_ascii_lowercase()))
}

fn exact_match(query: Option<&str>, entry: &CanonEntry) -> bool {
    let Some(query) = query else {
        return false;
    };
    let q = query.trim();
    entry.cell == q || entry.package == q
}

#[derive(Debug, Clone, Serialize)]
pub struct CanonSearchResult {
    pub matches: Vec<CanonEntry>,
    pub hidden: usize,
    pub hidden_by_status: BTreeMap<String, usize>,
}

fn entry_matches_filters(entry: &CanonEntry, filter: &CanonSearchFilter) -> bool {
    if filter.trusted_only && !entry.author_trusted {
        return false;
    }
    if filter.pure && !entry.is_pure {
        return false;
    }
    if !filter.effects.is_empty()
        && !filter
            .effects
            .iter()
            .all(|want| entry.effects.iter().any(|e| e == want))
    {
        return false;
    }
    if let Some(csv) = &filter.args_csv {
        if !csv_match(&entry.args, csv) {
            return false;
        }
    }
    if let Some(csv) = &filter.results_csv {
        if !csv_match(&entry.results, csv) {
            return false;
        }
    }
    if !filter.caps.is_empty()
        && !filter
            .caps
            .iter()
            .all(|cap| entry.entry_caps.iter().any(|c| c == cap))
    {
        return false;
    }
    if let Some(name) = &filter.name {
        if &entry.package != name {
            return false;
        }
    }
    if let Some(license) = &filter.license {
        if !license_ok(entry.license.as_deref(), license) {
            return false;
        }
    }
    if let Some(author) = &filter.author {
        if &entry.author_fp != author {
            return false;
        }
    }
    if let Some(query) = &filter.query {
        if !query_match(query, entry) {
            return false;
        }
    }
    true
}

/// Search the derived index. Trust and advisory joins are applied for this call.
pub fn search_canon(
    cache: &Path,
    filter: &CanonSearchFilter,
    ring: &TrustRing,
) -> Result<Vec<CanonEntry>, String> {
    Ok(search_canon_report(cache, filter, ring)?.matches)
}

/// Search and report how many otherwise matching cells were hidden by advisory status.
pub fn search_canon_report(
    cache: &Path,
    filter: &CanonSearchFilter,
    ring: &TrustRing,
) -> Result<CanonSearchResult, String> {
    let mut cells = load_index(cache)?;
    apply_trust(&mut cells, ring);
    let messages = load_messages(cache, &[])?;
    apply_advisories(&mut cells, &messages, ring);
    let mut hidden_by_status: BTreeMap<String, usize> = BTreeMap::new();
    cells.retain(|entry| {
        if !entry_matches_filters(entry, filter) {
            return false;
        }
        if !filter.include_advised && hidden_status(&entry.advisory_status) {
            *hidden_by_status
                .entry(entry.advisory_status.clone())
                .or_default() += 1;
            return false;
        }
        true
    });
    let hidden = hidden_by_status.values().sum();
    let query = filter.query.as_deref();
    cells.sort_by(|a, b| {
        b.author_trusted
            .cmp(&a.author_trusted)
            .then_with(|| {
                is_signed_source(&b.verified_source).cmp(&is_signed_source(&a.verified_source))
            })
            .then_with(|| (b.advisory_status == "clean").cmp(&(a.advisory_status == "clean")))
            .then_with(|| exact_match(query, b).cmp(&exact_match(query, a)))
            .then_with(|| b.seq.cmp(&a.seq))
            .then_with(|| {
                (&a.package, &a.cell, &a.author_fp).cmp(&(&b.package, &b.cell, &b.author_fp))
            })
    });
    if let Some(limit) = filter.limit {
        cells.truncate(limit);
    }
    Ok(CanonSearchResult {
        matches: cells,
        hidden,
        hidden_by_status,
    })
}

pub fn hidden_note(result: &CanonSearchResult) -> Option<String> {
    if result.hidden == 0 {
        return None;
    }
    let parts: Vec<String> = result
        .hidden_by_status
        .iter()
        .map(|(status, count)| format!("{count} {status}"))
        .collect();
    Some(format!(
        "{} hidden: {} — pass --include-advised",
        result.hidden,
        parts.join(", ")
    ))
}

/// Inspect one cell by name, 64-hex `core_hash`, or `<author_fp>/<package>/<cell>@<seq>` selector.
pub fn inspect_entry(cache: &Path, selector: &str, ring: &TrustRing) -> Result<CanonEntry, String> {
    let mut cells = load_index(cache)?;
    apply_trust(&mut cells, ring);
    let messages = load_messages(cache, &[])?;
    apply_advisories(&mut cells, &messages, ring);
    let selector = selector.trim();
    let found = cells.into_iter().find(|entry| {
        entry.cell == selector
            || entry.core_hash.as_deref() == Some(selector)
            || format!(
                "{}/{}/{}@{}",
                entry.author_fp, entry.package, entry.cell, entry.seq
            ) == selector
            || format!("{}/{}@{}", entry.author_fp, entry.package, entry.seq) == selector
    });
    found.ok_or_else(|| format!("no canon entry matches '{selector}'"))
}

pub fn advisories_for_hash(
    cache: &Path,
    core_hash: &str,
    ring: &TrustRing,
) -> Result<Vec<AdvisorySummary>, String> {
    if core_hash.len() != 64 || !core_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("core_hash must be 64 hex characters".to_string());
    }
    let mut cells = load_index(cache)?;
    let messages = load_messages(cache, &[])?;
    apply_advisories(&mut cells, &messages, ring);
    if let Some(entry) = cells
        .iter()
        .find(|e| e.core_hash.as_deref() == Some(core_hash))
    {
        return Ok(entry.advisories.clone());
    }
    // Hash may be advised even when the cell is absent from the index.
    let mut probe = CanonEntry {
        cell: String::new(),
        package: String::new(),
        seq: 0,
        author_fp: String::new(),
        bundle_id: String::new(),
        signature: String::new(),
        args: Vec::new(),
        results: Vec::new(),
        effects: Vec::new(),
        is_pure: true,
        entry_caps: Vec::new(),
        license: None,
        summary: None,
        keywords: Vec::new(),
        core_hash: Some(core_hash.to_ascii_lowercase()),
        verified_source: String::new(),
        author_trusted: false,
        author_label: None,
        advisory_status: String::new(),
        advisories: Vec::new(),
        superseded_by: None,
    };
    apply_advisories(std::slice::from_mut(&mut probe), &messages, ring);
    let mut found = probe.advisories;
    let hash = core_hash.to_ascii_lowercase();
    for (_file, envelope) in &messages.envelopes {
        let Ok(verified) = envelope.verify() else {
            continue;
        };
        if verified.kind != KIND_RETRACT {
            continue;
        }
        if !ring.is_empty() && crate::msg::check_trust(&verified, ring, Some("author")).is_err() {
            continue;
        }
        let Ok(payload) = parse_payload::<Retraction>(&verified) else {
            continue;
        };
        if payload.target_hash == hash {
            found.push(AdvisorySummary {
                kind: "retract".to_string(),
                severity: payload.severity.as_str().to_string(),
                reason: payload.reason.clone(),
                signer_fingerprint: verified.fingerprint_hex(),
            });
        }
    }
    Ok(found)
}

#[derive(Debug, Clone, Serialize)]
pub struct CanonSummary {
    pub total_cells: usize,
    pub catalog_signed: usize,
    pub relay_signed: usize,
    /// Cells from any signed source: `catalog_signed + relay_signed`.
    pub verified_cells: usize,
    pub directory_unverified: usize,
    pub trusted_authors: usize,
    pub clean: usize,
    pub advised_or_retracted: usize,
    pub last_sync: u64,
}

pub fn cache_summary(cache: &Path, ring: &TrustRing) -> Result<CanonSummary, String> {
    let cells = search_canon(
        cache,
        &CanonSearchFilter {
            include_advised: true,
            ..CanonSearchFilter::default()
        },
        ring,
    )?;
    let state = read_json::<StateFile>(&state_path(cache))?.unwrap_or_default();
    Ok(CanonSummary {
        total_cells: cells.len(),
        catalog_signed: cells
            .iter()
            .filter(|c| c.verified_source == CATALOG_SIGNED)
            .count(),
        relay_signed: cells
            .iter()
            .filter(|c| c.verified_source == RELAY_SIGNED)
            .count(),
        verified_cells: cells
            .iter()
            .filter(|c| is_signed_source(&c.verified_source))
            .count(),
        directory_unverified: cells
            .iter()
            .filter(|c| c.verified_source == "directory_unverified")
            .count(),
        trusted_authors: cells.iter().filter(|c| c.author_trusted).count(),
        clean: cells
            .iter()
            .filter(|c| c.advisory_status == "clean")
            .count(),
        advised_or_retracted: cells
            .iter()
            .filter(|c| hidden_status(&c.advisory_status) || c.advisory_status == "bug")
            .count(),
        last_sync: state.last_sync,
    })
}

fn canon_help() -> &'static str {
    "usage:\n  binaric canon sync [--directory <url>]... [--index <url> --trust <cat.bpub>]... [--relay <url> --trust <relay.bpub.json>]... [--max-head-age-secs <n>] [--advisory-source <spec>]... [--advisories <dir>]... [--cache <dir>] [--force] [--tls-ca <pem>] [--json]\n  binaric canon submit --relay <url> --trust <relay.bpub.json> (--record <file.pkg.json> [--bundle <file.bnr>] | --msg <file.bmsg.json> | --bundle <file.bnr>) [--tls-ca <pem>] [--json]\n  binaric canon search [<query>...] [--pure] [--effect <e>]... [--args <csv>] [--results <csv>] [--cap <c>]... [--name <pkg>] [--license <spdx>] [--author <fp>] [--trusted-only] [--include-advised] [--limit <n>] [--cache <dir>] [--trust-dir <dir>] [--use-trust-store] [--sync] [--json]\n  binaric canon inspect <cell_or_hash_or_selector> [--cache <dir>] [--trust-dir <dir>] [--use-trust-store] [--json]\n  binaric canon sources [list | add-directory <url> | add-index <url> --trust <cat.bpub> | add-relay <url> --trust <relay.bpub.json> | add-advisory <spec> | remove <id>] [--cache <dir>] [--json]"
}

fn take_cache(args: &[String], i: &mut usize, cache: &mut Option<PathBuf>) -> Result<bool, String> {
    if args[*i] == "--cache" {
        let path = args
            .get(*i + 1)
            .ok_or_else(|| "--cache requires a directory".to_string())?;
        *cache = Some(PathBuf::from(path));
        *i += 2;
        return Ok(true);
    }
    Ok(false)
}

fn resolve_cache(cache: Option<PathBuf>) -> Result<PathBuf, String> {
    match cache {
        Some(path) => Ok(path),
        None => default_cache_dir(),
    }
}

/// `binaric canon ...`
pub fn run_cli(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None | Some("help") | Some("--help") | Some("-h") => {
            println!("{}", canon_help());
            Ok(())
        }
        Some("sync") => cli_sync(&args[1..]),
        Some("submit") => cli_submit(&args[1..]),
        Some("search") => cli_search(&args[1..]),
        Some("inspect") => cli_inspect(&args[1..]),
        Some("sources") => cli_sources(&args[1..]),
        Some(other) => Err(format!(
            "unknown canon subcommand '{other}'\n{}",
            canon_help()
        )),
    }
}

fn cli_sync(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{}", canon_help());
        return Ok(());
    }
    let mut req = SyncRequest::default();
    let mut cache = None;
    let mut json = false;
    // The `--index` or `--relay` still waiting for its `--trust`.
    let mut pending: Option<(&str, String)> = None;
    let mut i = 0;
    while i < args.len() {
        if take_cache(args, &mut i, &mut cache)? {
            continue;
        }
        match args[i].as_str() {
            "--directory" => {
                req.directories.push(
                    args.get(i + 1)
                        .ok_or_else(|| "--directory requires a URL".to_string())?
                        .clone(),
                );
                i += 2;
            }
            flag @ ("--index" | "--relay") => {
                if let Some((open, _)) = pending {
                    return Err(format!("{open} requires --trust <key.bpub.json>"));
                }
                let url = args
                    .get(i + 1)
                    .ok_or_else(|| format!("{flag} requires a URL"))?;
                pending = Some((flag, url.clone()));
                i += 2;
            }
            "--max-head-age-secs" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "--max-head-age-secs requires a number".to_string())?;
                req.max_head_age_secs = Some(
                    raw.parse()
                        .map_err(|e| format!("--max-head-age-secs: {e}"))?,
                );
                i += 2;
            }
            "--trust" => {
                let trust = args
                    .get(i + 1)
                    .ok_or_else(|| "--trust requires a public key file".to_string())?
                    .clone();
                match pending.take() {
                    Some(("--relay", url)) => req.relays.push((url, trust)),
                    Some((_, url)) => req.indexes.push((url, trust)),
                    None => return Err("--trust must follow --index or --relay".to_string()),
                }
                i += 2;
            }
            "--advisory-source" => {
                req.advisory_sources.push(
                    args.get(i + 1)
                        .ok_or_else(|| "--advisory-source requires a spec".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--advisories" => {
                req.advisory_dirs
                    .push(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        "--advisories requires a directory".to_string()
                    })?));
                i += 2;
            }
            "--force" => {
                req.force = true;
                i += 1;
            }
            "--tls-ca" => {
                req.tls_ca = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--tls-ca requires a PEM path".to_string())?,
                ));
                i += 2;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            other => return Err(format!("unknown option '{other}' for canon sync")),
        }
    }
    if let Some((open, _)) = pending {
        return Err(format!("{open} requires --trust <key.bpub.json>"));
    }
    let cache = resolve_cache(cache)?;
    let report = sync_cache(&cache, &req)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        println!(
            "canon cache {} cells={} wrote_index={} not_modified={}",
            report.cache, report.cells, report.wrote_index, report.not_modified
        );
        for warning in &report.warnings {
            eprintln!("warning: {warning}");
        }
    }
    Ok(())
}

/// Every file, the key and the options are checked before the first request.
fn cli_submit(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{}", canon_help());
        return Ok(());
    }
    let mut opts: BTreeMap<&str, &str> = BTreeMap::new();
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => {
                json = true;
                i += 1;
            }
            flag @ ("--relay" | "--trust" | "--record" | "--bundle" | "--msg" | "--tls-ca") => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| format!("{flag} requires a value"))?;
                if opts.insert(flag, value).is_some() {
                    return Err(format!("{flag} was given twice"));
                }
                i += 2;
            }
            other => return Err(format!("unknown option '{other}' for canon submit")),
        }
    }
    let path = |flag: &str| opts.get(flag).map(|raw| Path::new(*raw));
    let relay = opts
        .get("--relay")
        .ok_or_else(|| "canon submit requires --relay <url>".to_string())?
        .trim();
    let trusted = relay_trust_key(
        path("--trust")
            .ok_or_else(|| "canon submit requires --trust <relay.bpub.json>".to_string())?,
    )?;
    let tls = tls_from(path("--tls-ca"))?;

    let items = match (path("--record"), path("--msg"), path("--bundle")) {
        (Some(record), None, bundle) => {
            let (item, rec) = submission_record(record)?;
            // The relay takes a bundle only once it has the record naming it, so record first.
            let mut items = vec![item];
            if let Some(bundle) = bundle {
                let item = submission_bundle(bundle)?;
                let named = encode_hex_bytes(&rec.bundle_id);
                if item.id != named {
                    return Err(format!(
                        "the record names bundle {named}, but '{}' is bundle {}",
                        bundle.display(),
                        item.id
                    ));
                }
                if let Some(expected) = rec.bundle_file_blake3 {
                    let actual = *blake3::hash(&item.body).as_bytes();
                    if actual != expected {
                        return Err(format!(
                            "the record commits to bundle_file_blake3 {}, but '{}' hashes to {}",
                            encode_hex_bytes(&expected),
                            bundle.display(),
                            encode_hex_bytes(&actual)
                        ));
                    }
                }
                items.push(item);
            }
            items
        }
        (None, Some(msg), None) => vec![submission_msg(msg)?],
        (None, None, Some(bundle)) => vec![submission_bundle(bundle)?],
        _ => {
            return Err(
                "canon submit takes --record [--bundle], --msg, or --bundle alone".to_string(),
            )
        }
    };

    let mut results: Vec<SubmitResult> = Vec::new();
    for item in &items {
        let result = submit_one(relay, item, &trusted, tls.as_ref());
        let failed = result.error.is_some();
        if !json && !failed {
            println!("{} {} {}", result.status, result.kind, result.id);
        }
        results.push(result);
        if failed {
            break;
        }
    }
    let failure = results.last().and_then(|r| {
        let error = r.error.as_ref()?;
        Some(format!("canon submit: {} {}: {error}", r.kind, r.id))
    });
    if json {
        let report = serde_json::json!({
            "ok": failure.is_none(), "relay": relay, "results": results,
        });
        println!("{report:#}");
    }
    failure.map_or(Ok(()), Err)
}

fn cli_search(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{}", canon_help());
        return Ok(());
    }
    let mut filter = CanonSearchFilter::default();
    let mut cache = None;
    let mut trust_dir = None;
    let mut use_store = false;
    let mut sync = false;
    let mut json = false;
    let mut query = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if take_cache(args, &mut i, &mut cache)? {
            continue;
        }
        match args[i].as_str() {
            "--pure" => {
                filter.pure = true;
                i += 1;
            }
            "--effect" => {
                filter.effects.push(
                    args.get(i + 1)
                        .ok_or_else(|| "--effect requires a name".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--args" => {
                filter.args_csv = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--args requires a csv".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--results" => {
                filter.results_csv = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--results requires a csv".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--cap" => {
                filter.caps.push(
                    args.get(i + 1)
                        .ok_or_else(|| "--cap requires a name".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--name" => {
                filter.name = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--name requires a package".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--license" => {
                filter.license = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--license requires an SPDX id".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--author" => {
                filter.author = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--author requires a fingerprint".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--trusted-only" => {
                filter.trusted_only = true;
                i += 1;
            }
            "--include-advised" => {
                filter.include_advised = true;
                i += 1;
            }
            "--limit" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "--limit requires a number".to_string())?;
                filter.limit = Some(raw.parse().map_err(|e| format!("--limit: {e}"))?);
                i += 2;
            }
            "--trust-dir" => {
                trust_dir =
                    Some(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        "--trust-dir requires a directory".to_string()
                    })?));
                i += 2;
            }
            "--use-trust-store" => {
                use_store = true;
                i += 1;
            }
            "--sync" => {
                sync = true;
                i += 1;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}' for canon search"));
            }
            other => {
                query.push(other.to_string());
                i += 1;
            }
        }
    }
    if !query.is_empty() {
        filter.query = Some(query.join(" "));
    }
    let cache = resolve_cache(cache)?;
    if sync {
        let report = sync_cache(&cache, &SyncRequest::default())?;
        for warning in &report.warnings {
            eprintln!("warning: {warning}");
        }
    }
    let ring = load_trust_ring(trust_dir.as_deref(), use_store)?;
    let result = search_canon_report(&cache, &filter, &ring)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&result).unwrap());
    } else {
        if result.matches.is_empty() {
            println!("no canon matches");
        } else {
            for hit in &result.matches {
                println!(
                    "{} {}@{} {} {} {}",
                    hit.package,
                    hit.cell,
                    hit.seq,
                    hit.verified_source,
                    hit.advisory_status,
                    hit.core_hash.as_deref().unwrap_or("-")
                );
            }
        }
        if let Some(note) = hidden_note(&result) {
            println!("{note}");
        }
    }
    Ok(())
}

fn cli_inspect(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{}", canon_help());
        return Ok(());
    }
    let mut cache = None;
    let mut trust_dir = None;
    let mut use_store = false;
    let mut json = false;
    let mut selector = None;
    let mut i = 0;
    while i < args.len() {
        if take_cache(args, &mut i, &mut cache)? {
            continue;
        }
        match args[i].as_str() {
            "--trust-dir" => {
                trust_dir =
                    Some(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        "--trust-dir requires a directory".to_string()
                    })?));
                i += 2;
            }
            "--use-trust-store" => {
                use_store = true;
                i += 1;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}' for canon inspect"));
            }
            other => {
                selector = Some(other.to_string());
                i += 1;
            }
        }
    }
    let selector = selector.ok_or_else(|| "canon inspect requires a selector".to_string())?;
    let cache = resolve_cache(cache)?;
    let ring = load_trust_ring(trust_dir.as_deref(), use_store)?;
    let entry = inspect_entry(&cache, &selector, &ring)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&entry).unwrap());
    } else {
        println!(
            "{} {}@{} {} {}",
            entry.package, entry.cell, entry.seq, entry.verified_source, entry.advisory_status
        );
    }
    Ok(())
}

fn cli_sources(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{}", canon_help());
        return Ok(());
    }
    let mut cache = None;
    let mut json = false;
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if take_cache(args, &mut i, &mut cache)? {
            continue;
        }
        if args[i] == "--json" {
            json = true;
            i += 1;
            continue;
        }
        rest.push(args[i].clone());
        i += 1;
    }
    let cache = resolve_cache(cache)?;
    match rest.first().map(String::as_str) {
        None | Some("list") => {
            let sources = load_sources(&cache)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&sources).unwrap());
            } else if sources.is_empty() {
                println!("no canon sources");
            } else {
                for source in sources {
                    println!("{} {} {}", source.id, source.kind, source.url);
                }
            }
        }
        Some("add-directory") => {
            let url = rest
                .get(1)
                .ok_or_else(|| "add-directory requires a URL".to_string())?;
            let sources = load_sources(&cache)?;
            let source = add_source(
                &cache,
                CanonSource {
                    id: next_id(&sources, "dir"),
                    kind: "directory".to_string(),
                    url: url.clone(),
                    trust: None,
                },
            )?;
            println!("{}", source.id);
        }
        Some("add-index") => {
            let url = rest
                .get(1)
                .ok_or_else(|| "add-index requires a URL".to_string())?;
            let trust = rest
                .windows(2)
                .find(|w| w[0] == "--trust")
                .map(|w| w[1].clone())
                .ok_or_else(|| "add-index requires --trust <cat.bpub>".to_string())?;
            let sources = load_sources(&cache)?;
            let source = add_source(
                &cache,
                CanonSource {
                    id: next_id(&sources, "idx"),
                    kind: "catalog".to_string(),
                    url: url.clone(),
                    trust: Some(trust),
                },
            )?;
            println!("{}", source.id);
        }
        Some("add-relay") => {
            let (url, trust) = match &rest[1..] {
                [url, flag, trust] if flag == "--trust" => (url, trust),
                _ => return Err("usage: add-relay <url> --trust <relay.bpub.json>".to_string()),
            };
            relay_trust_key(Path::new(trust))?;
            let sources = load_sources(&cache)?;
            let source = add_source(
                &cache,
                CanonSource {
                    id: next_id(&sources, "relay"),
                    kind: "relay".to_string(),
                    url: url.clone(),
                    trust: Some(absolute_path(trust)),
                },
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&source).unwrap());
            } else {
                println!("{}", source.id);
            }
        }
        Some("add-advisory") => {
            let spec = rest
                .get(1)
                .ok_or_else(|| "add-advisory requires a spec".to_string())?;
            let sources = load_sources(&cache)?;
            let source = add_source(
                &cache,
                CanonSource {
                    id: next_id(&sources, "adv"),
                    kind: "advisory".to_string(),
                    url: spec.clone(),
                    trust: None,
                },
            )?;
            println!("{}", source.id);
        }
        Some("remove") => {
            let id = rest
                .get(1)
                .ok_or_else(|| "remove requires a source id".to_string())?;
            if remove_source(&cache, id)? {
                println!("removed {id}");
            } else {
                return Err(format!("unknown source id '{id}'"));
            }
        }
        Some(other) => return Err(format!("unknown canon sources command '{other}'")),
    }
    Ok(())
}
