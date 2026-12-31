//! Unified local Canon cache: directory feeds, signed catalog mirrors, and advisories.

use crate::advisory::{
    check_auditor, parse_payload, Advisory, Messages, Retraction, KIND_ADVISORY, KIND_RETRACT,
};
use crate::advisory_sync::{self, SyncOptions, DEFAULT_RUNTIME_REPO};
use crate::bundle::{decode_hex_bytes, encode_hex_bytes, load_pubkey_file, TrustedPubKey};
use crate::cloud::format_effect_names;
use crate::license::{license_allowed, validate_spdx_license};
use crate::pkg::{self, CatalogHead, CatalogSnapshot, DirectoryCell};
use crate::pkg_http::{fetch_conditional, FetchOutcome};
use crate::trust::{self, TrustRing};
use binaric_crypto_rt::tls::TlsConfig;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_FEED_BYTES: usize = 16 * 1024 * 1024;
const SOURCES_FORMAT: &str = "binaric-canon-sources/1";
const INDEX_FORMAT: &str = "binaric-canon-index/1";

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

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StateFile {
    #[serde(default)]
    sources: BTreeMap<String, SourceState>,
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

fn entries_from_catalog(snapshot: &CatalogSnapshot) -> Vec<CanonEntry> {
    let mut out = Vec::new();
    for rec in &snapshot.records {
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
                verified_source: "catalog_signed".to_string(),
                author_trusted: false,
                author_label: None,
                advisory_status: "unknown_hash".to_string(),
                advisories: Vec::new(),
                superseded_by: None,
            });
        }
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
                let prefer_new = entry.verified_source == "catalog_signed"
                    && old.verified_source != "catalog_signed";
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
                        collected.extend(entries_from_catalog(&snapshot));
                    }
                    Err(e) => warnings.push(format!("bad catalog snapshot: {e}")),
                }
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
    let before_advisories = advisory_fingerprint(cache);
    let opts = SyncOptions::interactive(&adv_cache, tls.as_ref(), req.force);
    let mut advisory_sync_failed = false;
    match advisory_sync::sync_sources(&advisory_specs, &opts) {
        Ok(summary) => warnings.extend(summary.warnings),
        Err(e) => {
            advisory_sync_failed = true;
            warnings.push(format!("advisory sync: {e}"));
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
        let bytes = serde_json::to_vec_pretty(&state).map_err(|e| e.to_string())?;
        atomic_write(&state_path(cache), &bytes)?;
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
    let state_bytes = serde_json::to_vec_pretty(&state).map_err(|e| e.to_string())?;
    atomic_write(&state_path(cache), &state_bytes)?;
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
                (b.verified_source == "catalog_signed")
                    .cmp(&(a.verified_source == "catalog_signed"))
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
            .filter(|c| c.verified_source == "catalog_signed")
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
    "usage:\n  binaric canon sync [--directory <url>]... [--index <url> --trust <cat.bpub>]... [--advisory-source <spec>]... [--advisories <dir>]... [--cache <dir>] [--force] [--tls-ca <pem>] [--json]\n  binaric canon search [<query>...] [--pure] [--effect <e>]... [--args <csv>] [--results <csv>] [--cap <c>]... [--name <pkg>] [--license <spdx>] [--author <fp>] [--trusted-only] [--include-advised] [--limit <n>] [--cache <dir>] [--trust-dir <dir>] [--use-trust-store] [--sync] [--json]\n  binaric canon inspect <cell_or_hash_or_selector> [--cache <dir>] [--trust-dir <dir>] [--use-trust-store] [--json]\n  binaric canon sources [list | add-directory <url> | add-index <url> --trust <cat.bpub> | add-advisory <spec> | remove <id>] [--cache <dir>] [--json]"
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
    let mut pending_index: Option<String> = None;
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
            "--index" => {
                pending_index = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--index requires a URL".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--trust" => {
                let trust = args
                    .get(i + 1)
                    .ok_or_else(|| "--trust requires a catalog public key".to_string())?
                    .clone();
                let url = pending_index
                    .take()
                    .ok_or_else(|| "--trust must follow --index".to_string())?;
                req.indexes.push((url, trust));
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
    if pending_index.is_some() {
        return Err("--index requires --trust <cat.bpub>".to_string());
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
        sync_cache(&cache, &SyncRequest::default())?;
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
