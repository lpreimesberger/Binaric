// Copyright (c) 2026 Creative Artistic Technology Camp

//! GitHub Security Advisory (GHSA) sync, ETag cache, and non-blocking runtime "UPDATE ME"
//! checks. Signed `binaric-msg-v1` envelopes travel inside fenced ```` ```binaric-msg-v1 ````
//! markdown blocks in GHSA descriptions (or static JSON feeds); raw GHSA vulnerability ranges
//! also surface as warn-only runtime update notices. Runtime advisories never block execution.

use crate::advisory::{
    self, parse_release_version, version_is_affected, Messages, RuntimeAdvisory, RuntimeComponent,
    Severity, TargetOs,
};
use crate::ir::EffectMask;
use crate::msg::{self, Envelope};
use crate::pkg_http::{fetch_url_with_options, FetchOptions, FetchOutcome};
use crate::trust::{self, TrustRing};
use binaric_crypto_rt::tls::TlsConfig;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const DEFAULT_RUNTIME_REPO: &str = "github:lpreimesberger/Binaric";
pub const AUTO_REFRESH_TTL_SECS: u64 = 24 * 60 * 60;
pub const ERROR_BACKOFF_SECS: u64 = 60 * 60;
pub const MAX_FEED_BYTES: usize = 16 * 1024 * 1024;
const AUTO_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const AUTO_IO_TIMEOUT: Duration = Duration::from_secs(3);
const SYNC_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const SYNC_IO_TIMEOUT: Duration = Duration::from_secs(20);
const FENCE_TAG: &str = "binaric-msg-v1";

/// `$BINARIC_ADVISORY_CACHE` when non-empty, otherwise the platform cache directory.
pub fn default_advisory_cache_dir() -> Result<PathBuf, String> {
    if let Some(dir) = std::env::var_os("BINARIC_ADVISORY_CACHE") {
        if !dir.is_empty() {
            return Ok(PathBuf::from(dir));
        }
    }
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            if !local.is_empty() {
                return Ok(PathBuf::from(local).join("binaric").join("advisories"));
            }
        }
        if let Some(appdata) = std::env::var_os("APPDATA") {
            if !appdata.is_empty() {
                return Ok(PathBuf::from(appdata).join("binaric").join("advisories"));
            }
        }
    }
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME") {
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg).join("binaric").join("advisories"));
        }
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .ok_or_else(|| "cannot resolve the advisory cache directory: HOME is unset".to_string())?;
    Ok(PathBuf::from(home)
        .join(".cache")
        .join("binaric")
        .join("advisories"))
}

pub fn messages_dir(cache: &Path) -> PathBuf {
    cache.join("messages")
}

pub fn runtime_ghsa_path(cache: &Path) -> PathBuf {
    cache.join("runtime_ghsa.json")
}

pub fn state_path(cache: &Path) -> PathBuf {
    cache.join("state.json")
}

/// Wraps a `binaric-msg-v1` JSON envelope in a fenced markdown block ready for a GHSA body.
pub fn format_markdown_block(envelope_json: &str) -> String {
    let body = envelope_json.trim_end();
    format!("```{FENCE_TAG}\n{body}\n```\n")
}

/// Extracts and verifies self-consistent `binaric-msg-v1` envelopes from fenced markdown blocks.
/// Unrelated fences are ignored; malformed or invalid `binaric-msg-v1` blocks record warnings.
pub fn extract_envelopes_from_markdown(md: &str) -> (Vec<Envelope>, Vec<String>) {
    let mut envelopes = Vec::new();
    let mut warnings = Vec::new();
    let mut lines = md.lines();
    while let Some(line) = lines.next() {
        let trimmed = line.trim_start();
        let fence_len = trimmed.bytes().take_while(|&b| b == b'`').count();
        if fence_len < 3 {
            continue;
        }
        let tag = trimmed[fence_len..].trim();
        if tag != FENCE_TAG {
            continue;
        }
        let mut body = String::new();
        let mut closed = false;
        for inner in lines.by_ref() {
            let t = inner.trim_start();
            let close_len = t.bytes().take_while(|&b| b == b'`').count();
            if close_len >= fence_len && t[close_len..].trim().is_empty() {
                closed = true;
                break;
            }
            body.push_str(inner);
            body.push('\n');
        }
        if !closed {
            warnings.push("ignored unclosed binaric-msg-v1 markdown fence".to_string());
            break;
        }
        match Envelope::from_json(body.as_bytes()).and_then(|env| {
            env.verify()?;
            Ok(env)
        }) {
            Ok(env) => envelopes.push(env),
            Err(e) => warnings.push(format!("ignored invalid binaric-msg-v1 fence: {e}")),
        }
    }
    (envelopes, warnings)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhsaRuntimeNotice {
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ghsa_id: Option<String>,
    pub component: RuntimeComponent,
    #[serde(default)]
    pub os: TargetOs,
    pub affected_before: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub affected_from: Option<String>,
    pub severity: Severity,
    pub title: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

#[derive(Debug, Default)]
pub struct ParsedFeed {
    pub envelopes: Vec<Envelope>,
    pub runtime_notices: Vec<GhsaRuntimeNotice>,
    pub warnings: Vec<String>,
}

fn ghsa_severity(raw: Option<&str>) -> Severity {
    match raw.map(str::to_ascii_lowercase).as_deref() {
        Some("critical") => Severity::Critical,
        Some("low") => Severity::Bug,
        _ => Severity::Security,
    }
}

fn ghsa_component(name: &str, is_runtime_repo: bool) -> Option<RuntimeComponent> {
    match name.trim().to_ascii_lowercase().as_str() {
        "binaric" => Some(RuntimeComponent::Binaric),
        "binaric-ui" => Some(RuntimeComponent::BinaricUi),
        "binaric-embed" => Some(RuntimeComponent::BinaricEmbed),
        "any" | "*" => Some(RuntimeComponent::Any),
        "" if is_runtime_repo => Some(RuntimeComponent::Any),
        _ => None,
    }
}

fn parse_range_bounds(range: &str) -> (Option<String>, Option<String>) {
    let mut from = None;
    let mut before = None;
    for part in range.split(',') {
        let p = part.trim();
        if let Some(rest) = p.strip_prefix(">=") {
            let v = rest.trim();
            if parse_release_version(v).is_some() {
                from = Some(v.to_string());
            }
        } else if let Some(rest) = p.strip_prefix('<') {
            if !rest.starts_with('=') {
                let v = rest.trim();
                if parse_release_version(v).is_some() {
                    before = Some(v.to_string());
                }
            }
        }
    }
    (from, before)
}

fn patched_version_str(vuln: &Value) -> Option<String> {
    for key in ["first_patched_version", "patched_versions"] {
        match vuln.get(key) {
            Some(Value::String(s)) => {
                let v = s.trim();
                if parse_release_version(v).is_some() {
                    return Some(v.to_string());
                }
            }
            Some(Value::Object(obj)) => {
                if let Some(Value::String(s)) = obj.get("identifier") {
                    let v = s.trim();
                    if parse_release_version(v).is_some() {
                        return Some(v.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_ghsa_item(item: &Value, source: &str, is_runtime_repo: bool, out: &mut ParsedFeed) {
    let state = item
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("published")
        .to_ascii_lowercase();
    if matches!(state.as_str(), "withdrawn" | "draft") {
        return;
    }
    if let Some(desc) = item.get("description").and_then(Value::as_str) {
        let (envs, warns) = extract_envelopes_from_markdown(desc);
        out.envelopes.extend(envs);
        out.warnings.extend(warns);
    }
    let ghsa_id = item
        .get("ghsa_id")
        .and_then(Value::as_str)
        .map(str::to_string);
    let url = item
        .get("html_url")
        .and_then(Value::as_str)
        .map(str::to_string);
    let severity = ghsa_severity(item.get("severity").and_then(Value::as_str));
    let title = item
        .get("summary")
        .and_then(Value::as_str)
        .unwrap_or("Security advisory")
        .to_string();
    let description = item
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .lines()
        .take(3)
        .collect::<Vec<_>>()
        .join(" ");

    let Some(vulns) = item.get("vulnerabilities").and_then(Value::as_array) else {
        return;
    };
    for vuln in vulns {
        let pkg_name = vuln
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let Some(component) = ghsa_component(pkg_name, is_runtime_repo) else {
            continue;
        };
        let os = vuln
            .get("os")
            .and_then(Value::as_str)
            .and_then(|s| TargetOs::parse(&s.to_ascii_lowercase()).ok())
            .unwrap_or(TargetOs::Any);
        let (range_from, range_before) = vuln
            .get("vulnerable_version_range")
            .and_then(Value::as_str)
            .map(parse_range_bounds)
            .unwrap_or((None, None));
        let Some(affected_before) = patched_version_str(vuln).or(range_before) else {
            continue;
        };
        if let Some(ref from_s) = range_from {
            if let (Some(f), Some(b)) = (
                parse_release_version(from_s),
                parse_release_version(&affected_before),
            ) {
                if f >= b {
                    continue;
                }
            }
        }
        out.runtime_notices.push(GhsaRuntimeNotice {
            source: source.to_string(),
            ghsa_id: ghsa_id.clone(),
            component,
            os,
            affected_before,
            affected_from: range_from,
            severity,
            title: title.clone(),
            description: description.clone(),
            url: url.clone(),
        });
    }
}

/// Parses a GHSA JSON array, a single `binaric-msg-v1` envelope, or `{ "messages": [...] }`.
pub fn parse_ghsa_feed(raw: &[u8], source: &str) -> Result<ParsedFeed, String> {
    let val: Value = serde_json::from_slice(raw).map_err(|e| format!("bad advisory feed: {e}"))?;
    let mut out = ParsedFeed::default();
    let is_runtime_repo = source.eq_ignore_ascii_case(DEFAULT_RUNTIME_REPO)
        || source.contains("/repos/lpreimesberger/Binaric/");
    match &val {
        Value::Array(items) => {
            for item in items {
                parse_ghsa_item(item, source, is_runtime_repo, &mut out);
            }
        }
        Value::Object(obj) if obj.get("format").and_then(Value::as_str) == Some(FENCE_TAG) => {
            let env = Envelope::from_json(raw).map_err(|e| e.to_string())?;
            env.verify().map_err(|e| e.to_string())?;
            out.envelopes.push(env);
        }
        Value::Object(obj) => {
            if let Some(Value::Array(msgs)) = obj.get("messages") {
                for m in msgs {
                    let bytes = serde_json::to_vec(m).map_err(|e| e.to_string())?;
                    match Envelope::from_json(&bytes).and_then(|env| {
                        env.verify()?;
                        Ok(env)
                    }) {
                        Ok(env) => out.envelopes.push(env),
                        Err(e) => out
                            .warnings
                            .push(format!("ignored invalid envelope in '{source}': {e}")),
                    }
                }
            } else {
                return Err(format!(
                    "advisory feed '{source}' must be a GHSA array, a binaric-msg-v1 envelope, or {{\"messages\": [...]}}"
                ));
            }
        }
        _ => {
            return Err(format!(
                "advisory feed '{source}' must be JSON array or object"
            ));
        }
    }
    Ok(out)
}

fn valid_github_segment(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Resolves `github:<owner>/<repo>` to its GitHub Security Advisories REST endpoint, or passes
/// through `https://`, loopback `http://`, and `file://` URLs.
pub fn resolve_source_url(spec: &str) -> Result<String, String> {
    let s = spec.trim();
    if let Some(repo_spec) = s.strip_prefix("github:") {
        let (owner, repo) = repo_spec.split_once('/').ok_or_else(|| {
            format!("bad github source '{spec}' (expected github:<owner>/<repo>)")
        })?;
        if repo.contains('/') || !valid_github_segment(owner) || !valid_github_segment(repo) {
            return Err(format!(
                "bad github source '{spec}' (invalid owner or repo name)"
            ));
        }
        return Ok(format!(
            "https://api.github.com/repos/{owner}/{repo}/security-advisories?per_page=100"
        ));
    }
    if s.starts_with("https://")
        || s.starts_with("http://127.0.0.1")
        || s.starts_with("http://localhost")
        || s.starts_with("http://[::1]")
        || s.starts_with("file://")
    {
        return Ok(s.to_string());
    }
    Err(format!(
        "unsupported advisory source '{spec}' (expected github:<owner>/<repo>, https://, loopback http://, or file://)"
    ))
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct SourceState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default)]
    pub last_checked_epoch_secs: u64,
    #[serde(default)]
    pub last_error_epoch_secs: u64,
    #[serde(default)]
    pub message_count: usize,
    #[serde(default)]
    pub runtime_notice_count: usize,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct CacheState {
    #[serde(default)]
    pub sources: BTreeMap<String, SourceState>,
}

fn load_state(cache: &Path) -> CacheState {
    std::fs::read_to_string(state_path(cache))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create '{}': {e}", parent.display()))?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data).map_err(|e| format!("failed to write '{}': {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("failed to replace '{}': {e}", path.display()))
}

fn save_state(cache: &Path, state: &CacheState) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
    write_atomic(&state_path(cache), &json)
}

fn load_runtime_notices(cache: &Path) -> Vec<GhsaRuntimeNotice> {
    std::fs::read_to_string(runtime_ghsa_path(cache))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn save_runtime_notices(cache: &Path, notices: &[GhsaRuntimeNotice]) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(notices).map_err(|e| e.to_string())?;
    write_atomic(&runtime_ghsa_path(cache), &json)
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn is_github_api_url(url: &str) -> bool {
    url.starts_with("https://api.github.com/")
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceSyncResult {
    pub source: String,
    pub url: String,
    pub not_modified: bool,
    pub envelopes_written: usize,
    pub runtime_notices: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncSummary {
    pub cache_dir: String,
    pub sources: Vec<SourceSyncResult>,
    pub total_envelopes_written: usize,
    pub total_runtime_notices: usize,
    pub warnings: Vec<String>,
}

pub struct SyncOptions<'a> {
    pub cache: &'a Path,
    pub tls_cfg: Option<&'a TlsConfig>,
    pub force: bool,
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
}

impl<'a> SyncOptions<'a> {
    pub fn interactive(cache: &'a Path, tls_cfg: Option<&'a TlsConfig>, force: bool) -> Self {
        Self {
            cache,
            tls_cfg,
            force,
            connect_timeout: SYNC_CONNECT_TIMEOUT,
            io_timeout: SYNC_IO_TIMEOUT,
        }
    }
}

/// Fetches each source with ETag caching and writes verified `binaric-msg-v1` envelopes into
/// `<cache>/messages/` and GHSA runtime notices into `<cache>/runtime_ghsa.json`.
pub fn sync_sources(sources: &[String], opts: &SyncOptions<'_>) -> Result<SyncSummary, String> {
    let msg_dir = messages_dir(opts.cache);
    std::fs::create_dir_all(&msg_dir)
        .map_err(|e| format!("failed to create '{}': {e}", msg_dir.display()))?;
    let mut state = load_state(opts.cache);
    let mut notices = load_runtime_notices(opts.cache);
    let mut results = Vec::new();
    let mut warnings = Vec::new();
    let mut total_envelopes = 0usize;
    let ua = format!("binaric/{}", crate::VERSION);
    let gh_token = std::env::var("GITHUB_TOKEN")
        .ok()
        .filter(|t| !t.trim().is_empty())
        .or_else(|| {
            std::env::var("GH_TOKEN")
                .ok()
                .filter(|t| !t.trim().is_empty())
        });
    let now = now_epoch_secs();

    for source in sources {
        let url = resolve_source_url(source)?;
        let entry = state.sources.entry(source.clone()).or_default();
        let mut headers: Vec<(&str, String)> = vec![("User-Agent", ua.clone())];
        if is_github_api_url(&url) || source.starts_with("github:") {
            headers.push(("Accept", "application/vnd.github+json".to_string()));
            headers.push(("X-GitHub-Api-Version", "2022-11-28".to_string()));
        }
        if is_github_api_url(&url) {
            if let Some(tok) = &gh_token {
                headers.push(("Authorization", format!("Bearer {tok}")));
            }
        }
        if !opts.force {
            if let Some(etag) = &entry.etag {
                headers.push(("If-None-Match", etag.clone()));
            }
        }
        let header_refs: Vec<(&str, &str)> =
            headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let fetch_opts = FetchOptions {
            headers: &header_refs,
            connect_timeout: opts.connect_timeout,
            io_timeout: opts.io_timeout,
        };
        let outcome = match fetch_url_with_options(&url, MAX_FEED_BYTES, opts.tls_cfg, &fetch_opts)
        {
            Ok(o) => o,
            Err(e) => {
                entry.last_error_epoch_secs = now;
                let _ = save_state(opts.cache, &state);
                return Err(format!("sync '{source}': {e}"));
            }
        };
        match outcome {
            FetchOutcome::NotModified => {
                entry.last_checked_epoch_secs = now;
                results.push(SourceSyncResult {
                    source: source.clone(),
                    url,
                    not_modified: true,
                    envelopes_written: 0,
                    runtime_notices: entry.runtime_notice_count,
                });
            }
            FetchOutcome::Modified { body, etag } => {
                let parsed = parse_ghsa_feed(&body, source)?;
                warnings.extend(parsed.warnings);
                let mut written = 0usize;
                for env in &parsed.envelopes {
                    let verified = env.verify().map_err(|e| e.to_string())?;
                    let id = verified.message_id_hex();
                    let json = env.to_json().map_err(|e| e.to_string())?;
                    write_atomic(&msg_dir.join(format!("{id}.bmsg.json")), json.as_bytes())?;
                    written += 1;
                }
                notices.retain(|n| n.source != *source);
                let notice_count = parsed.runtime_notices.len();
                notices.extend(parsed.runtime_notices);
                save_runtime_notices(opts.cache, &notices)?;
                entry.etag = etag;
                entry.last_checked_epoch_secs = now;
                entry.last_error_epoch_secs = 0;
                entry.message_count = written;
                entry.runtime_notice_count = notice_count;
                total_envelopes += written;
                results.push(SourceSyncResult {
                    source: source.clone(),
                    url,
                    not_modified: false,
                    envelopes_written: written,
                    runtime_notices: notice_count,
                });
            }
        }
    }

    save_state(opts.cache, &state)?;
    Ok(SyncSummary {
        cache_dir: opts.cache.display().to_string(),
        sources: results,
        total_envelopes_written: total_envelopes,
        total_runtime_notices: notices.len(),
        warnings,
    })
}

/// One matching runtime update finding (always warn-only, never blocks).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuntimeFinding {
    pub severity: Severity,
    pub component: RuntimeComponent,
    pub os: TargetOs,
    pub title: String,
    pub description: String,
    pub affected_before: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub affected_from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ghsa_id: Option<String>,
    pub signed: bool,
    pub trusted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub affected_effects: Vec<String>,
}

fn effects_intersect(program_effects: Option<EffectMask>, listed: &[String]) -> bool {
    let (Some(eff), false) = (program_effects, listed.is_empty()) else {
        return true;
    };
    listed.iter().any(|name| {
        crate::skill::parse_effect_filter(name)
            .map(|mask| (eff.bits() & mask.bits()) != 0)
            .unwrap_or(true)
    })
}

/// Evaluates cached signed `RuntimeAdvisory` messages and raw GHSA notices against the given
/// component, version, OS, and optional program effect mask. Never returns `Err` for missing
/// cache files; `0.1+DEV` builds always return an empty vector.
pub fn check_runtime_in_cache(
    cache: &Path,
    component: RuntimeComponent,
    current_version: &str,
    current_os: TargetOs,
    program_effects: Option<EffectMask>,
    ring: Option<&TrustRing>,
) -> Vec<RuntimeFinding> {
    if parse_release_version(current_version).is_none() {
        return Vec::new();
    }
    let mut findings = Vec::new();
    let mut covered_urls = BTreeSet::new();

    let msg_dir = messages_dir(cache);
    if msg_dir.is_dir() {
        let mut messages = Messages::default();
        if messages.load_dir(&msg_dir).is_ok() {
            let mut latest: BTreeMap<
                (String, RuntimeComponent, TargetOs, String),
                (msg::Verified, RuntimeAdvisory),
            > = BTreeMap::new();
            for (v, adv) in messages.runtime_advisories {
                let key = (
                    v.fingerprint_hex(),
                    adv.component,
                    adv.os,
                    adv.affected_before.clone(),
                );
                let replace = latest.get(&key).is_none_or(|(old_v, old_a)| {
                    (adv.seq, adv.severity, v.message_id_hex())
                        > (old_a.seq, old_a.severity, old_v.message_id_hex())
                });
                if replace {
                    latest.insert(key, (v, adv));
                }
            }
            for (v, adv) in latest.into_values() {
                if !adv.component.matches(component) || !adv.os.matches(current_os) {
                    continue;
                }
                if !version_is_affected(
                    current_version,
                    adv.affected_from.as_deref(),
                    &adv.affected_before,
                ) {
                    continue;
                }
                if !effects_intersect(program_effects, &adv.affected_effects) {
                    continue;
                }
                if let Some(u) = &adv.url {
                    covered_urls.insert(u.clone());
                }
                let trusted = ring.is_some_and(|r| msg::check_trust(&v, r, None).is_ok());
                findings.push(RuntimeFinding {
                    severity: adv.severity,
                    component: adv.component,
                    os: adv.os,
                    title: adv.title,
                    description: adv.description,
                    affected_before: adv.affected_before,
                    affected_from: adv.affected_from,
                    url: adv.url,
                    ghsa_id: None,
                    signed: true,
                    trusted,
                    signer_fingerprint: Some(v.fingerprint_hex()),
                    affected_effects: adv.affected_effects,
                });
            }
        }
    }

    for notice in load_runtime_notices(cache) {
        if let Some(u) = &notice.url {
            if covered_urls.contains(u) {
                continue;
            }
        }
        if !notice.component.matches(component) || !notice.os.matches(current_os) {
            continue;
        }
        if !version_is_affected(
            current_version,
            notice.affected_from.as_deref(),
            &notice.affected_before,
        ) {
            continue;
        }
        findings.push(RuntimeFinding {
            severity: notice.severity,
            component: notice.component,
            os: notice.os,
            title: notice.title,
            description: notice.description,
            affected_before: notice.affected_before,
            affected_from: notice.affected_from,
            url: notice.url,
            ghsa_id: notice.ghsa_id,
            signed: false,
            trusted: false,
            signer_fingerprint: None,
            affected_effects: Vec::new(),
        });
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.affected_before.cmp(&b.affected_before))
            .then_with(|| a.title.cmp(&b.title))
    });
    findings
}

/// Formats the loud, non-blocking stderr banner for affected runtime versions.
pub fn format_runtime_scream(
    component: RuntimeComponent,
    current_version: &str,
    findings: &[RuntimeFinding],
) -> String {
    let mut out = format!(
        "\n======================================================================\n\
         UPDATE REQUIRED: {} {current_version} has {} known runtime advisory(s)\n\
         ======================================================================\n",
        component.as_str(),
        findings.len()
    );
    for f in findings {
        let trust_label = match (f.signed, f.trusted) {
            (true, true) => "signed, trusted",
            (true, false) => "signed",
            (false, _) => "ghsa",
        };
        let ghsa = f
            .ghsa_id
            .as_deref()
            .map(|id| format!(" ({id})"))
            .unwrap_or_default();
        out.push_str(&format!(
            "  [{} | {trust_label}]{ghsa} {} — fixed in {}\n",
            f.severity.as_str().to_ascii_uppercase(),
            f.title,
            f.affected_before
        ));
        if let Some(url) = &f.url {
            out.push_str(&format!("    {url}\n"));
        }
    }
    out.push_str(
        "Update via Microsoft Store or https://github.com/lpreimesberger/Binaric/releases\n\
         (Continuing anyway — runtime advisories warn only; set BINARIC_NO_UPDATE_CHECK=1 to disable auto-sync.)\n\
         ======================================================================\n",
    );
    out
}

fn env_truthy(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn auto_sync_disabled(offline: bool) -> bool {
    offline
        || env_truthy("BINARIC_NO_UPDATE_CHECK")
        || std::env::var_os("CI").is_some_and(|v| !v.is_empty())
}

/// Checks the runtime advisory cache (refreshing at most once every 24 h on release builds, or
/// when `BINARIC_RUNTIME_ADVISORY_URL` is explicitly set) and prints a loud non-blocking banner
/// to stderr if the running version is affected. Never returns an error.
pub fn maybe_refresh_and_warn_runtime(
    component: RuntimeComponent,
    current_version: &str,
    program_effects: Option<EffectMask>,
    offline: bool,
) {
    let Ok(cache) = default_advisory_cache_dir() else {
        return;
    };
    let explicit_source = std::env::var("BINARIC_RUNTIME_ADVISORY_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let is_release = parse_release_version(current_version).is_some();

    if !auto_sync_disabled(offline) && (is_release || explicit_source.is_some()) {
        let source = explicit_source.unwrap_or_else(|| DEFAULT_RUNTIME_REPO.to_string());
        let state = load_state(&cache);
        let entry = state.sources.get(&source);
        let now = now_epoch_secs();
        let fresh = entry.is_some_and(|e| {
            let ok_fresh = e.last_checked_epoch_secs > 0
                && now.saturating_sub(e.last_checked_epoch_secs) < AUTO_REFRESH_TTL_SECS;
            let err_fresh = e.last_error_epoch_secs > 0
                && now.saturating_sub(e.last_error_epoch_secs) < ERROR_BACKOFF_SECS;
            ok_fresh || err_fresh
        });
        if !fresh {
            let opts = SyncOptions {
                cache: &cache,
                tls_cfg: None,
                force: false,
                connect_timeout: AUTO_CONNECT_TIMEOUT,
                io_timeout: AUTO_IO_TIMEOUT,
            };
            let _ = sync_sources(&[source], &opts);
        }
    }

    if !is_release {
        return;
    }
    let ring = trust::default_trust_dir()
        .ok()
        .and_then(|d| trust::load_trust_dir_or_empty(&d).ok());
    let findings = check_runtime_in_cache(
        &cache,
        component,
        current_version,
        TargetOs::current(),
        program_effects,
        ring.as_ref(),
    );
    if !findings.is_empty() {
        eprint!(
            "{}",
            format_runtime_scream(component, current_version, &findings)
        );
    }
}

/// Checks if a bundle has any cell advisories and prints them as a warning on stderr (never
/// blocks execution).
pub fn warn_bundle_advisories(
    bundle: &crate::bundle::Bundle,
    advisories_dir: Option<&Path>,
    use_cache: bool,
    trust: &advisory::TrustOpts,
) {
    let mut dirs = Vec::new();
    if let Some(d) = advisories_dir {
        dirs.push(d.to_path_buf());
    }
    if use_cache {
        if let Ok(cache) = default_advisory_cache_dir() {
            let md = messages_dir(&cache);
            if md.is_dir() {
                dirs.push(md);
            }
        }
    }
    if dirs.is_empty() {
        return;
    }
    match advisory::Enforcement::load_dirs(&dirs, None, trust).and_then(|opt| match opt {
        Some(enf) => advisory::evaluate_bundle(&enf, bundle).map(Some),
        None => Ok(None),
    }) {
        Ok(Some(report)) => {
            let rendered = report.render();
            if !rendered.is_empty() {
                eprintln!("{rendered}");
            }
        }
        Ok(None) => {}
        Err(e) => eprintln!("warning: advisory check skipped: {e}"),
    }
}
