// Copyright (c) 2026 Creative Artistic Technology Camp

//! Canon security messages (v0.25): retractions, third-party advisories with executable
//! witnesses, author responses, and their enforcement. See `CANON_SECURITY.md`.
//!
//! Every message is a `binaric-msg-v1` [`Envelope`] whose payload is strict JSON:
//! `retract` ([`Retraction`]), `advisory` ([`Advisory`]) or `advisory_response`
//! ([`AdvisoryResponse`]). All targets are BLAKE3 cell `core_hash`es.
//!
//! Who counts:
//! - a retraction or response needs a signer in the trust ring with role `author` and, when
//!   signed package records name an author for the target hash ([`Provenance`]), that author;
//! - an advisory needs a signer in the ring with role `auditor`, or a ring key whose
//!   fingerprint the manifest lists in `trusted_auditors`.
//!
//! [`evaluate`] is the single enforcement engine behind `project check`, `check`, `pkg sync`
//! and `ota verify`.

use crate::bundle::{decode_hex_bytes, encode_hex_bytes, Bundle};
use crate::bytecode::{compile_to_bytecode, vm_exec_with_options, VmError};
use crate::cloud::format_effect_names;
use crate::hash::CommittedProgram;
use crate::interp::{
    exec_with_limits, ExecLimits, HostArg, HostResult, InterpError, RecordingHost, SubgraphResolver,
};
use crate::ir::{EffectMask, ResourceId, SubgraphHash, Type};
use crate::msg::{self, Envelope, SigningKey, Verified};
use crate::store::Store;
use crate::trust::{self, TrustEntry, TrustRing};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

pub const KIND_RETRACT: &str = "retract";
pub const KIND_ADVISORY: &str = "advisory";
pub const KIND_RESPONSE: &str = "advisory_response";
pub const KIND_RUNTIME_ADVISORY: &str = "runtime_advisory";

/// Fuel ceiling of a witness replay.
pub const MAX_WITNESS_FUEL: u64 = 10_000_000;
/// An `out_of_fuel` witness is replayed with at least this much fuel, so a tiny budget
/// cannot "prove" that a terminating cell runs away.
pub const MIN_OUT_OF_FUEL_FUEL: u64 = 1_000_000;
/// Cumulative allocation budget of a witness replay.
pub const WITNESS_MEM_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_WITNESS_FUEL: u64 = 10_000;

/// Most `*.bmsg.json` files read from one advisory directory; more is an error.
pub const MAX_ADVISORY_FILES: usize = 4096;
/// Most directory entries scanned; more is an error.
pub const MAX_ADVISORY_DIR_ENTRIES: usize = 16384;
/// Larger files are skipped with a warning.
pub const MAX_ADVISORY_FILE_LEN: usize = 8 * 1024 * 1024;

const MAX_REASON_LEN: usize = 1024;
const MAX_TITLE_LEN: usize = 256;
const MAX_DESCRIPTION_LEN: usize = 16 * 1024;
const MAX_RATIONALE_LEN: usize = 4096;
const MAX_DETAIL_LEN: usize = 4096;
const MAX_WITNESS_ARGS: usize = 64;

// ---- payloads -------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Bug,
    Security,
    Critical,
}

impl Severity {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "bug" => Ok(Self::Bug),
            "security" => Ok(Self::Security),
            "critical" => Ok(Self::Critical),
            other => Err(format!(
                "unknown severity '{other}' (expected bug, security or critical)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bug => "bug",
            Self::Security => "security",
            Self::Critical => "critical",
        }
    }

    /// Whether an unwaived hit fails the command.
    pub fn blocks(self) -> bool {
        self >= Self::Security
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retraction {
    pub target_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    pub severity: Severity,
    pub reason: String,
    pub seq: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpectedKind {
    Trap,
    OutOfFuel,
    WrongOutput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expected {
    pub kind: ExpectedKind,
    /// `trap`: a substring of the error message. `wrong_output`: the exact rendering
    /// [`render_results`] of the (wrong) results. `out_of_fuel`: ignored.
    #[serde(default)]
    pub detail: String,
}

fn default_witness_fuel() -> u64 {
    DEFAULT_WITNESS_FUEL
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Witness {
    pub target_hash: String,
    /// An embedded `.bnr` holding the target's closure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_bundle_hex: Option<String>,
    /// Program arguments, spelled as on the `binaric run` command line.
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default = "default_witness_fuel")]
    pub fuel: u64,
    pub expected: Expected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Advisory {
    pub target_hash: String,
    pub severity: Severity,
    pub title: String,
    pub description: String,
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness: Option<Witness>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResponseStatus {
    Acknowledged,
    Disputed,
}

impl ResponseStatus {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "acknowledged" => Ok(Self::Acknowledged),
            "disputed" => Ok(Self::Disputed),
            other => Err(format!(
                "unknown status '{other}' (expected acknowledged or disputed)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Acknowledged => "acknowledged",
            Self::Disputed => "disputed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisoryResponse {
    /// `message_id` of the advisory answered.
    pub advisory_hash: String,
    pub status: ResponseStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    pub rationale: String,
    pub seq: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeComponent {
    Binaric,
    BinaricUi,
    BinaricEmbed,
    Any,
}

impl RuntimeComponent {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "binaric" => Ok(Self::Binaric),
            "binaric-ui" => Ok(Self::BinaricUi),
            "binaric-embed" => Ok(Self::BinaricEmbed),
            "any" | "*" => Ok(Self::Any),
            other => Err(format!(
                "unknown component '{other}' (expected binaric, binaric-ui, binaric-embed or any)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Binaric => "binaric",
            Self::BinaricUi => "binaric-ui",
            Self::BinaricEmbed => "binaric-embed",
            Self::Any => "any",
        }
    }

    pub fn matches(self, current: Self) -> bool {
        self == Self::Any || current == Self::Any || self == current
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetOs {
    #[default]
    Any,
    Linux,
    Windows,
    Macos,
}

impl TargetOs {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "any" | "*" => Ok(Self::Any),
            "linux" => Ok(Self::Linux),
            "windows" => Ok(Self::Windows),
            "macos" => Ok(Self::Macos),
            other => Err(format!(
                "unknown os '{other}' (expected any, linux, windows or macos)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::Macos => "macos",
        }
    }

    pub fn current() -> Self {
        if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::Macos
        } else if cfg!(target_os = "linux") {
            Self::Linux
        } else {
            Self::Any
        }
    }

    pub fn matches(self, current: Self) -> bool {
        self == Self::Any || current == Self::Any || self == current
    }
}

/// Signed advisory targeting a Binaric host/runtime release (`0.1+N`) rather than a cell hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeAdvisory {
    pub component: RuntimeComponent,
    #[serde(default)]
    pub os: TargetOs,
    /// Exclusive upper bound (`0.1+45` means builds strictly older than `0.1+45` are affected).
    pub affected_before: String,
    /// Optional inclusive lower bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub affected_from: Option<String>,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub affected_effects: Vec<String>,
    pub title: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub seq: u64,
}

/// Parses a release version `<major>.<minor>+<build>` (optional leading `v`).
/// Rejects `+DEV` and non-numeric components so development builds never trigger advisories.
pub fn parse_release_version(s: &str) -> Option<(u32, u32, u64)> {
    let s = s.trim();
    let s = s.strip_prefix('v').unwrap_or(s);
    let (majmin, build) = s.split_once('+')?;
    if build.is_empty() || !build.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (maj, min) = majmin.split_once('.')?;
    if maj.is_empty()
        || min.is_empty()
        || !maj.bytes().all(|b| b.is_ascii_digit())
        || !min.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some((maj.parse().ok()?, min.parse().ok()?, build.parse().ok()?))
}

/// True when `current` is a release version strictly below `affected_before` and at or above
/// `affected_from` (when supplied). Non-release versions (e.g. `0.1+DEV`) always return `false`.
pub fn version_is_affected(
    current: &str,
    affected_from: Option<&str>,
    affected_before: &str,
) -> bool {
    let Some(cur) = parse_release_version(current) else {
        return false;
    };
    let Some(before) = parse_release_version(affected_before) else {
        return false;
    };
    if cur >= before {
        return false;
    }
    match affected_from {
        Some(from_s) => parse_release_version(from_s).is_some_and(|from| cur >= from),
        None => true,
    }
}

impl Payload for RuntimeAdvisory {
    const KIND: &'static str = KIND_RUNTIME_ADVISORY;

    fn seq(&self) -> u64 {
        self.seq
    }

    fn validate(&self) -> Result<(), String> {
        let before = parse_release_version(&self.affected_before).ok_or_else(|| {
            format!(
                "affected_before '{}' must be a release version like 0.1+45",
                self.affected_before
            )
        })?;
        if let Some(from_s) = &self.affected_from {
            let from = parse_release_version(from_s).ok_or_else(|| {
                format!("affected_from '{from_s}' must be a release version like 0.1+10")
            })?;
            if from >= before {
                return Err("affected_from must be strictly less than affected_before".to_string());
            }
        }
        check_text("title", &self.title, MAX_TITLE_LEN)?;
        check_text("description", &self.description, MAX_DESCRIPTION_LEN)?;
        if let Some(url) = &self.url {
            if !url.starts_with("https://") || url.len() > 512 {
                return Err("url must start with https:// and be at most 512 bytes".to_string());
            }
        }
        for eff in &self.affected_effects {
            crate::skill::parse_effect_filter(eff)?;
        }
        Ok(())
    }
}

fn is_hash_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn check_hash(what: &str, s: &str) -> Result<(), String> {
    is_hash_hex(s)
        .then_some(())
        .ok_or_else(|| format!("{what} must be 64 lowercase hex characters"))
}

fn check_text(what: &str, s: &str, max: usize) -> Result<(), String> {
    if s.trim().is_empty() || s.len() > max {
        return Err(format!("{what} must be 1..={max} bytes and not blank"));
    }
    Ok(())
}

/// A signed payload type.
pub trait Payload: Serialize + for<'de> Deserialize<'de> {
    const KIND: &'static str;
    fn seq(&self) -> u64;
    fn validate(&self) -> Result<(), String>;
}

impl Payload for Retraction {
    const KIND: &'static str = KIND_RETRACT;

    fn seq(&self) -> u64 {
        self.seq
    }

    fn validate(&self) -> Result<(), String> {
        check_hash("target_hash", &self.target_hash)?;
        if let Some(h) = &self.superseded_by {
            check_hash("superseded_by", h)?;
            if *h == self.target_hash {
                return Err("superseded_by must differ from target_hash".to_string());
            }
        }
        check_text("reason", &self.reason, MAX_REASON_LEN)
    }
}

impl Payload for Advisory {
    const KIND: &'static str = KIND_ADVISORY;

    fn seq(&self) -> u64 {
        self.seq
    }

    fn validate(&self) -> Result<(), String> {
        check_hash("target_hash", &self.target_hash)?;
        check_text("title", &self.title, MAX_TITLE_LEN)?;
        check_text("description", &self.description, MAX_DESCRIPTION_LEN)?;
        let Some(w) = &self.witness else {
            return Ok(());
        };
        if w.target_hash != self.target_hash {
            return Err("witness.target_hash must equal target_hash".to_string());
        }
        if w.fuel == 0 || w.fuel > MAX_WITNESS_FUEL {
            return Err(format!("witness.fuel must be 1..={MAX_WITNESS_FUEL}"));
        }
        if w.args.len() > MAX_WITNESS_ARGS {
            return Err(format!("witness has more than {MAX_WITNESS_ARGS} args"));
        }
        if w.expected.detail.len() > MAX_DETAIL_LEN {
            return Err("witness.expected.detail is too long".to_string());
        }
        if w.expected.kind != ExpectedKind::OutOfFuel && w.expected.detail.is_empty() {
            return Err(
                "witness.expected.detail is required for trap and wrong_output".to_string(),
            );
        }
        Ok(())
    }
}

impl Payload for AdvisoryResponse {
    const KIND: &'static str = KIND_RESPONSE;

    fn seq(&self) -> u64 {
        self.seq
    }

    fn validate(&self) -> Result<(), String> {
        check_hash("advisory_hash", &self.advisory_hash)?;
        if let Some(h) = &self.superseded_by {
            check_hash("superseded_by", h)?;
        }
        check_text("rationale", &self.rationale, MAX_RATIONALE_LEN)
    }
}

/// Validates and signs `payload`; the envelope `seq` is the payload's.
pub fn sign_payload<P: Payload>(payload: &P, key: &SigningKey) -> Result<Envelope, String> {
    payload.validate()?;
    let bytes = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    msg::sign_envelope(P::KIND, &bytes, key, payload.seq()).map_err(|e| e.to_string())
}

/// The payload of a verified envelope: right kind, strict JSON, valid fields, matching `seq`.
/// Says nothing about trust.
pub fn parse_payload<P: Payload>(verified: &Verified) -> Result<P, String> {
    if verified.kind != P::KIND {
        return Err(format!(
            "message kind is '{}', expected '{}'",
            verified.kind,
            P::KIND
        ));
    }
    let payload: P = serde_json::from_slice(&verified.payload)
        .map_err(|e| format!("bad {} payload: {e}", P::KIND))?;
    payload.validate()?;
    if payload.seq() != verified.seq {
        return Err("payload seq does not match envelope seq".to_string());
    }
    Ok(payload)
}

// ---- manifest configuration -----------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Waiver {
    pub hash: String,
    pub reason: String,
}

#[derive(Debug, Default, Deserialize)]
struct SecurityDep {
    #[serde(default)]
    author_trust: Vec<String>,
}

/// The security keys of `binaric.json`.
#[derive(Debug, Default, Deserialize)]
pub struct SecurityConfig {
    /// Advisory directory, relative to the manifest.
    #[serde(default)]
    pub advisories: Option<String>,
    /// Remote advisory feeds (`github:<owner>/<repo>` or `https://...`) for `advisory sync`.
    #[serde(default)]
    pub advisory_sources: Vec<String>,
    #[serde(default)]
    pub waivers: Vec<Waiver>,
    #[serde(default)]
    pub trusted_auditors: Vec<String>,
    #[serde(default, rename = "pkg-deps")]
    pkg_deps: Vec<SecurityDep>,
}

impl SecurityConfig {
    /// Parses and validates the security keys of a manifest document.
    pub fn from_manifest_json(text: &str) -> Result<Self, String> {
        let config: Self = serde_json::from_str(text).map_err(|e| e.to_string())?;
        for w in &config.waivers {
            check_hash("waiver hash", &w.hash)?;
            if w.reason.trim().is_empty() {
                return Err(format!("waiver for #{} has an empty reason", w.hash));
            }
        }
        for fp in &config.trusted_auditors {
            check_hash("trusted_auditors entry", fp)?;
        }
        Ok(config)
    }
}

// ---- trust ----------------------------------------------------------------------------------

/// The trust flags shared by every command that reads advisories.
#[derive(Debug, Clone, Default)]
pub struct TrustOpts {
    /// `--trust`: role `author`.
    pub trust: Vec<PathBuf>,
    /// `--trust-auditor`: role `auditor`.
    pub trust_auditor: Vec<PathBuf>,
    pub trust_dir: Option<PathBuf>,
    pub use_store: bool,
}

impl TrustOpts {
    /// Consumes a trust flag at `args[*i]`, advancing `i`. `Ok(false)` when it is not one.
    pub fn take_flag(&mut self, args: &[String], i: &mut usize) -> Result<bool, String> {
        let flag = args[*i].as_str();
        if flag == "--use-trust-store" {
            self.use_store = true;
            *i += 1;
            return Ok(true);
        }
        if !matches!(flag, "--trust" | "--trust-auditor" | "--trust-dir") {
            return Ok(false);
        }
        let value = PathBuf::from(
            args.get(*i + 1)
                .ok_or_else(|| format!("{flag} requires a path"))?,
        );
        match flag {
            "--trust" => self.trust.push(value),
            "--trust-auditor" => self.trust_auditor.push(value),
            _ => self.trust_dir = Some(value),
        }
        *i += 2;
        Ok(true)
    }

    /// The ring: the trust directory (or user store), plus the key files, plus
    /// `manifest_authors`. A key named twice holds the union of its roles.
    pub fn ring(&self, manifest_authors: &[PathBuf]) -> Result<TrustRing, String> {
        let base = if let Some(dir) = &self.trust_dir {
            trust::load_trust_dir(dir)?
        } else if self.use_store {
            trust::load_trust_dir_or_empty(&trust::default_trust_dir()?)?
        } else {
            TrustRing::empty()
        };
        let mut entries: Vec<TrustEntry> = base.entries().to_vec();
        let extra = [
            (self.trust.as_slice(), "author"),
            (manifest_authors, "author"),
            (self.trust_auditor.as_slice(), "auditor"),
        ];
        for (paths, role) in extra {
            for path in paths {
                let mut entry = trust::trust_entry_from_bpub(path)?;
                entry.roles = vec![role.to_string()];
                match entries
                    .iter_mut()
                    .find(|e| e.pubkey_sha256 == entry.pubkey_sha256)
                {
                    Some(have) => {
                        have.roles.push(role.to_string());
                        have.roles.sort();
                        have.roles.dedup();
                    }
                    None => entries.push(entry),
                }
            }
        }
        TrustRing::from_entries(entries)
    }
}

fn signer_has_role(v: &Verified, ring: &TrustRing, role: &str) -> Result<(), String> {
    msg::check_trust(v, ring, Some(role))
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Ring role `auditor`, or a ring key listed in `trusted_auditors`.
pub fn check_auditor(
    v: &Verified,
    ring: &TrustRing,
    trusted_auditors: &[String],
) -> Result<(), String> {
    if trusted_auditors.contains(&v.fingerprint_hex()) {
        return msg::check_trust(v, ring, None)
            .map(|_| ())
            .map_err(|e| e.to_string());
    }
    signer_has_role(v, ring, "auditor")
}

// ---- provenance -----------------------------------------------------------------------------

/// Which author keys (fingerprints) signed package records attribute each cell to.
#[derive(Debug, Default)]
pub struct Provenance {
    direct: BTreeMap<SubgraphHash, BTreeSet<String>>,
    inherited: BTreeMap<SubgraphHash, BTreeSet<String>>,
}

impl Provenance {
    /// The authors of `hash`: those whose records name it as a root; only when there are none,
    /// those whose records reach it through calls. `None` when no record covers it.
    pub fn authors(&self, hash: SubgraphHash) -> Option<&BTreeSet<String>> {
        self.direct.get(&hash).or_else(|| self.inherited.get(&hash))
    }

    /// Adds the verified signed records under the store's `provenance/`.
    pub fn add_store(&mut self, store: &Store) -> Result<(), String> {
        for entry in crate::pkg::load_all_provenance(store).map_err(|e| e.to_string())? {
            let Some(record) = entry.record else {
                continue;
            };
            if !matches!(crate::pkg::verify_record(&record), Ok(true)) {
                continue;
            }
            let fp = record.author.pubkey_sha256();
            let mut queue: VecDeque<SubgraphHash> = record
                .root_hashes
                .values()
                .map(|h| SubgraphHash(*h))
                .collect();
            let mut seen = BTreeSet::new();
            for root in &queue {
                self.direct.entry(*root).or_default().insert(fp.clone());
            }
            while let Some(hash) = queue.pop_front() {
                if !seen.insert(hash) {
                    continue;
                }
                self.inherited.entry(hash).or_default().insert(fp.clone());
                if let Ok(prog) = store.get(hash) {
                    queue.extend(prog.program.call_targets());
                }
            }
        }
        Ok(())
    }

    /// Adds the verified provenance keys embedded in a bundle.
    pub fn add_bundle(&mut self, bundle: &Bundle) {
        for (hash, key) in &bundle.provenance_author_keys {
            let fp = encode_hex_bytes(&binaric_crypto_rt::sha256_digest(&key.pubkey));
            self.inherited.entry(*hash).or_default().insert(fp);
        }
    }

    fn permits(&self, hash: SubgraphHash, fingerprint: &str) -> bool {
        self.authors(hash)
            .is_none_or(|set| set.contains(fingerprint))
    }
}

// ---- advisory directories -------------------------------------------------------------------

/// Envelopes read from advisory directories, with the files that were skipped.
#[derive(Debug, Default)]
pub struct Messages {
    pub envelopes: Vec<(String, Envelope)>,
    pub runtime_advisories: Vec<(Verified, RuntimeAdvisory)>,
    pub warnings: Vec<String>,
}

impl Messages {
    /// Signed runtime advisories parsed from the loaded directories.
    pub fn runtime_advisories(&self) -> &[(Verified, RuntimeAdvisory)] {
        &self.runtime_advisories
    }

    /// Reads every `*.bmsg.json` regular file directly inside `dir`, in name order.
    pub fn load_dir(&mut self, dir: &Path) -> Result<(), String> {
        let err = |e: std::io::Error| format!("advisory directory '{}': {e}", dir.display());
        let mut paths = Vec::new();
        for (n, entry) in std::fs::read_dir(dir).map_err(err)?.enumerate() {
            if n >= MAX_ADVISORY_DIR_ENTRIES {
                return Err(format!(
                    "advisory directory '{}' has more than {MAX_ADVISORY_DIR_ENTRIES} entries",
                    dir.display()
                ));
            }
            let path = entry.map_err(err)?.path();
            if path
                .file_name()
                .is_some_and(|f| f.to_string_lossy().ends_with(".bmsg.json"))
            {
                paths.push(path);
            }
        }
        if paths.len() > MAX_ADVISORY_FILES {
            return Err(format!(
                "advisory directory '{}' has more than {MAX_ADVISORY_FILES} messages",
                dir.display()
            ));
        }
        paths.sort();
        for path in paths {
            let name = path.display().to_string();
            // Never follow symlinks or open FIFOs and devices.
            if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file()) {
                self.warnings
                    .push(format!("ignored '{name}': not a regular file"));
                continue;
            }
            match msg::read_bounded(&path, MAX_ADVISORY_FILE_LEN)
                .and_then(|b| Envelope::from_json(&b))
            {
                Ok(env) if env.kind == KIND_RUNTIME_ADVISORY => {
                    match env
                        .verify()
                        .map_err(|e| e.to_string())
                        .and_then(|v| parse_payload::<RuntimeAdvisory>(&v).map(|p| (v, p)))
                    {
                        Ok(pair) => self.runtime_advisories.push(pair),
                        Err(e) => self.warnings.push(format!("ignored '{name}': {e}")),
                    }
                }
                Ok(env) => self.envelopes.push((name, env)),
                Err(e) => self.warnings.push(format!("ignored '{name}': {e}")),
            }
        }
        Ok(())
    }
}

// ---- reachability and evaluation ------------------------------------------------------------

/// What enforcement needs to know about one cell.
#[derive(Debug, Clone)]
pub struct CellInfo {
    pub effects: EffectMask,
    /// Capabilities in the entry signature, in argument order.
    pub entry_caps: Vec<String>,
    pub callees: BTreeSet<SubgraphHash>,
}

impl CellInfo {
    pub fn of(prog: &CommittedProgram) -> Self {
        Self {
            effects: prog.program.declared_effects,
            entry_caps: entry_args(prog)
                .iter()
                .filter_map(cap_name)
                .collect::<Vec<_>>(),
            callees: prog.program.call_targets(),
        }
    }
}

/// The name of a capability type, `None` for other types.
pub fn cap_name(ty: &Type) -> Option<String> {
    match ty {
        Type::Cap(res) => Some(res.name().to_string()),
        _ => None,
    }
}

fn entry_args(prog: &CommittedProgram) -> &[Type] {
    prog.program
        .regions
        .get(&prog.program.body)
        .map_or(&[], |body| body.args.as_slice())
}

/// An entry point whose transitive closure is checked.
#[derive(Debug, Clone)]
pub struct EntryRoot {
    pub name: String,
    pub hash: SubgraphHash,
    pub info: CellInfo,
}

impl EntryRoot {
    pub fn new(name: impl Into<String>, prog: &CommittedProgram) -> Self {
        Self {
            name: name.into(),
            hash: SubgraphHash(prog.hash),
            info: CellInfo::of(prog),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct EntryHit {
    pub name: String,
    pub hash: String,
    pub effects: Vec<String>,
    pub entry_caps: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResponseView {
    pub status: ResponseStatus,
    pub rationale: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    pub signer_fingerprint: String,
    pub seq: u64,
}

/// One trusted message about one reachable cell.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    /// `retraction` or `advisory`.
    pub source: &'static str,
    pub message_id: String,
    pub signer_fingerprint: String,
    pub seq: u64,
    pub target_hash: String,
    pub severity: Severity,
    /// Retraction reason or advisory title.
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    pub target_effects: Vec<String>,
    pub entry_roots: Vec<EntryHit>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub responses: Vec<ResponseView>,
    /// The waiver reason, when the target hash is waived.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waived: Option<String>,
    pub blocking: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    pub findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl Report {
    pub fn blocking_count(&self) -> usize {
        self.findings.iter().filter(|f| f.blocking).count()
    }

    /// Plain-text form; signed strings are escaped.
    pub fn render(&self) -> String {
        let mut out = Vec::new();
        for w in &self.warnings {
            out.push(format!("warning: {}", printable(w)));
        }
        for f in &self.findings {
            let state = match (&f.waived, f.blocking) {
                (Some(_), _) => "WAIVED",
                (None, true) => "BLOCKED",
                (None, false) => "WARNING",
            };
            out.push(format!(
                "{state} [{}] {} of #{}: {}",
                f.severity.as_str(),
                f.source,
                f.target_hash,
                printable(&f.reason)
            ));
            out.push(format!("  signer: {} seq {}", f.signer_fingerprint, f.seq));
            out.push(format!("  message: {}", f.message_id));
            if let Some(h) = &f.superseded_by {
                out.push(format!("  superseded by: #{h}"));
            }
            out.push(format!("  target effects: {}", list(&f.target_effects)));
            for r in &f.entry_roots {
                out.push(format!(
                    "  reached from '{}': effects {}, caps {}",
                    printable(&r.name),
                    list(&r.effects),
                    list(&r.entry_caps)
                ));
            }
            for r in &f.responses {
                out.push(format!(
                    "  author response: {}: {}",
                    r.status.as_str(),
                    printable(&r.rationale)
                ));
            }
            if let Some(reason) = &f.waived {
                out.push(format!("  waiver: {}", printable(reason)));
            }
        }
        out.join("\n")
    }
}

/// Signed and file-system strings must not inject terminal control sequences or forge lines.
fn printable(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn list(items: &[String]) -> String {
    if items.is_empty() {
        "none".to_string()
    } else {
        items.join(",")
    }
}

/// Everything [`evaluate`] reads besides the call graph.
pub struct Policy<'a> {
    pub messages: &'a Messages,
    pub waivers: &'a [Waiver],
    pub trust: &'a TrustRing,
    pub trusted_auditors: &'a [String],
    pub provenance: &'a Provenance,
}

/// Walks the closure of `roots` (exact hashes, through `call` and `spawn`) and reports every
/// trusted retraction and advisory that targets a reached cell. A callee that `lookup` cannot
/// supply is an error: an unchecked closure never passes.
pub fn evaluate(
    roots: &[EntryRoot],
    lookup: &dyn Fn(SubgraphHash) -> Result<CellInfo, String>,
    policy: &Policy<'_>,
) -> Result<Report, String> {
    let mut cells: BTreeMap<SubgraphHash, CellInfo> =
        roots.iter().map(|r| (r.hash, r.info.clone())).collect();
    let mut closures = Vec::with_capacity(roots.len());
    for root in roots {
        let mut seen = BTreeSet::from([root.hash]);
        let mut queue: VecDeque<SubgraphHash> = root.info.callees.iter().copied().collect();
        while let Some(hash) = queue.pop_front() {
            if !seen.insert(hash) {
                continue;
            }
            if let std::collections::btree_map::Entry::Vacant(slot) = cells.entry(hash) {
                slot.insert(lookup(hash).map_err(|e| {
                    format!(
                        "cannot check advisories: callee #{} of '{}' is unresolved: {e}",
                        hash.to_hex(),
                        root.name
                    )
                })?);
            }
            queue.extend(cells[&hash].callees.iter().copied());
        }
        closures.push(seen);
    }

    let mut warnings = policy.messages.warnings.clone();
    let mut retractions: BTreeMap<(String, String), (Retraction, String)> = BTreeMap::new();
    // message_id -> (advisory, signer)
    let mut advisories: BTreeMap<String, (Advisory, String)> = BTreeMap::new();
    let mut responses = Vec::new();

    for (file, envelope) in &policy.messages.envelopes {
        let mut ignore = |why: String| warnings.push(format!("ignored '{file}': {why}"));
        let v = match envelope.verify() {
            Ok(v) => v,
            Err(e) => {
                ignore(e.to_string());
                continue;
            }
        };
        let signer = v.fingerprint_hex();
        match v.kind.as_str() {
            KIND_RETRACT => {
                let parsed = signer_has_role(&v, policy.trust, "author")
                    .and_then(|()| parse_payload::<Retraction>(&v));
                let p = match parsed {
                    Ok(p) => p,
                    Err(e) => {
                        ignore(e);
                        continue;
                    }
                };
                let target =
                    SubgraphHash::from_hex(&p.target_hash).map_err(|e| format!("'{file}': {e}"))?;
                if !policy.provenance.permits(target, &signer) {
                    ignore(format!(
                        "signer {signer} is not the recorded author of #{}",
                        p.target_hash
                    ));
                    continue;
                }
                let id = v.message_id_hex();
                let key = (signer, p.target_hash.clone());
                // Highest seq wins; equal seqs resolve to the most severe.
                let newer = retractions.get(&key).is_none_or(|(old, old_id)| {
                    (p.seq, p.severity, &id) > (old.seq, old.severity, old_id)
                });
                if newer {
                    retractions.insert(key, (p, id));
                }
            }
            KIND_ADVISORY => {
                let parsed = check_auditor(&v, policy.trust, policy.trusted_auditors)
                    .and_then(|()| parse_payload::<Advisory>(&v));
                match parsed {
                    Ok(p) => {
                        advisories.insert(v.message_id_hex(), (p, signer));
                    }
                    Err(e) => ignore(e),
                }
            }
            KIND_RESPONSE => {
                let parsed = signer_has_role(&v, policy.trust, "author")
                    .and_then(|()| parse_payload::<AdvisoryResponse>(&v));
                match parsed {
                    Ok(p) => responses.push((file, p, signer)),
                    Err(e) => ignore(e),
                }
            }
            KIND_RUNTIME_ADVISORY => continue,
            other => ignore(format!("unsupported kind '{other}'")),
        }
    }

    // (advisory, signer) -> latest response
    let mut latest: BTreeMap<(String, String), AdvisoryResponse> = BTreeMap::new();
    for (file, p, signer) in responses {
        let Some((advisory, _)) = advisories.get(&p.advisory_hash) else {
            warnings.push(format!(
                "ignored '{file}': no trusted advisory {} to answer",
                p.advisory_hash
            ));
            continue;
        };
        let target = SubgraphHash::from_hex(&advisory.target_hash)?;
        if !policy.provenance.permits(target, &signer) {
            warnings.push(format!(
                "ignored '{file}': signer {signer} is not the recorded author of #{}",
                advisory.target_hash
            ));
            continue;
        }
        let key = (p.advisory_hash.clone(), signer);
        if latest.get(&key).is_none_or(|old| p.seq > old.seq) {
            latest.insert(key, p);
        }
    }

    let finding = |source: &'static str,
                   message_id: String,
                   signer: String,
                   seq: u64,
                   target_hex: String,
                   severity: Severity,
                   reason: String,
                   superseded_by: Option<String>|
     -> Result<Option<Finding>, String> {
        let target = SubgraphHash::from_hex(&target_hex)?;
        let entry_roots: Vec<EntryHit> = roots
            .iter()
            .zip(&closures)
            .filter(|(_, closure)| closure.contains(&target))
            .map(|(r, _)| EntryHit {
                name: r.name.clone(),
                hash: r.hash.to_hex(),
                effects: format_effect_names(r.info.effects),
                entry_caps: r.info.entry_caps.clone(),
            })
            .collect();
        if entry_roots.is_empty() {
            return Ok(None);
        }
        let waived = policy
            .waivers
            .iter()
            .find(|w| w.hash == target_hex && !w.reason.trim().is_empty())
            .map(|w| w.reason.clone());
        Ok(Some(Finding {
            source,
            message_id,
            signer_fingerprint: signer,
            seq,
            target_effects: format_effect_names(cells[&target].effects),
            target_hash: target_hex,
            severity,
            reason,
            superseded_by,
            entry_roots,
            responses: Vec::new(),
            blocking: severity.blocks() && waived.is_none(),
            waived,
        }))
    };

    let mut findings = Vec::new();
    for ((signer, _), (p, id)) in retractions {
        findings.extend(finding(
            "retraction",
            id,
            signer,
            p.seq,
            p.target_hash,
            p.severity,
            p.reason,
            p.superseded_by,
        )?);
    }
    for (id, (p, signer)) in advisories {
        let Some(mut f) = finding(
            "advisory",
            id,
            signer,
            p.seq,
            p.target_hash,
            p.severity,
            p.title,
            None,
        )?
        else {
            continue;
        };
        f.responses = latest
            .iter()
            .filter(|((hash, _), _)| *hash == f.message_id)
            .map(|((_, signer), r)| ResponseView {
                status: r.status,
                rationale: r.rationale.clone(),
                superseded_by: r.superseded_by.clone(),
                signer_fingerprint: signer.clone(),
                seq: r.seq,
            })
            .collect();
        findings.push(f);
    }
    findings.sort_by(|a, b| {
        (
            &a.target_hash,
            a.source,
            &a.signer_fingerprint,
            &a.message_id,
        )
            .cmp(&(
                &b.target_hash,
                b.source,
                &b.signer_fingerprint,
                &b.message_id,
            ))
    });
    Ok(Report { findings, warnings })
}

// ---- command-level configuration ------------------------------------------------------------

/// The loaded advisories, waivers and trust of one command invocation.
pub struct Enforcement {
    messages: Messages,
    waivers: Vec<Waiver>,
    trusted_auditors: Vec<String>,
    trust: TrustRing,
}

impl Enforcement {
    /// Combines `--advisories` with the manifest's `advisories`, waivers, `trusted_auditors`
    /// and `pkg-deps[].author_trust`. `None` when neither names an advisory directory.
    pub fn load(
        cli_dir: Option<&Path>,
        manifest: Option<&Path>,
        trust: &TrustOpts,
    ) -> Result<Option<Self>, String> {
        let (config, base) = match manifest {
            Some(path) => {
                let text = std::fs::read_to_string(path)
                    .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
                let config = SecurityConfig::from_manifest_json(&text)
                    .map_err(|e| format!("'{}': {e}", path.display()))?;
                (config, crate::project::project_base_dir(path))
            }
            None => (SecurityConfig::default(), PathBuf::from(".")),
        };
        let mut dirs: Vec<PathBuf> = cli_dir.map(Path::to_path_buf).into_iter().collect();
        dirs.extend(config.advisories.as_ref().map(|d| base.join(d)));
        if dirs.is_empty() {
            return Ok(None);
        }
        let mut messages = Messages::default();
        for dir in &dirs {
            messages.load_dir(dir)?;
        }
        let authors: Vec<PathBuf> = config
            .pkg_deps
            .iter()
            .flat_map(|d| d.author_trust.iter().map(|p| base.join(p)))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        Ok(Some(Self {
            messages,
            trust: trust.ring(&authors)?,
            waivers: config.waivers,
            trusted_auditors: config.trusted_auditors,
        }))
    }

    pub fn evaluate(
        &self,
        roots: &[EntryRoot],
        lookup: &dyn Fn(SubgraphHash) -> Result<CellInfo, String>,
        provenance: &Provenance,
    ) -> Result<Report, String> {
        evaluate(
            roots,
            lookup,
            &Policy {
                messages: &self.messages,
                waivers: &self.waivers,
                trust: &self.trust,
                trusted_auditors: &self.trusted_auditors,
                provenance,
            },
        )
    }

    /// [`Enforcement::evaluate`] with callees and provenance from `store`.
    pub fn evaluate_store(&self, roots: &[EntryRoot], store: &Store) -> Result<Report, String> {
        let mut provenance = Provenance::default();
        provenance.add_store(store)?;
        self.evaluate(
            roots,
            &|hash| {
                store
                    .get(hash)
                    .map(|p| CellInfo::of(&p))
                    .map_err(|e| e.to_string())
            },
            &provenance,
        )
    }

    /// Combines multiple explicit advisory directories with optional manifest config.
    /// `None` when `dirs` is empty and the manifest names no advisory directory.
    pub fn load_dirs(
        extra_dirs: &[PathBuf],
        manifest: Option<&Path>,
        trust: &TrustOpts,
    ) -> Result<Option<Self>, String> {
        let (config, base) = match manifest {
            Some(path) => {
                let text = std::fs::read_to_string(path)
                    .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
                let config = SecurityConfig::from_manifest_json(&text)
                    .map_err(|e| format!("'{}': {e}", path.display()))?;
                (config, crate::project::project_base_dir(path))
            }
            None => (SecurityConfig::default(), PathBuf::from(".")),
        };
        let mut dirs: Vec<PathBuf> = extra_dirs.to_vec();
        dirs.extend(config.advisories.as_ref().map(|d| base.join(d)));
        if dirs.is_empty() {
            return Ok(None);
        }
        let mut messages = Messages::default();
        for dir in &dirs {
            messages.load_dir(dir)?;
        }
        let authors: Vec<PathBuf> = config
            .pkg_deps
            .iter()
            .flat_map(|d| d.author_trust.iter().map(|p| base.join(p)))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        Ok(Some(Self {
            messages,
            trust: trust.ring(&authors)?,
            waivers: config.waivers,
            trusted_auditors: config.trusted_auditors,
        }))
    }
}

/// Evaluates all roots of a `.bnr` bundle against `enforcement`.
pub fn evaluate_bundle(enforcement: &Enforcement, bundle: &Bundle) -> Result<Report, String> {
    let mut provenance = Provenance::default();
    provenance.add_bundle(bundle);
    let mut roots = Vec::with_capacity(bundle.roots.len());
    for root in &bundle.roots {
        let (_meta, committed, _imports) = bundle
            .select_root(Some(root.name.as_str()))
            .map_err(|e| e.to_string())?;
        roots.push(EntryRoot::new(root.name.clone(), committed));
    }
    enforcement.evaluate(
        &roots,
        &|hash| {
            bundle
                .objects
                .get(&hash)
                .map(CellInfo::of)
                .ok_or_else(|| format!("missing object #{}", hash.to_hex()))
        },
        &provenance,
    )
}

/// Prints the report to stderr; an error when a finding blocks.
pub fn enforce(report: &Report) -> Result<(), String> {
    let text = report.render();
    if !text.is_empty() {
        eprintln!("{text}");
    }
    match report.blocking_count() {
        0 => Ok(()),
        n => Err(format!(
            "blocked by {n} security advisory finding(s); fix the dependency or add a waiver \
             with a reason to binaric.json"
        )),
    }
}

// ---- typed CLI values -----------------------------------------------------------------------

fn decode_literal_hex(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err(format!("hex byte literal must have even length: '{hex}'"));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).map_err(|e| e.to_string())?;
        let b =
            u8::from_str_radix(s, 16).map_err(|_| format!("invalid hex byte '{s}' in '{hex}'"))?;
        out.push(b);
    }
    Ok(out)
}

/// Parses one command-line program argument of type `expected`.
pub fn parse_host_arg(raw: &str, expected: &Type, idx: usize) -> Result<HostArg, String> {
    match expected {
        Type::I64 => raw
            .parse::<i64>()
            .map(HostArg::I64)
            .map_err(|e| format!("arg {idx} expected i64, got '{raw}': {e}")),
        Type::Bool => match raw.trim().to_ascii_lowercase().as_str() {
            "true" => Ok(HostArg::Bool(true)),
            "false" => Ok(HostArg::Bool(false)),
            _ => Err(format!("arg {idx} expected bool (true/false), got '{raw}'")),
        },
        Type::Str => Ok(HostArg::Str(raw.to_string())),
        Type::Buf => Err(format!(
            "arg {idx}: Buf cannot be a program argument (pass bytes, then buf_of_bytes)"
        )),
        Type::Bytes => {
            if let Some(rest) = raw.strip_prefix("#x\"") {
                let Some(hex) = rest.strip_suffix('"') else {
                    return Err(format!("arg {idx} unterminated #x\"...\" bytes literal"));
                };
                decode_literal_hex(hex).map(HostArg::Bytes)
            } else if let Some(hex) = raw.strip_prefix("0x") {
                decode_literal_hex(hex).map(HostArg::Bytes)
            } else {
                Ok(HostArg::Bytes(raw.as_bytes().to_vec()))
            }
        }
        Type::Cap(res) => {
            let trimmed = raw.trim().to_ascii_lowercase();
            let inner = trimmed
                .strip_prefix("cap:")
                .or_else(|| {
                    trimmed
                        .strip_prefix("cap(")
                        .and_then(|s| s.strip_suffix(')'))
                })
                .unwrap_or(trimmed.as_str());
            if ResourceId::from_name(inner) == Some(res.clone()) {
                Ok(HostArg::Cap(res.clone()))
            } else {
                Err(format!(
                    "arg {idx} expected cap:{}, got '{raw}'",
                    res.name()
                ))
            }
        }
        Type::Sum(_) => Err(format!(
            "arg {idx}: sum type CLI arguments are not supported directly (got '{raw}')"
        )),
    }
}

/// The `I64(3)` / `Str("a")` / `Bytes(#x"00")` spelling of a result.
pub fn format_host_result(r: &HostResult) -> String {
    match r {
        HostResult::I64(v) => format!("I64({v})"),
        HostResult::Bool(b) => format!("Bool({b})"),
        HostResult::Str(s) => format!("Str({s:?})"),
        HostResult::Bytes(b) => format!("Bytes(#x\"{}\")", encode_hex_bytes(b)),
        HostResult::Cap(res) => format!("Cap({res:?})"),
        HostResult::Sum { tag, fields, .. } => {
            let inner: Vec<String> = fields.iter().map(format_host_result).collect();
            format!("Sum({tag}, [{}])", inner.join(", "))
        }
    }
}

/// The `wrong_output` detail form: `results=[I64(3), Bool(true)]`.
pub fn render_results(results: &[HostResult]) -> String {
    let inner: Vec<String> = results.iter().map(format_host_result).collect();
    format!("results=[{}]", inner.join(", "))
}

// ---- witness replay -------------------------------------------------------------------------

enum Outcome {
    Results(String),
    OutOfFuel,
    Trap(String),
}

impl Outcome {
    fn describe(&self) -> String {
        match self {
            Self::Results(r) => r.clone(),
            Self::OutOfFuel => "out_of_fuel".to_string(),
            Self::Trap(m) => format!("trap: {m}"),
        }
    }

    fn matches(&self, expected: &Expected) -> bool {
        match (self, expected.kind) {
            (Self::Results(r), ExpectedKind::WrongOutput) => *r == expected.detail,
            (Self::OutOfFuel, ExpectedKind::OutOfFuel) => true,
            (Self::Trap(m), ExpectedKind::Trap) => m.contains(&expected.detail),
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum WitnessStatus {
    #[serde(rename = "VERIFIED")]
    Verified,
    #[serde(rename = "NOT_REPRODUCED")]
    NotReproduced,
}

impl WitnessStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "VERIFIED",
            Self::NotReproduced => "NOT_REPRODUCED",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Replay {
    pub status: WitnessStatus,
    pub fuel: u64,
    pub interp: String,
    pub birc: String,
}

/// The arguments of a witness: one per parameter, or one per non-capability parameter.
fn witness_args(raw: &[String], types: &[Type]) -> Result<Vec<HostArg>, String> {
    let non_caps = types.iter().filter(|t| !matches!(t, Type::Cap(_))).count();
    if raw.len() != types.len() && raw.len() != non_caps {
        return Err(format!(
            "witness has {} arg(s); the cell takes {} ({non_caps} besides capabilities)",
            raw.len(),
            types.len()
        ));
    }
    let explicit = raw.len() == types.len();
    let mut rest = raw.iter();
    let mut out = Vec::with_capacity(types.len());
    for (i, ty) in types.iter().enumerate() {
        match ty {
            Type::Cap(res) if !explicit => out.push(HostArg::Cap(res.clone())),
            _ => {
                let s = rest.next().ok_or("witness args exhausted")?;
                out.push(parse_host_arg(s, ty, i)?);
            }
        }
    }
    Ok(out)
}

/// Runs `witness` on `target` with the interpreter and the BIRC VM against virtual hosts
/// only (no OS, file system, network, environment or process access). VERIFIED only when
/// both engines show the expected outcome.
pub fn replay_witness(
    witness: &Witness,
    target: &CommittedProgram,
    resolver: &dyn SubgraphResolver,
) -> Result<Replay, String> {
    if SubgraphHash(target.hash).to_hex() != witness.target_hash {
        return Err("witness target_hash does not match the program".to_string());
    }
    let args = witness_args(&witness.args, entry_args(target))?;
    let fuel = match witness.expected.kind {
        ExpectedKind::OutOfFuel => witness.fuel.max(MIN_OUT_OF_FUEL_FUEL),
        _ => witness.fuel,
    }
    .min(MAX_WITNESS_FUEL);
    let limits = ExecLimits {
        fuel,
        max_mem_bytes: Some(WITNESS_MEM_BYTES),
    };

    let mut host = RecordingHost::default();
    let interp = match exec_with_limits(target, args.clone(), &mut host, resolver, limits) {
        Ok(r) => Outcome::Results(render_results(&r)),
        Err(InterpError::OutOfFuel) => Outcome::OutOfFuel,
        Err(InterpError::ArgMismatch(m)) => return Err(format!("witness args: {m}")),
        Err(e) => Outcome::Trap(e.to_string()),
    };
    let image = compile_to_bytecode(target);
    let mut host = RecordingHost::default();
    let birc = match vm_exec_with_options(&image, args, &mut host, resolver, limits, false, None) {
        Ok(r) => Outcome::Results(render_results(&r)),
        Err(VmError::OutOfFuel(_)) => Outcome::OutOfFuel,
        Err(VmError::ArgMismatch(m)) => return Err(format!("witness args: {m}")),
        Err(e) => Outcome::Trap(e.to_string()),
    };

    let both = interp.matches(&witness.expected) && birc.matches(&witness.expected);
    Ok(Replay {
        status: if both {
            WitnessStatus::Verified
        } else {
            WitnessStatus::NotReproduced
        },
        fuel,
        interp: interp.describe(),
        birc: birc.describe(),
    })
}

/// Decodes (verifying every object hash) the bundle embedded in a witness.
pub fn embedded_bundle(witness: &Witness) -> Result<Option<Bundle>, String> {
    let Some(hex) = &witness.store_bundle_hex else {
        return Ok(None);
    };
    let bytes = decode_hex_bytes(hex).map_err(|e| format!("store_bundle_hex: {e}"))?;
    Bundle::from_bytes(&bytes)
        .map(Some)
        .map_err(|e| format!("embedded bundle: {e}"))
}
