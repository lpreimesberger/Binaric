//! Read-only trust keyring (`Cap<Trust>`, v0.22).
//!
//! The host CLI (`binaric trust`) is the only writer. Guest programs see an immutable
//! [`TrustRing`]: entries sorted by `pubkey_sha256`, looked up by that digest.

use crate::bundle::{
    decode_hex_bytes, encode_hex_bytes, load_pubkey_file, parse_sig_alg_name, BundlePubKeyFile,
    SIG_ALG_ED25519, SIG_ALG_ML_DSA_87,
};
use binaric_crypto_rt::{alg_name, sha256_digest};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// ML-DSA-87 public key length (FIPS 204).
pub const ML_DSA_87_PK_LEN: usize = 2592;
/// Ed25519 public key length.
pub const ED25519_PK_LEN: usize = 32;

const TRUST_FORMAT: &str = "binaric-trust-entry-v1";
const ALLOWED_ROLES: [&str; 3] = ["auditor", "author", "catalog"];

/// One trusted public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustEntry {
    pub alg: u16,
    pub pubkey: Vec<u8>,
    pub pubkey_sha256: [u8; 32],
    pub label: String,
    /// Sorted, deduplicated subset of `author`, `catalog`, `auditor`.
    pub roles: Vec<String>,
}

impl TrustEntry {
    /// Comma-separated roles, already sorted.
    pub fn roles_csv(&self) -> String {
        self.roles.join(",")
    }

    pub fn fingerprint_hex(&self) -> String {
        encode_hex_bytes(&self.pubkey_sha256)
    }
}

/// Immutable, sorted keyring. Cloning shares the entry table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustRing {
    entries: Arc<[TrustEntry]>,
}

impl TrustRing {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn from_entries(mut entries: Vec<TrustEntry>) -> Result<Self, String> {
        entries.sort_by_key(|a| a.pubkey_sha256);
        for pair in entries.windows(2) {
            if pair[0].pubkey_sha256 == pair[1].pubkey_sha256 {
                return Err(format!(
                    "duplicate trusted key {}",
                    encode_hex_bytes(&pair[0].pubkey_sha256)
                ));
            }
        }
        Ok(Self {
            entries: Arc::from(entries),
        })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> &[TrustEntry] {
        &self.entries
    }

    pub fn lookup(&self, pubkey_sha256: &[u8; 32]) -> Option<&TrustEntry> {
        self.entries
            .binary_search_by(|e| e.pubkey_sha256.cmp(pubkey_sha256))
            .ok()
            .map(|i| &self.entries[i])
    }

    pub fn at(&self, index: i64) -> Option<&TrustEntry> {
        if index < 0 {
            return None;
        }
        self.entries.get(index as usize)
    }

    /// Adds `entry`, replacing nothing: a fingerprint already present is an error.
    pub fn merged(self, entry: TrustEntry) -> Result<Self, String> {
        if self.lookup(&entry.pubkey_sha256).is_some() {
            return Err(format!(
                "trusted key {} is already in the ring",
                entry.fingerprint_hex()
            ));
        }
        let mut entries = self.entries.to_vec();
        entries.push(entry);
        Self::from_entries(entries)
    }
}

/// `$BINARIC_TRUST_DIR` when non-empty, otherwise the platform config directory.
pub fn default_trust_dir() -> Result<PathBuf, String> {
    if let Some(dir) = std::env::var_os("BINARIC_TRUST_DIR") {
        if !dir.is_empty() {
            return Ok(PathBuf::from(dir));
        }
    }
    Ok(default_config_dir()?.join("trust"))
}

/// Binaric's directory in the platform's per-user configuration directory.
pub fn default_config_dir() -> Result<PathBuf, String> {
    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            if !appdata.is_empty() {
                return Ok(PathBuf::from(appdata).join("binaric"));
            }
        }
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg).join("binaric"));
        }
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .ok_or_else(|| "cannot resolve the configuration directory: HOME is unset".to_string())?;
    Ok(PathBuf::from(home).join(".config").join("binaric"))
}

/// Loads `dir`. A missing directory is an error; use [`load_trust_dir_or_empty`] for the
/// default user directory.
pub fn load_trust_dir(dir: &Path) -> Result<TrustRing, String> {
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("trust dir '{}': {e}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!("trust dir '{}' is not a directory", dir.display()));
    }
    let mut entries = Vec::new();
    let mut names: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("trust dir '{}': {e}", dir.display()))?
        .map(|e| e.map(|e| e.path()).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    names.sort();
    for path in names {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("trust dir '{}': non-UTF-8 file name", dir.display()))?;
        if name.ends_with(".btrust.json") {
            entries.push(load_trust_entry_file(&path)?);
        } else if name.ends_with(".bpub.json") {
            entries.push(trust_entry_from_bpub(&path)?);
        }
    }
    TrustRing::from_entries(entries)
}

/// Missing default directory loads as an empty ring.
pub fn load_trust_dir_or_empty(dir: &Path) -> Result<TrustRing, String> {
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(TrustRing::empty()),
        Err(e) => Err(format!("trust dir '{}': {e}", dir.display())),
        Ok(_) => load_trust_dir(dir),
    }
}

/// A `.bpub.json` merged from the CLI: label is the file stem, role is `author`.
pub fn trust_entry_from_bpub(path: &Path) -> Result<TrustEntry, String> {
    refuse_non_regular(path)?;
    let file = load_pubkey_file(path).map_err(|e| e.to_string())?;
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("'{}': file name is not UTF-8", path.display()))?;
    // `author.bpub.json` has stem `author.bpub`.
    let label = stem.strip_suffix(".bpub").unwrap_or(stem);
    entry_from_pubkey_file(&file, label, vec!["author".to_string()])
}

pub fn merge_bpub_files(mut ring: TrustRing, paths: &[PathBuf]) -> Result<TrustRing, String> {
    for path in paths {
        let entry = trust_entry_from_bpub(path)?;
        if let Some(existing) = ring.lookup(&entry.pubkey_sha256) {
            if existing.pubkey != entry.pubkey || existing.alg != entry.alg {
                return Err(format!(
                    "trusted key {} conflicts with '{}'",
                    entry.fingerprint_hex(),
                    path.display()
                ));
            }
            continue;
        }
        ring = ring.merged(entry)?;
    }
    Ok(ring)
}

#[derive(Debug, Serialize, Deserialize)]
struct TrustEntryFile {
    format: String,
    alg: String,
    alg_id: u16,
    pubkey_hex: String,
    pubkey_sha256: String,
    label: String,
    roles: Vec<String>,
}

fn load_trust_entry_file(path: &Path) -> Result<TrustEntry, String> {
    refuse_non_regular(path)?;
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("trust entry '{}': {e}", path.display()))?;
    let file: TrustEntryFile = serde_json::from_str(&raw)
        .map_err(|e| format!("trust entry '{}': corrupt JSON: {e}", path.display()))?;
    if file.format != TRUST_FORMAT {
        return Err(format!(
            "trust entry '{}': unexpected format '{}'",
            path.display(),
            file.format
        ));
    }
    let entry = entry_from_parts(
        &file.alg,
        file.alg_id,
        &file.pubkey_hex,
        &file.pubkey_sha256,
        &file.label,
        file.roles,
    )
    .map_err(|e| format!("trust entry '{}': {e}", path.display()))?;
    let stem = path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(".btrust.json"))
        .unwrap_or("");
    if stem != entry.fingerprint_hex() {
        return Err(format!(
            "trust entry '{}': file name does not match pubkey_sha256",
            path.display()
        ));
    }
    Ok(entry)
}

fn entry_from_pubkey_file(
    file: &BundlePubKeyFile,
    label: &str,
    roles: Vec<String>,
) -> Result<TrustEntry, String> {
    if file.format != "binaric-pubkey-v1" {
        return Err(format!("unexpected public key format '{}'", file.format));
    }
    entry_from_parts(
        &file.alg,
        file.alg_id,
        &file.pubkey_hex,
        &file.pubkey_sha256,
        label,
        roles,
    )
}

fn entry_from_parts(
    alg: &str,
    alg_id: u16,
    pubkey_hex: &str,
    pubkey_sha256: &str,
    label: &str,
    roles: Vec<String>,
) -> Result<TrustEntry, String> {
    let parsed = parse_sig_alg_name(alg).map_err(|e| e.to_string())?;
    if parsed != alg_id {
        return Err(format!("alg '{alg}' does not match alg_id {alg_id}"));
    }
    let expect_len = match alg_id {
        SIG_ALG_ED25519 => ED25519_PK_LEN,
        SIG_ALG_ML_DSA_87 => ML_DSA_87_PK_LEN,
        other => return Err(format!("unsupported signature alg_id {other}")),
    };
    let pubkey = decode_hex_bytes(pubkey_hex).map_err(|e| e.to_string())?;
    if pubkey.len() != expect_len {
        return Err(format!(
            "public key length {} does not match alg_id {alg_id} (expected {expect_len})",
            pubkey.len()
        ));
    }
    let digest = sha256_digest(&pubkey);
    let claimed = decode_hex_bytes(pubkey_sha256).map_err(|e| e.to_string())?;
    if claimed.as_slice() != digest {
        return Err("pubkey_sha256 does not match sha256(pubkey)".to_string());
    }
    let mut fp = [0u8; 32];
    fp.copy_from_slice(&digest);
    validate_label(label)?;
    let roles = validate_roles(roles)?;
    Ok(TrustEntry {
        alg: alg_id,
        pubkey,
        pubkey_sha256: fp,
        label: label.to_string(),
        roles,
    })
}

fn validate_label(label: &str) -> Result<(), String> {
    let n = label.len();
    if !(1..=256).contains(&n) {
        return Err(format!("label length {n} is outside 1..=256"));
    }
    if label.chars().any(|c| c.is_control()) {
        return Err("label contains a control character".to_string());
    }
    Ok(())
}

fn validate_roles(roles: Vec<String>) -> Result<Vec<String>, String> {
    if roles.is_empty() {
        return Err("roles must be a non-empty subset of author, catalog, auditor".to_string());
    }
    let mut sorted = roles.clone();
    sorted.sort();
    sorted.dedup();
    if sorted != roles {
        return Err("roles must be sorted and deduplicated".to_string());
    }
    for role in &roles {
        if !ALLOWED_ROLES.contains(&role.as_str()) {
            return Err(format!(
                "unknown role '{role}' (expected author, catalog, or auditor)"
            ));
        }
    }
    Ok(roles)
}

fn refuse_non_regular(path: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("'{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }
    Ok(())
}

/// Creates `dir` with mode `0700` on Unix when it is missing.
pub fn ensure_trust_dir(dir: &Path) -> Result<(), String> {
    if dir.exists() {
        let meta = std::fs::symlink_metadata(dir)
            .map_err(|e| format!("trust dir '{}': {e}", dir.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!("trust dir '{}' is not a directory", dir.display()));
        }
        return Ok(());
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("trust dir '{}': {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("trust dir '{}': {e}", dir.display()))?;
    }
    #[cfg(windows)]
    binaric_crypto_rt::os_private::restrict_to_user(dir)
        .map_err(|e| format!("trust dir '{}': {e}", dir.display()))?;
    Ok(())
}

/// Writes `<fp>.btrust.json` by temp file and rename.
pub fn write_trust_entry(dir: &Path, entry: &TrustEntry) -> Result<PathBuf, String> {
    ensure_trust_dir(dir)?;
    let alg = alg_name(entry.alg).ok_or_else(|| format!("unsupported alg_id {}", entry.alg))?;
    let file = TrustEntryFile {
        format: TRUST_FORMAT.to_string(),
        alg: alg.to_string(),
        alg_id: entry.alg,
        pubkey_hex: encode_hex_bytes(&entry.pubkey),
        pubkey_sha256: entry.fingerprint_hex(),
        label: entry.label.clone(),
        roles: entry.roles.clone(),
    };
    let json = serde_json::to_string_pretty(&file).map_err(|e| e.to_string())?;
    let dest = dir.join(format!("{}.btrust.json", entry.fingerprint_hex()));
    let tmp = dir.join(format!(".{}.btrust.json.tmp", entry.fingerprint_hex()));
    std::fs::write(&tmp, json.as_bytes()).map_err(|e| format!("'{}': {e}", tmp.display()))?;
    std::fs::rename(&tmp, &dest).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("'{}': {e}", dest.display())
    })?;
    Ok(dest)
}

/// Builds an entry from a public-key file for `binaric trust add`.
pub fn entry_for_add(
    path: &Path,
    label: &str,
    mut roles: Vec<String>,
) -> Result<TrustEntry, String> {
    if roles.is_empty() {
        roles.push("author".to_string());
    }
    roles.sort();
    roles.dedup();
    let file = load_pubkey_file(path).map_err(|e| e.to_string())?;
    entry_from_pubkey_file(&file, label, roles)
}

/// Unique entry whose fingerprint starts with `prefix` (hex, case-insensitive).
pub fn find_unique_prefix<'a>(ring: &'a TrustRing, prefix: &str) -> Result<&'a TrustEntry, String> {
    let prefix = prefix.trim().to_ascii_lowercase();
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("'{prefix}' is not a hex fingerprint prefix"));
    }
    let hits: Vec<&TrustEntry> = ring
        .entries()
        .iter()
        .filter(|e| e.fingerprint_hex().starts_with(&prefix))
        .collect();
    match hits.as_slice() {
        [one] => Ok(*one),
        [] => Err(format!("no trusted key matches '{prefix}'")),
        many => Err(format!(
            "fingerprint prefix '{prefix}' matches {} keys",
            many.len()
        )),
    }
}

/// Removes the on-disk file for `entry` (`.btrust.json` or `.bpub.json`).
pub fn remove_trust_entry(dir: &Path, entry: &TrustEntry) -> Result<(), String> {
    let fp = entry.fingerprint_hex();
    let btrust = dir.join(format!("{fp}.btrust.json"));
    if btrust.exists() {
        std::fs::remove_file(&btrust).map_err(|e| format!("'{}': {e}", btrust.display()))?;
        return Ok(());
    }
    let ring_paths = std::fs::read_dir(dir).map_err(|e| format!("'{}': {e}", dir.display()))?;
    for item in ring_paths {
        let path = item.map_err(|e| e.to_string())?.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.ends_with(".bpub.json") {
            if let Ok(found) = trust_entry_from_bpub(&path) {
                if found.pubkey_sha256 == entry.pubkey_sha256 {
                    std::fs::remove_file(&path)
                        .map_err(|e| format!("'{}': {e}", path.display()))?;
                    return Ok(());
                }
            }
        }
    }
    Err(format!(
        "trusted key {fp} has no file in '{}'",
        dir.display()
    ))
}
