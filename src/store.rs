// Copyright (c) 2026 Creative Artistic Technology Camp

use crate::check::CheckError;
use crate::hash::{
    canonicalize_and_hash, decode_and_verify_canonical, decode_canonical_bytes, CommittedProgram,
    HashError, HASH_DOMAIN_TAG, HASH_FORMAT_VERSION,
};
use crate::interp::{InterpError, SubgraphResolver};
use crate::ir::{EffectMask, NodeKind, Program, SubgraphHash};
use crate::sexpr::{
    parse_program, print_program, CallTargetResolver, DebugVarNames, ParseError, ResolvedCallTarget,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("S-expression parse error: {0}")]
    Parse(#[from] ParseError),
    #[error("hash error: {0}")]
    Hash(#[from] HashError),
    #[error("check error: {0}")]
    Check(#[from] CheckError),
    #[error("subgraph not found: {0}")]
    NotFound(String),
    #[error("tampered object detected for {0}")]
    Tampered(String),
    #[error("link mismatch calling {target}: {reason}")]
    LinkMismatch { target: String, reason: String },
    #[error("propagation rejected: {0}")]
    PropagationRejected(String),
    #[error("ambiguous hash prefix '{prefix}' matches {count} objects")]
    AmbiguousPrefix { prefix: String, count: usize },
    #[error("unsupported store hash format version {found} (expected {expected}); run `binaric store migrate`")]
    UnsupportedHashVersion { found: u32, expected: u32 },
    #[error("store has mixed or incomplete layout (manifest.json alongside format.json/names/, or orphaned names/ without format.json); run `binaric store upgrade-layout` or restore format.json")]
    MixedLayout,
    #[error("unsupported store layout {found} (expected 2)")]
    UnsupportedLayout { found: u32 },
    #[error(
        "store is layout v1 (has manifest.json); run `binaric store upgrade-layout` to convert"
    )]
    AlreadyV1,
    #[error("the name '{0}' is reserved by Windows and cannot be stored here; use another name")]
    ReservedName(String),
    #[error("names '{0}' and '{1}' map to the same filename (case-insensitive)")]
    NameCollision(String, String),
    #[error("encoded name for '{0}' is too long ({1} bytes)")]
    NameTooLong(String, usize),
}

pub const CURRENT_HASH_VERSION: u32 = HASH_FORMAT_VERSION;

fn default_legacy_hash_version() -> u32 {
    1
}

fn default_write_sexpr_cache() -> bool {
    true
}

/// On-disk store layout. v2 splits `name -> hash` into one file per name under
/// `names/` (so unrelated edits never merge-conflict), with `format.json` as the
/// layout marker. v1 is the legacy single `manifest.json`.
const STORE_LAYOUT_V2: u32 = 2;

pub type ManifestEntrySummary = (String, SubgraphHash, EffectMask, Vec<String>);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrateReport {
    pub from_version: u32,
    pub to_version: u32,
    pub objects_migrated: usize,
    pub names_updated: usize,
    pub mapping: BTreeMap<SubgraphHash, SubgraphHash>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoreFormat {
    store_layout: u32,
    hash_version: u32,
    #[serde(default = "default_write_sexpr_cache")]
    write_sexpr_cache: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcReport {
    pub dry_run: bool,
    pub scanned: usize,
    pub reachable: usize,
    pub removed: Vec<SubgraphHash>,
    pub bytes_freed: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BulkPropagateReport {
    pub old_target: SubgraphHash,
    pub new_target: SubgraphHash,
    pub propagated: Vec<(String, SubgraphHash)>,
    pub rejected: Vec<(String, String)>,
    pub skipped: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    #[serde(default = "default_legacy_hash_version")]
    pub hash_version: u32,
    pub names: BTreeMap<String, SubgraphHash>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub history: BTreeMap<String, Vec<SubgraphHash>>,
}

impl Default for Manifest {
    fn default() -> Self {
        Self {
            hash_version: CURRENT_HASH_VERSION,
            names: BTreeMap::new(),
            history: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestConflict {
    pub name: String,
    pub base: Option<SubgraphHash>,
    pub ours: Option<SubgraphHash>,
    pub theirs: Option<SubgraphHash>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestMergeResult {
    pub merged: Manifest,
    pub conflicts: Vec<ManifestConflict>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layout {
    V1,
    V2,
}

#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

impl Store {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let root = root.into();
        std::fs::create_dir_all(root.join("objects"))?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn objects_dir(&self) -> PathBuf {
        self.root.join("objects")
    }

    pub fn history_dir(&self) -> PathBuf {
        self.root.join("history")
    }

    fn bin_path(&self, hash: SubgraphHash) -> PathBuf {
        self.objects_dir().join(format!("{}.bin", hash.to_hex()))
    }

    fn sexpr_path(&self, hash: SubgraphHash) -> PathBuf {
        self.objects_dir().join(format!("{}.sexpr", hash.to_hex()))
    }

    fn check_layout_consistency(&self) -> Result<(), StoreError> {
        let has_format = self.format_path().exists();
        let has_manifest = self.manifest_path().exists();
        let has_names = self.names_dir().exists();
        if has_manifest && (has_format || has_names) {
            return Err(StoreError::MixedLayout);
        }
        if has_names && !has_format {
            return Err(StoreError::MixedLayout);
        }
        Ok(())
    }

    /// Reads `format.json`'s `write_sexpr_cache` flag (default true when the flag
    /// is absent, or when the store is v1 and has no `format.json`). Controls
    /// whether `put`/`migrate` write derived `.sexpr` sidecars beside `.bin`.
    fn write_sexpr_cache_enabled(&self) -> Result<bool, StoreError> {
        self.check_layout_consistency()?;
        if self.format_path().exists() {
            let bytes = std::fs::read(self.format_path())?;
            let fmt: StoreFormat = serde_json::from_slice(&bytes)?;
            if fmt.store_layout != STORE_LAYOUT_V2 {
                return Err(StoreError::UnsupportedLayout {
                    found: fmt.store_layout,
                });
            }
            Ok(fmt.write_sexpr_cache)
        } else {
            Ok(true)
        }
    }

    fn manifest_path(&self) -> PathBuf {
        self.root.join("manifest.json")
    }

    /// Take the store-wide exclusive advisory lock (`<store>/.lock`). Every
    /// load-modify-save of the name table holds it, so parallel `store put --name`
    /// processes serialize instead of overwriting each other's names (#41). The
    /// lock is released when the returned file is dropped. Not re-entrant: take it
    /// once at the public entry point and call the `_unlocked` helpers inside.
    fn lock_exclusive(&self) -> Result<std::fs::File, StoreError> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.root.join(".lock"))?;
        file.lock()?;
        Ok(file)
    }

    /// Load the manifest, apply `f`, and save it, all under the store lock.
    pub fn update_manifest<T, E: From<StoreError>>(
        &self,
        f: impl FnOnce(&mut Manifest) -> Result<T, E>,
    ) -> Result<T, E> {
        let _lock = self.lock_exclusive()?;
        let mut manifest = self.load_manifest()?;
        let out = f(&mut manifest)?;
        self.save_manifest_unlocked(&manifest)?;
        Ok(out)
    }

    fn format_path(&self) -> PathBuf {
        self.root.join("format.json")
    }

    fn names_dir(&self) -> PathBuf {
        self.root.join("names")
    }

    fn debug_dir(&self) -> PathBuf {
        self.root.join("debug")
    }

    fn debug_names_path(&self, hash: SubgraphHash) -> PathBuf {
        self.debug_dir()
            .join(format!("{}.names.json", hash.to_hex()))
    }

    pub fn save_debug_names(
        &self,
        hash: SubgraphHash,
        names: &DebugVarNames,
    ) -> Result<(), StoreError> {
        if names.is_empty() {
            return Ok(());
        }
        std::fs::create_dir_all(self.debug_dir())?;
        let json = serde_json::to_vec_pretty(names)?;
        atomic_write(&self.debug_names_path(hash), &json)?;
        Ok(())
    }

    pub fn load_debug_names(&self, hash: SubgraphHash) -> Option<DebugVarNames> {
        let bytes = std::fs::read(self.debug_names_path(hash)).ok()?;
        let parsed: DebugVarNames = serde_json::from_slice(&bytes).ok()?;
        if parsed.is_empty() {
            None
        } else {
            Some(parsed)
        }
    }

    fn layout(&self) -> Layout {
        if self.format_path().exists() {
            Layout::V2
        } else {
            Layout::V1
        }
    }

    fn read_names_refs(&self) -> Result<BTreeMap<String, SubgraphHash>, StoreError> {
        let dir = self.names_dir();
        let mut names = BTreeMap::new();
        if !dir.exists() {
            return Ok(names);
        }
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let fname = entry.file_name();
            let s = fname.to_string_lossy();
            let Some(stem) = s.strip_suffix(".ref") else {
                continue;
            };
            let Some(name) = decode_history_name(stem) else {
                return Err(StoreError::Tampered(format!("invalid name filename '{s}'")));
            };
            if encode_history_name(&name) != stem {
                return Err(StoreError::Tampered(format!(
                    "non-canonical name filename '{s}'"
                )));
            }
            let bytes = std::fs::read(entry.path())?;
            if bytes.len() != 65 || bytes[64] != b'\n' {
                return Err(StoreError::Tampered(format!(
                    "invalid .ref content for '{s}': expected 64 hex chars + newline"
                )));
            }
            let hex = &bytes[..64];
            if !hex.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return Err(StoreError::Tampered(format!(
                    "invalid .ref hash for '{s}': expected lowercase hex"
                )));
            }
            let hex_str = std::str::from_utf8(hex)
                .map_err(|_| StoreError::Tampered(format!("invalid .ref hash for '{s}'")))?;
            let hash = SubgraphHash::from_hex(hex_str)
                .map_err(|e| StoreError::Tampered(format!("invalid .ref hash for '{s}': {e}")))?;
            if names.insert(name.clone(), hash).is_some() {
                return Err(StoreError::Tampered(format!("duplicate name '{name}'")));
            }
        }
        Ok(names)
    }

    fn write_names_refs(&self, names: &BTreeMap<String, SubgraphHash>) -> Result<(), StoreError> {
        let dir = self.names_dir();
        std::fs::create_dir_all(&dir)?;
        let mut wanted = BTreeSet::new();
        for (name, &hash) in names {
            let fname = format!("{}.ref", encode_history_name(name));
            let path = dir.join(&fname);
            let mut body = String::with_capacity(65);
            body.push_str(&hash.to_hex());
            body.push('\n');
            atomic_write(&path, body.as_bytes())?;
            wanted.insert(fname);
        }
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let fname = entry.file_name();
                let s = fname.to_string_lossy();
                if s.ends_with(".ref") && !wanted.contains(s.as_ref()) {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
        Ok(())
    }

    pub fn put(&self, committed: &CommittedProgram) -> Result<SubgraphHash, StoreError> {
        let mut loaded_callees: BTreeMap<SubgraphHash, CommittedProgram> = BTreeMap::new();
        for node in committed.program.nodes.values() {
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
                let callee = if let Some(c) = loaded_callees.get(target) {
                    c
                } else {
                    let c = self.get(*target)?;
                    loaded_callees.entry(*target).or_insert(c)
                };
                let callee_body = callee
                    .program
                    .regions
                    .get(&callee.program.body)
                    .ok_or_else(|| StoreError::LinkMismatch {
                        target: target.to_hex(),
                        reason: "callee missing root body region".to_string(),
                    })?;
                if callee_body.args != *arg_types {
                    return Err(StoreError::LinkMismatch {
                        target: target.to_hex(),
                        reason: format!(
                            "arg_types mismatch: caller expects {:?}, callee has {:?}",
                            arg_types, callee_body.args
                        ),
                    });
                }
                if result_types.is_some_and(|r| callee_body.results != *r) {
                    return Err(StoreError::LinkMismatch {
                        target: target.to_hex(),
                        reason: format!(
                            "result_types mismatch: caller expects {:?}, callee has {:?}",
                            result_types.map(Vec::as_slice).unwrap_or(&[]),
                            callee_body.results
                        ),
                    });
                }
                if callee.program.declared_effects != *effects {
                    return Err(StoreError::LinkMismatch {
                        target: target.to_hex(),
                        reason: format!(
                            "effects mismatch: caller expects {:?}, callee has {:?}",
                            effects, callee.program.declared_effects
                        ),
                    });
                }
            }
        }

        let hash = SubgraphHash(committed.hash);
        atomic_write(&self.bin_path(hash), &committed.canonical_bytes)?;
        if self.write_sexpr_cache_enabled()? {
            let sexpr_text = print_program(&committed.program);
            atomic_write(&self.sexpr_path(hash), sexpr_text.as_bytes())?;
        }
        Ok(hash)
    }

    pub fn get(&self, hash: SubgraphHash) -> Result<CommittedProgram, StoreError> {
        if self.manifest_path().exists() || self.format_path().exists() || self.names_dir().exists()
        {
            let _ = self.load_manifest()?;
        }
        let bin_path = self.bin_path(hash);
        if !bin_path.exists() {
            return Err(StoreError::NotFound(hash.to_hex()));
        }

        let bin = std::fs::read(&bin_path)?;
        if *blake3::hash(&bin).as_bytes() != hash.0 {
            return Err(StoreError::Tampered(hash.to_hex()));
        }

        let committed = decode_and_verify_canonical(CURRENT_HASH_VERSION, &bin)
            .map_err(|_| StoreError::Tampered(hash.to_hex()))?;
        if committed.hash != hash.0 {
            return Err(StoreError::Tampered(hash.to_hex()));
        }

        let sexpr_path = self.sexpr_path(hash);
        if sexpr_path.exists() {
            let sexpr_text = std::fs::read_to_string(&sexpr_path)?;
            let prog = parse_program(&sexpr_text)?;
            let from_sexpr = canonicalize_and_hash(&prog)?;
            if from_sexpr.canonical_bytes != bin || from_sexpr.hash != hash.0 {
                return Err(StoreError::Tampered(hash.to_hex()));
            }
        }

        Ok(committed)
    }

    pub fn bind_name(&self, name: &str, hash: SubgraphHash) -> Result<(), StoreError> {
        self.get(hash)?;
        let v2 = self.layout() == Layout::V2;
        self.update_manifest(|manifest| {
            if v2 {
                let mut names: Vec<&str> = manifest
                    .names
                    .keys()
                    .filter(|n| n.as_str() != name)
                    .map(|n| n.as_str())
                    .collect();
                names.push(name);
                check_names_encodings(names)?;
            }
            manifest.names.insert(name.to_string(), hash);
            let hist = manifest.history.entry(name.to_string()).or_default();
            if hist.last().copied() != Some(hash) {
                hist.push(hash);
            }
            Ok(())
        })
    }

    /// Drop a bound name and its history entry so `gc` can reclaim the objects it was keeping
    /// alive (e.g. probe/scratch names). Errors with `NotFound` if the name is not bound.
    pub fn unbind_name(&self, name: &str) -> Result<(), StoreError> {
        self.update_manifest(|manifest| {
            if manifest.names.remove(name).is_none() {
                return Err(StoreError::NotFound(name.to_string()));
            }
            manifest.history.remove(name);
            Ok(())
        })
    }

    pub fn resolve_name(&self, name_or_hash: &str) -> Result<SubgraphHash, StoreError> {
        let manifest = self.load_manifest()?;
        if let Some(base) = name_or_hash.strip_suffix("@prev") {
            if let Some(hist) = manifest.history.get(base) {
                if hist.len() >= 2 {
                    return Ok(hist[hist.len() - 2]);
                }
            }
            return Err(StoreError::NotFound(name_or_hash.to_string()));
        }
        if let Some(&hash) = manifest.names.get(name_or_hash) {
            return Ok(hash);
        }
        if name_or_hash.len() == 64 {
            if let Ok(hash) = SubgraphHash::from_hex(name_or_hash) {
                return Ok(hash);
            }
        }
        if name_or_hash.len() >= 8
            && name_or_hash.len() < 64
            && name_or_hash.chars().all(|c| c.is_ascii_hexdigit())
        {
            let prefix = name_or_hash.to_ascii_lowercase();
            let mut matches = BTreeSet::new();
            for &h in manifest.names.values() {
                if h.to_hex().starts_with(&prefix) {
                    matches.insert(h);
                }
            }
            if let Ok(entries) = std::fs::read_dir(self.objects_dir()) {
                for entry in entries.flatten() {
                    let fname = entry.file_name();
                    let s = fname.to_string_lossy();
                    if let Some(stem) = s.strip_suffix(".bin") {
                        if stem.starts_with(&prefix) {
                            if let Ok(h) = SubgraphHash::from_hex(stem) {
                                matches.insert(h);
                            }
                        }
                    }
                }
            }
            if matches.len() == 1 {
                return Ok(*matches.iter().next().unwrap());
            }
            if matches.len() > 1 {
                return Err(StoreError::AmbiguousPrefix {
                    prefix,
                    count: matches.len(),
                });
            }
        }
        Err(StoreError::NotFound(name_or_hash.to_string()))
    }

    pub fn list_names(&self) -> Result<BTreeMap<String, SubgraphHash>, StoreError> {
        Ok(self.load_manifest()?.names)
    }

    pub fn describe_manifest(&self) -> Result<Vec<ManifestEntrySummary>, StoreError> {
        let manifest = self.load_manifest()?;
        let mut hash_to_name: BTreeMap<SubgraphHash, String> = BTreeMap::new();
        for (name, &hash) in &manifest.names {
            hash_to_name.entry(hash).or_insert_with(|| name.clone());
        }

        let mut rows = Vec::with_capacity(manifest.names.len());
        for (name, hash) in manifest.names {
            let committed = self.get(hash)?;
            let deps = committed
                .program
                .call_targets()
                .into_iter()
                .map(|dep_h| {
                    hash_to_name
                        .get(&dep_h)
                        .cloned()
                        .unwrap_or_else(|| dep_h.to_hex()[..12].to_string())
                })
                .collect();
            rows.push((name, hash, committed.derived_effects, deps));
        }
        Ok(rows)
    }

    fn load_manifest_raw(&self) -> Result<Manifest, StoreError> {
        self.check_layout_consistency()?;
        let has_format = self.format_path().exists();
        let has_manifest = self.manifest_path().exists();

        let mut manifest = if has_format {
            let bytes = std::fs::read(self.format_path())?;
            let fmt: StoreFormat = serde_json::from_slice(&bytes)?;
            if fmt.store_layout != STORE_LAYOUT_V2 {
                return Err(StoreError::UnsupportedLayout {
                    found: fmt.store_layout,
                });
            }
            Manifest {
                hash_version: fmt.hash_version,
                names: self.read_names_refs()?,
                history: BTreeMap::new(),
            }
        } else if has_manifest {
            let bytes = std::fs::read(self.manifest_path())?;
            serde_json::from_slice(&bytes)?
        } else {
            Manifest::default()
        };
        let hist_dir = self.history_dir();
        if hist_dir.exists() {
            let mut entries: Vec<_> = std::fs::read_dir(&hist_dir)?.flatten().collect();
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                let fname = entry.file_name();
                let s = fname.to_string_lossy();
                let Some(stem) = s.strip_suffix(".log") else {
                    continue;
                };
                let Some(name) = decode_history_name(stem) else {
                    return Err(StoreError::Tampered(format!(
                        "invalid history filename '{s}'"
                    )));
                };
                let content = std::fs::read_to_string(entry.path())?;
                let mut vec = Vec::new();
                for line in content.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let h = SubgraphHash::from_hex(trimmed).map_err(|e| {
                        StoreError::Tampered(format!("corrupt history entry in '{s}': {e}"))
                    })?;
                    push_dedup(&mut vec, h);
                }
                manifest.history.insert(name, vec);
            }
        }
        Ok(manifest)
    }

    pub fn load_manifest(&self) -> Result<Manifest, StoreError> {
        let manifest = self.load_manifest_raw()?;
        if manifest.hash_version != CURRENT_HASH_VERSION {
            return Err(StoreError::UnsupportedHashVersion {
                found: manifest.hash_version,
                expected: CURRENT_HASH_VERSION,
            });
        }
        Ok(manifest)
    }

    /// Save a whole manifest under the store lock. Callers doing load-modify-save
    /// should use [`Store::update_manifest`] so the load is inside the lock too.
    pub fn save_manifest(&self, manifest: &Manifest) -> Result<(), StoreError> {
        let _lock = self.lock_exclusive()?;
        self.save_manifest_unlocked(manifest)
    }

    fn save_manifest_unlocked(&self, manifest: &Manifest) -> Result<(), StoreError> {
        let layout = self.layout();
        // Layout v1 names only its history files after names, which still collide where the
        // filesystem ignores case.
        if layout == Layout::V2 || cfg!(any(windows, target_os = "macos")) {
            check_names_encodings(manifest.names.keys().map(String::as_str))?;
        }
        if cfg!(windows) {
            if let Some(name) = manifest.names.keys().find(|n| is_windows_device_name(n)) {
                return Err(StoreError::ReservedName(name.clone()));
            }
        }

        let hist_dir = self.history_dir();
        std::fs::create_dir_all(&hist_dir)?;

        let mut wanted = BTreeSet::new();
        for (name, hist) in &manifest.history {
            let fname = format!("{}.log", encode_history_name(name));
            let path = hist_dir.join(&fname);
            let mut body = String::new();
            for h in hist {
                body.push_str(&h.to_hex());
                body.push('\n');
            }
            atomic_write(&path, body.as_bytes())?;
            wanted.insert(fname);
        }

        if let Ok(entries) = std::fs::read_dir(&hist_dir) {
            for entry in entries.flatten() {
                let fname = entry.file_name();
                let s = fname.to_string_lossy();
                if s.ends_with(".log") && !wanted.contains(s.as_ref()) {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }

        match layout {
            Layout::V2 => {
                self.write_names_refs(&manifest.names)?;
                let fmt = StoreFormat {
                    store_layout: STORE_LAYOUT_V2,
                    hash_version: manifest.hash_version,
                    write_sexpr_cache: self.write_sexpr_cache_enabled()?,
                };
                let bytes = serde_json::to_vec_pretty(&fmt)?;
                atomic_write(&self.format_path(), &bytes)?;
            }
            Layout::V1 => {
                let slim = Manifest {
                    hash_version: manifest.hash_version,
                    names: manifest.names.clone(),
                    history: BTreeMap::new(),
                };
                let bytes = serde_json::to_vec_pretty(&slim)?;
                atomic_write(&self.manifest_path(), &bytes)?;
            }
        }
        Ok(())
    }

    /// Initialize this store in layout v2 (`format.json` + `names/`). Idempotent if
    /// already v2; errors with `AlreadyV1` if a v1 `manifest.json` exists (use
    /// `upgrade_layout` instead).
    pub fn init_v2(&self) -> Result<(), StoreError> {
        let _lock = self.lock_exclusive()?;
        self.init_v2_unlocked()
    }

    fn init_v2_unlocked(&self) -> Result<(), StoreError> {
        if self.manifest_path().exists() {
            return Err(StoreError::AlreadyV1);
        }
        if !self.format_path().exists() && self.names_dir().exists() {
            return Err(StoreError::MixedLayout);
        }
        if self.format_path().exists() {
            return Ok(());
        }
        std::fs::create_dir_all(self.names_dir())?;
        let fmt = StoreFormat {
            store_layout: STORE_LAYOUT_V2,
            hash_version: CURRENT_HASH_VERSION,
            write_sexpr_cache: true,
        };
        let bytes = serde_json::to_vec_pretty(&fmt)?;
        atomic_write(&self.format_path(), &bytes)?;
        Ok(())
    }

    /// Toggle `write_sexpr_cache` in `format.json` (v2 stores only). When false,
    /// `put`/`migrate` stop writing derived `.sexpr` sidecars, for strictly
    /// `.bin`-only disks. `Store::get` never requires a sidecar, so a store that
    /// toggles this off stays fully loadable.
    pub fn set_write_sexpr_cache(&self, enabled: bool) -> Result<(), StoreError> {
        let _lock = self.lock_exclusive()?;
        let bytes = std::fs::read(self.format_path())?;
        let mut fmt: StoreFormat = serde_json::from_slice(&bytes)?;
        fmt.write_sexpr_cache = enabled;
        let bytes = serde_json::to_vec_pretty(&fmt)?;
        atomic_write(&self.format_path(), &bytes)?;
        Ok(())
    }

    /// Atomically convert a v1 `manifest.json` store to layout v2 (writes
    /// `names/*.ref`, then `format.json`, then removes `manifest.json`).
    /// Idempotent: re-running after an interrupted upgrade (mixed layout) finishes
    /// by re-writing names + format and removing `manifest.json`.
    pub fn upgrade_layout(&self) -> Result<(), StoreError> {
        let _lock = self.lock_exclusive()?;
        let has_format = self.format_path().exists();
        let has_manifest = self.manifest_path().exists();

        if has_manifest {
            // Read v1 names directly (works even in the mixed interrupted state);
            // history is already stored per-name in history/*.log and is shared.
            let bytes = std::fs::read(self.manifest_path())?;
            let manifest: Manifest = serde_json::from_slice(&bytes)?;
            check_names_encodings(manifest.names.keys().map(String::as_str))?;
            self.write_names_refs(&manifest.names)?;
            let fmt = StoreFormat {
                store_layout: STORE_LAYOUT_V2,
                hash_version: manifest.hash_version,
                write_sexpr_cache: true,
            };
            let fmt_bytes = serde_json::to_vec_pretty(&fmt)?;
            atomic_write(&self.format_path(), &fmt_bytes)?;
            std::fs::remove_file(self.manifest_path())?;
            return Ok(());
        }

        if has_format {
            let bytes = std::fs::read(self.format_path())?;
            let fmt: StoreFormat = serde_json::from_slice(&bytes)?;
            if fmt.store_layout != STORE_LAYOUT_V2 {
                return Err(StoreError::UnsupportedLayout {
                    found: fmt.store_layout,
                });
            }
            // Already v2.
            return Ok(());
        }

        if self.names_dir().exists() {
            return Err(StoreError::MixedLayout);
        }

        // Empty store: initialize v2 directly.
        self.init_v2_unlocked()
    }

    /// Collect garbage: remove `.bin`/`.sexpr` objects unreachable from `names/*.ref`
    /// (and, unless `prune_history`, from `history/*.log`) following Call+Spawn edges.
    pub fn gc(&self, dry_run: bool, prune_history: bool) -> Result<GcReport, StoreError> {
        let _lock = self.lock_exclusive()?;
        let manifest = self.load_manifest_raw()?;

        let mut roots: BTreeSet<SubgraphHash> = manifest.names.values().copied().collect();
        if !prune_history {
            for hist in manifest.history.values() {
                roots.extend(hist.iter().copied());
            }
        }

        let mut reachable: BTreeSet<SubgraphHash> = BTreeSet::new();
        let mut queue: Vec<SubgraphHash> = roots.iter().copied().collect();
        while let Some(h) = queue.pop() {
            if !reachable.insert(h) {
                continue;
            }
            match self.get(h) {
                Ok(committed) => {
                    for dep in committed.program.call_targets() {
                        if !reachable.contains(&dep) {
                            queue.push(dep);
                        }
                    }
                }
                Err(StoreError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }

        let mut bin_hashes: Vec<SubgraphHash> = Vec::new();
        let mut sexpr_hashes: BTreeSet<SubgraphHash> = BTreeSet::new();
        if self.objects_dir().exists() {
            for entry in std::fs::read_dir(self.objects_dir())? {
                let entry = entry?;
                let fname = entry.file_name();
                let s = fname.to_string_lossy();
                if let Some(stem) = s.strip_suffix(".bin") {
                    if let Ok(h) = SubgraphHash::from_hex(stem) {
                        bin_hashes.push(h);
                    }
                } else if let Some(stem) = s.strip_suffix(".sexpr") {
                    if let Ok(h) = SubgraphHash::from_hex(stem) {
                        sexpr_hashes.insert(h);
                    }
                }
            }
        }

        let scanned = bin_hashes.len();
        let mut removed: Vec<SubgraphHash> = Vec::new();
        let mut bytes_freed: u64 = 0;
        for h in bin_hashes {
            if reachable.contains(&h) {
                continue;
            }
            let bin_path = self.bin_path(h);
            let size = std::fs::metadata(&bin_path).map(|m| m.len()).unwrap_or(0);
            if !dry_run {
                let _ = std::fs::remove_file(&bin_path);
                let _ = std::fs::remove_file(self.sexpr_path(h));
            }
            removed.push(h);
            bytes_freed += size;
        }
        if !dry_run {
            for h in sexpr_hashes {
                if !reachable.contains(&h) {
                    let _ = std::fs::remove_file(self.sexpr_path(h));
                }
            }
            if let Ok(entries) = std::fs::read_dir(self.debug_dir()) {
                for entry in entries.flatten() {
                    let fname = entry.file_name();
                    let s = fname.to_string_lossy();
                    if let Some(stem) = s.strip_suffix(".names.json") {
                        if let Ok(h) = SubgraphHash::from_hex(stem) {
                            if !reachable.contains(&h) {
                                let _ = std::fs::remove_file(entry.path());
                            }
                        }
                    }
                }
            }
        }
        removed.sort();

        Ok(GcReport {
            dry_run,
            scanned,
            reachable: reachable.len(),
            removed,
            bytes_freed,
        })
    }

    /// Re-hashes all `.sexpr` (and `.bin`-only) objects and updates the name pointers
    /// (`manifest.json` in v1, `names/*.ref` in v2) + split `.binaric/history/*.log`.
    pub fn migrate(&self) -> Result<MigrateReport, StoreError> {
        let mut manifest = self.load_manifest_raw()?;
        let from_version = manifest.hash_version;

        let mut programs: BTreeMap<SubgraphHash, Program> = BTreeMap::new();
        if self.objects_dir().exists() {
            for entry in std::fs::read_dir(self.objects_dir())? {
                let entry = entry?;
                let fname = entry.file_name();
                let s = fname.to_string_lossy();
                if let Some(stem) = s.strip_suffix(".sexpr") {
                    if let Ok(old_hash) = SubgraphHash::from_hex(stem) {
                        let sexpr_text = std::fs::read_to_string(entry.path())?;
                        let prog = parse_program(&sexpr_text)?;
                        programs.insert(old_hash, prog);
                    }
                }
            }
            for entry in std::fs::read_dir(self.objects_dir())? {
                let entry = entry?;
                let fname = entry.file_name();
                let s = fname.to_string_lossy();
                if let Some(stem) = s.strip_suffix(".bin") {
                    if let Ok(old_hash) = SubgraphHash::from_hex(stem) {
                        if let std::collections::btree_map::Entry::Vacant(e) =
                            programs.entry(old_hash)
                        {
                            let bin = std::fs::read(entry.path())?;
                            if bin.starts_with(HASH_DOMAIN_TAG) {
                                let prog = decode_canonical_bytes(CURRENT_HASH_VERSION, &bin)
                                    .map_err(|_| StoreError::Tampered(old_hash.to_hex()))?;
                                e.insert(prog);
                            }
                        }
                    }
                }
            }
        }

        // Topological sort by Call edges so callees are migrated before callers.
        let mut remaining: BTreeMap<SubgraphHash, Program> = programs;
        let mut deps_map: BTreeMap<SubgraphHash, BTreeSet<SubgraphHash>> = BTreeMap::new();
        for (&old_hash, prog) in &remaining {
            let mut deps = prog.call_targets();
            deps.remove(&old_hash);
            deps_map.insert(old_hash, deps);
        }

        let mut order: Vec<(SubgraphHash, Program)> = Vec::with_capacity(remaining.len());
        let mut done: BTreeSet<SubgraphHash> = BTreeSet::new();
        while !remaining.is_empty() {
            let ready: Vec<SubgraphHash> = remaining
                .keys()
                .copied()
                .filter(|h| {
                    deps_map[h]
                        .iter()
                        .all(|d| !remaining.contains_key(d) || done.contains(d))
                })
                .collect();
            if ready.is_empty() {
                let stuck = remaining.keys().next().copied().unwrap();
                return Err(StoreError::LinkMismatch {
                    target: stuck.to_hex(),
                    reason: "cycle among stored call targets during migrate".to_string(),
                });
            }
            for h in ready {
                if let Some(p) = remaining.remove(&h) {
                    done.insert(h);
                    order.push((h, p));
                }
            }
        }

        let mut mapping: BTreeMap<SubgraphHash, SubgraphHash> = BTreeMap::new();
        let mut new_hashes: BTreeSet<SubgraphHash> = BTreeSet::new();
        for (old_hash, mut prog) in order {
            for node in prog.nodes.values_mut() {
                if let NodeKind::Call { target, .. } | NodeKind::Spawn { target, .. } =
                    &mut node.kind
                {
                    if let Some(&new_target) = mapping.get(target) {
                        *target = new_target;
                    }
                }
            }
            let committed = canonicalize_and_hash(&prog)?;
            let new_hash = SubgraphHash(committed.hash);
            atomic_write(&self.bin_path(new_hash), &committed.canonical_bytes)?;
            if self.write_sexpr_cache_enabled()? {
                let sexpr_text = print_program(&committed.program);
                atomic_write(&self.sexpr_path(new_hash), sexpr_text.as_bytes())?;
            }
            mapping.insert(old_hash, new_hash);
            new_hashes.insert(new_hash);
        }

        for hash_slot in manifest.names.values_mut() {
            if let Some(&new_h) = mapping.get(hash_slot) {
                *hash_slot = new_h;
            }
        }
        for hist in manifest.history.values_mut() {
            let mut remapped = Vec::with_capacity(hist.len());
            for old_h in hist.iter().copied() {
                let mapped = mapping.get(&old_h).copied().unwrap_or(old_h);
                push_dedup(&mut remapped, mapped);
            }
            *hist = remapped;
        }
        manifest.hash_version = CURRENT_HASH_VERSION;
        self.save_manifest(&manifest)?;

        for old_hash in mapping.keys().copied() {
            if !new_hashes.contains(&old_hash) {
                let _ = std::fs::remove_file(self.bin_path(old_hash));
                let _ = std::fs::remove_file(self.sexpr_path(old_hash));
            }
        }

        Ok(MigrateReport {
            from_version,
            to_version: CURRENT_HASH_VERSION,
            objects_migrated: mapping.len(),
            names_updated: manifest.names.len(),
            mapping,
        })
    }

    pub fn deps_of(&self, hash: SubgraphHash) -> Result<BTreeSet<SubgraphHash>, StoreError> {
        let committed = self.get(hash)?;
        Ok(committed.program.call_targets())
    }

    fn compute_propagated(
        &self,
        caller_name: &str,
        old_target: SubgraphHash,
        new_target: SubgraphHash,
    ) -> Result<CommittedProgram, StoreError> {
        let caller_hash = self.resolve_name(caller_name)?;
        let caller = self.get(caller_hash)?;
        let new_callee = self.get(new_target)?;
        let new_body = new_callee
            .program
            .regions
            .get(&new_callee.program.body)
            .ok_or_else(|| {
                StoreError::PropagationRejected(format!(
                    "new target {} missing root body region",
                    new_target.to_hex()
                ))
            })?;

        let mut updated_prog = caller.program;
        let mut matched = 0usize;

        for node in updated_prog.nodes.values_mut() {
            if let NodeKind::Spawn {
                target,
                arg_types,
                effects,
            } = &mut node.kind
            {
                if *target == old_target {
                    // A task's results go to the host, so only the arguments must match.
                    if arg_types != &new_body.args {
                        return Err(StoreError::PropagationRejected(format!(
                            "signature mismatch replacing spawn target {} with {} in caller '{}': expected ({:?}), got ({:?})",
                            old_target.to_hex(),
                            new_target.to_hex(),
                            caller_name,
                            arg_types,
                            new_body.args
                        )));
                    }
                    *target = new_target;
                    *effects = new_callee.program.declared_effects;
                    matched += 1;
                }
                continue;
            }
            if let NodeKind::Call {
                target,
                arg_types,
                result_types,
                effects,
            } = &mut node.kind
            {
                if *target == old_target {
                    if arg_types != &new_body.args || result_types != &new_body.results {
                        return Err(StoreError::PropagationRejected(format!(
                            "signature mismatch replacing {} with {} in caller '{}': expected ({:?}) -> ({:?}), got ({:?}) -> ({:?})",
                            old_target.to_hex(),
                            new_target.to_hex(),
                            caller_name,
                            arg_types,
                            result_types,
                            new_body.args,
                            new_body.results
                        )));
                    }
                    *target = new_target;
                    *effects = new_callee.program.declared_effects;
                    matched += 1;
                }
            }
        }

        if matched == 0 {
            return Err(StoreError::PropagationRejected(format!(
                "caller '{}' ({}) has no Call nodes targeting {}",
                caller_name,
                caller_hash.to_hex(),
                old_target.to_hex()
            )));
        }

        canonicalize_and_hash(&updated_prog).map_err(|e| match e {
            HashError::Check(CheckError::EffectViolation { declared, derived }) => {
                StoreError::PropagationRejected(format!(
                    "effect violation in caller '{caller_name}': declared {declared:?}, derived {derived:?}"
                ))
            }
            other => StoreError::PropagationRejected(other.to_string()),
        })
    }

    pub fn propagate(
        &self,
        caller_name: &str,
        old_target: SubgraphHash,
        new_target: SubgraphHash,
    ) -> Result<CommittedProgram, StoreError> {
        let new_committed = self.compute_propagated(caller_name, old_target, new_target)?;
        self.put(&new_committed)?;
        self.bind_name(caller_name, SubgraphHash(new_committed.hash))?;
        Ok(new_committed)
    }

    pub fn propagate_many(
        &self,
        pattern: Option<&str>,
        old_target: SubgraphHash,
        new_target: SubgraphHash,
        only_compatible: bool,
    ) -> Result<BulkPropagateReport, StoreError> {
        let manifest = self.load_manifest()?;
        let mut ready: Vec<(String, CommittedProgram)> = Vec::new();
        let mut rejected: Vec<(String, String)> = Vec::new();
        let mut skipped: Vec<String> = Vec::new();

        for (name, caller_hash) in manifest.names {
            if let Some(pat) = pattern {
                if !glob_match(pat, &name) {
                    continue;
                }
            }
            let deps = self.deps_of(caller_hash)?;
            if !deps.contains(&old_target) {
                skipped.push(name);
                continue;
            }
            match self.compute_propagated(&name, old_target, new_target) {
                Ok(new_committed) => ready.push((name, new_committed)),
                Err(err) => {
                    if only_compatible {
                        rejected.push((name, err.to_string()));
                    } else {
                        return Err(err);
                    }
                }
            }
        }

        let mut propagated = Vec::with_capacity(ready.len());
        for (name, new_committed) in ready {
            let new_hash = self.put(&new_committed)?;
            self.bind_name(&name, new_hash)?;
            propagated.push((name, new_hash));
        }

        Ok(BulkPropagateReport {
            old_target,
            new_target,
            propagated,
            rejected,
            skipped,
        })
    }
}

impl SubgraphResolver for Store {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
        self.get(hash)
            .map_err(|e| InterpError::RuntimeError(e.to_string()))
    }
}

impl CallTargetResolver for Store {
    fn resolve_call_target(&self, spec: &str) -> Result<ResolvedCallTarget, String> {
        let hash = self.resolve_name(spec).map_err(|e| e.to_string())?;
        let committed = self.get(hash).map_err(|e| e.to_string())?;
        let body = committed
            .program
            .regions
            .get(&committed.program.body)
            .ok_or_else(|| format!("callee #{} missing root body", hash.to_hex()))?;
        Ok(ResolvedCallTarget {
            hash,
            effects: committed.program.declared_effects,
            arg_types: body.args.clone(),
            result_types: body.results.clone(),
        })
    }
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("object");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{}.{id}", std::process::id()));
    std::fs::write(&tmp_path, bytes)?;
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

pub(crate) fn encode_history_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for &b in name.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02x}"));
        }
    }
    out
}

/// Names Windows opens as devices, with any extension: `con.ref` is the console.
fn is_windows_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).to_ascii_lowercase();
    match stem.as_str() {
        "con" | "prn" | "aux" | "nul" => true,
        s => {
            s.len() == 4
                && (s.starts_with("com") || s.starts_with("lpt"))
                && matches!(s.as_bytes()[3], b'1'..=b'9')
        }
    }
}

/// Validate a set of names before they become `names/<encoded>.ref` / `history/<encoded>.log`
/// files: refuse names whose encoded filename would exceed 255 bytes, and refuse two names
/// whose encodings differ only by ASCII case (which would collide on a case-insensitive
/// filesystem). `encode_history_name` does not fold case, so this is the only collision class
/// to guard against.
fn check_names_encodings<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<(), StoreError> {
    let mut seen: BTreeMap<String, &'a str> = BTreeMap::new();
    for name in names {
        let encoded = encode_history_name(name);
        if encoded.len() + 4 > 255 {
            return Err(StoreError::NameTooLong(name.to_string(), encoded.len()));
        }
        let key = encoded.to_ascii_lowercase();
        if let Some(prev) = seen.insert(key, name) {
            return Err(StoreError::NameCollision(
                prev.to_string(),
                name.to_string(),
            ));
        }
    }
    Ok(())
}

pub(crate) fn decode_history_name(stem: &str) -> Option<String> {
    let raw = stem.as_bytes();
    let mut bytes = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%' {
            if i + 2 >= raw.len() {
                return None;
            }
            let hex = std::str::from_utf8(&raw[i + 1..i + 3]).ok()?;
            let val = u8::from_str_radix(hex, 16).ok()?;
            bytes.push(val);
            i += 3;
        } else {
            bytes.push(raw[i]);
            i += 1;
        }
    }
    String::from_utf8(bytes).ok()
}

fn push_dedup(out: &mut Vec<SubgraphHash>, h: SubgraphHash) {
    if out.last().copied() != Some(h) {
        out.push(h);
    }
}

fn merge_history_vec(
    base: &[SubgraphHash],
    ours: &[SubgraphHash],
    theirs: &[SubgraphHash],
) -> Vec<SubgraphHash> {
    let raw = if ours == theirs {
        ours.to_vec()
    } else if ours == base {
        theirs.to_vec()
    } else if theirs == base {
        ours.to_vec()
    } else {
        let mut combined = Vec::new();
        for &h in base {
            push_dedup(&mut combined, h);
        }
        let o_prefix = base
            .iter()
            .zip(ours.iter())
            .take_while(|(a, b)| a == b)
            .count();
        for &h in &ours[o_prefix..] {
            push_dedup(&mut combined, h);
        }
        let t_prefix = base
            .iter()
            .zip(theirs.iter())
            .take_while(|(a, b)| a == b)
            .count();
        for &h in &theirs[t_prefix..] {
            push_dedup(&mut combined, h);
        }
        return combined;
    };

    let mut deduped = Vec::with_capacity(raw.len());
    for h in raw {
        push_dedup(&mut deduped, h);
    }
    deduped
}

pub fn merge_manifests(base: &Manifest, ours: &Manifest, theirs: &Manifest) -> ManifestMergeResult {
    let mut merged = Manifest::default();
    let mut conflicts = Vec::new();

    let all_names: BTreeSet<&String> = base
        .names
        .keys()
        .chain(ours.names.keys())
        .chain(theirs.names.keys())
        .collect();

    for name in all_names {
        let b = base.names.get(name).copied();
        let o = ours.names.get(name).copied();
        let t = theirs.names.get(name).copied();

        let chosen = if o == t || t == b {
            o
        } else if o == b {
            t
        } else {
            conflicts.push(ManifestConflict {
                name: name.clone(),
                base: b,
                ours: o,
                theirs: t,
            });
            o
        };

        if let Some(hash) = chosen {
            merged.names.insert(name.clone(), hash);
        }
    }

    let all_history_keys: BTreeSet<&String> = base
        .history
        .keys()
        .chain(ours.history.keys())
        .chain(theirs.history.keys())
        .collect();

    for name in all_history_keys {
        let b = base.history.get(name).map(Vec::as_slice).unwrap_or(&[]);
        let o = ours.history.get(name).map(Vec::as_slice).unwrap_or(&[]);
        let t = theirs.history.get(name).map(Vec::as_slice).unwrap_or(&[]);
        let merged_hist = merge_history_vec(b, o, t);
        if !merged_hist.is_empty() {
            merged.history.insert(name.clone(), merged_hist);
        }
    }

    ManifestMergeResult { merged, conflicts }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{EffectMask, Lit, Node, NodeId, PrimOp, Program, ResourceId, SrcPort, Type};

    struct TempStoreDir {
        path: PathBuf,
    }

    impl TempStoreDir {
        fn new(label: &str) -> Self {
            static DIR_SEQ: AtomicU64 = AtomicU64::new(0);
            let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "binaric_store_test_{label}_{}_{seq}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempStoreDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn make_const_add_committed(k: i64) -> CommittedProgram {
        let mut prog = Program::new_with_holes(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
        let body = prog.body;
        prog.nodes.clear();
        let k_id = NodeId(0);
        let add_id = NodeId(1);
        prog.nodes.insert(
            k_id,
            Node {
                id: k_id,
                region: body,
                kind: NodeKind::Const(Lit::I64(k)),
                inputs: vec![],
            },
        );
        prog.nodes.insert(
            add_id,
            Node {
                id: add_id,
                region: body,
                kind: NodeKind::PrimOp(PrimOp::Add),
                inputs: vec![SrcPort::RegionArg(body, 0), SrcPort::NodeOut(k_id, 0)],
            },
        );
        let reg = prog.regions.get_mut(&body).unwrap();
        reg.nodes = vec![k_id, add_id];
        reg.result_srcs = vec![SrcPort::NodeOut(add_id, 0)];
        canonicalize_and_hash(&prog).unwrap()
    }

    #[test]
    fn store_put_get_bind_resolve_and_tamper_detection() {
        let tmp = TempStoreDir::new("basic");
        let store = Store::open(&tmp.path).unwrap();

        let committed = make_const_add_committed(7);
        let hash = store.put(&committed).unwrap();
        assert_eq!(hash, SubgraphHash(committed.hash));

        let loaded = store.get(hash).unwrap();
        assert_eq!(loaded.hash, committed.hash);
        assert_eq!(loaded.canonical_bytes, committed.canonical_bytes);

        // Bind and resolve by name and by hex hash
        store.bind_name("add7", hash).unwrap();
        assert_eq!(store.resolve_name("add7").unwrap(), hash);
        assert_eq!(store.resolve_name(&hash.to_hex()).unwrap(), hash);
        assert!(matches!(
            store.resolve_name("missing"),
            Err(StoreError::NotFound(_))
        ));

        let names = store.list_names().unwrap();
        assert_eq!(names.get("add7").copied(), Some(hash));

        // Tamper .bin -> Tampered
        let bin_path = store.bin_path(hash);
        let mut bin_bytes = std::fs::read(&bin_path).unwrap();
        bin_bytes[0] ^= 0xFF;
        std::fs::write(&bin_path, &bin_bytes).unwrap();
        assert!(matches!(store.get(hash), Err(StoreError::Tampered(_))));

        // Restore .bin, tamper .sexpr -> Tampered (valid sexpr with different constant)
        std::fs::write(&bin_path, &committed.canonical_bytes).unwrap();
        let sexpr_path = store.sexpr_path(hash);
        let sexpr_text = std::fs::read_to_string(&sexpr_path).unwrap();
        let tampered_sexpr = sexpr_text.replace("const i64 7", "const i64 8");
        assert_ne!(sexpr_text, tampered_sexpr);
        std::fs::write(&sexpr_path, tampered_sexpr).unwrap();
        assert!(matches!(store.get(hash), Err(StoreError::Tampered(_))));
    }

    #[test]
    fn merge_manifests_handles_disjoint_identical_and_conflict() {
        let h_a1 = SubgraphHash([0x11; 32]);
        let h_a2 = SubgraphHash([0x12; 32]);
        let h_b1 = SubgraphHash([0x21; 32]);
        let h_b2 = SubgraphHash([0x22; 32]);
        let h_c1 = SubgraphHash([0x31; 32]);
        let h_d1 = SubgraphHash([0x41; 32]);
        let h_d2 = SubgraphHash([0x42; 32]);

        let mut base = Manifest::default();
        base.names.insert("same".into(), h_a1);
        base.names.insert("ours_only".into(), h_b1);
        base.names.insert("conflict".into(), h_d1);
        base.history.insert("same".into(), vec![h_a1]);
        base.history.insert("ours_only".into(), vec![h_b1]);
        base.history.insert("conflict".into(), vec![h_d1]);

        let mut ours = base.clone();
        ours.names.insert("same".into(), h_a2);
        ours.names.insert("ours_only".into(), h_b2);
        ours.names.insert("conflict".into(), h_d2);
        ours.history.insert("same".into(), vec![h_a1, h_a2]);
        ours.history.insert("ours_only".into(), vec![h_b1, h_b2]);
        ours.history.insert("conflict".into(), vec![h_d1, h_d2]);

        let mut theirs = base.clone();
        let h_d3 = SubgraphHash([0x43; 32]);
        // Identical update for "same"
        theirs.names.insert("same".into(), h_a2);
        theirs.history.insert("same".into(), vec![h_a1, h_a2]);
        // Disjoint addition "theirs_only"
        theirs.names.insert("theirs_only".into(), h_c1);
        theirs.history.insert("theirs_only".into(), vec![h_c1]);
        // Divergent conflict on "conflict"
        theirs.names.insert("conflict".into(), h_d3);
        theirs.history.insert("conflict".into(), vec![h_d1, h_d3]);

        let res = merge_manifests(&base, &ours, &theirs);
        assert_eq!(res.merged.names.get("same").copied(), Some(h_a2));
        assert_eq!(res.merged.names.get("ours_only").copied(), Some(h_b2));
        assert_eq!(res.merged.names.get("theirs_only").copied(), Some(h_c1));
        assert_eq!(res.merged.names.get("conflict").copied(), Some(h_d2));

        assert_eq!(res.conflicts.len(), 1);
        assert_eq!(
            res.conflicts[0],
            ManifestConflict {
                name: "conflict".into(),
                base: Some(h_d1),
                ours: Some(h_d2),
                theirs: Some(h_d3),
            }
        );

        assert_eq!(res.merged.history.get("same"), Some(&vec![h_a1, h_a2]));
        assert_eq!(res.merged.history.get("ours_only"), Some(&vec![h_b1, h_b2]));
        assert_eq!(res.merged.history.get("theirs_only"), Some(&vec![h_c1]));
        assert_eq!(
            res.merged.history.get("conflict"),
            Some(&vec![h_d1, h_d2, h_d3])
        );
    }

    fn make_caller_committed(
        declared_effects: EffectMask,
        target: SubgraphHash,
        arg_types: Vec<Type>,
        result_types: Vec<Type>,
        call_effects: EffectMask,
    ) -> CommittedProgram {
        let mut prog =
            Program::new_with_holes(declared_effects, arg_types.clone(), result_types.clone());
        let body = prog.body;
        prog.nodes.clear();
        let cid = NodeId(0);
        let inputs = (0..arg_types.len())
            .map(|i| SrcPort::RegionArg(body, i as u16))
            .collect();
        prog.nodes.insert(
            cid,
            Node {
                id: cid,
                region: body,
                kind: NodeKind::Call {
                    target,
                    arg_types,
                    result_types: result_types.clone(),
                    effects: call_effects,
                },
                inputs,
            },
        );
        let reg = prog.regions.get_mut(&body).unwrap();
        reg.nodes = vec![cid];
        reg.result_srcs = (0..result_types.len())
            .map(|i| SrcPort::NodeOut(cid, i as u16))
            .collect();
        canonicalize_and_hash(&prog).unwrap()
    }

    #[test]
    fn store_put_link_verification_deps_and_propagate() {
        let tmp = TempStoreDir::new("propagate");
        let store = Store::open(&tmp.path).unwrap();

        let v1 = make_const_add_committed(1);
        let v1_hash = SubgraphHash(v1.hash);
        let v2 = make_const_add_committed(2);
        let v2_hash = SubgraphHash(v2.hash);

        // Missing callee rejected on put
        let caller_missing = make_caller_committed(
            EffectMask::PURE,
            v1_hash,
            vec![Type::I64],
            vec![Type::I64],
            EffectMask::PURE,
        );
        assert!(matches!(
            store.put(&caller_missing),
            Err(StoreError::NotFound(_))
        ));

        store.put(&v1).unwrap();
        store.put(&v2).unwrap();

        // Link mismatch rejected on put (wrong effects)
        let bad_caller = make_caller_committed(
            EffectMask::IO,
            v1_hash,
            vec![Type::I64],
            vec![Type::I64],
            EffectMask::IO,
        );
        assert!(matches!(
            store.put(&bad_caller),
            Err(StoreError::LinkMismatch { .. })
        ));

        // Valid caller put, bind, deps_of
        let caller_hash = store.put(&caller_missing).unwrap();
        store.bind_name("caller", caller_hash).unwrap();
        let deps = store.deps_of(caller_hash).unwrap();
        assert_eq!(deps, BTreeSet::from([v1_hash]));

        // Propagate v1 -> v2 succeeds and updates manifest binding + history
        let updated = store.propagate("caller", v1_hash, v2_hash).unwrap();
        let updated_hash = SubgraphHash(updated.hash);
        assert_ne!(updated_hash, caller_hash);
        assert_eq!(store.resolve_name("caller").unwrap(), updated_hash);
        assert_eq!(
            store.deps_of(updated_hash).unwrap(),
            BTreeSet::from([v2_hash])
        );
        let manifest = store.load_manifest().unwrap();
        assert_eq!(
            manifest.history.get("caller"),
            Some(&vec![caller_hash, updated_hash])
        );

        // Propagating non-existent target rejected
        assert!(matches!(
            store.propagate("caller", v1_hash, v2_hash),
            Err(StoreError::PropagationRejected(_))
        ));

        // Incompatible signature rejected on propagate
        let mut diff_sig_prog = Program::new_with_holes(
            EffectMask::PURE,
            vec![Type::I64, Type::I64],
            vec![Type::I64],
        );
        let db = diff_sig_prog.body;
        diff_sig_prog.nodes.clear();
        let add_id = NodeId(0);
        diff_sig_prog.nodes.insert(
            add_id,
            Node {
                id: add_id,
                region: db,
                kind: NodeKind::PrimOp(PrimOp::Add),
                inputs: vec![SrcPort::RegionArg(db, 0), SrcPort::RegionArg(db, 1)],
            },
        );
        let dreg = diff_sig_prog.regions.get_mut(&db).unwrap();
        dreg.nodes = vec![add_id];
        dreg.result_srcs = vec![SrcPort::NodeOut(add_id, 0)];
        let diff_sig_committed = canonicalize_and_hash(&diff_sig_prog).unwrap();
        let diff_sig_hash = store.put(&diff_sig_committed).unwrap();

        assert!(matches!(
            store.propagate("caller", v2_hash, diff_sig_hash),
            Err(StoreError::PropagationRejected(_))
        ));

        // Effect escalation rejected on propagate
        let mut eff_prog =
            Program::new_with_holes(EffectMask::KV, vec![Type::I64], vec![Type::I64]);
        let eb = eff_prog.body;
        eff_prog.nodes.clear();
        let ek = NodeId(0);
        eff_prog.nodes.insert(
            ek,
            Node {
                id: ek,
                region: eb,
                kind: NodeKind::Const(Lit::I64(5)),
                inputs: vec![],
            },
        );
        let ereg = eff_prog.regions.get_mut(&eb).unwrap();
        ereg.nodes = vec![ek];
        ereg.result_srcs = vec![SrcPort::NodeOut(ek, 0)];
        let eff_committed = canonicalize_and_hash(&eff_prog).unwrap();
        let eff_hash = store.put(&eff_committed).unwrap();

        assert!(matches!(
            store.propagate("caller", v2_hash, eff_hash),
            Err(StoreError::PropagationRejected(_))
        ));
    }

    #[test]
    fn store_prefix_resolve_describe_and_propagate_many() {
        let dir = TempStoreDir::new("store_bulk");
        let store = Store::open(&dir.path).unwrap();

        let mk_helper = |add_val: i64, with_io: bool| {
            let src = if with_io {
                format!(
                    r#"(program [io] ((%x i64) (%out (cap stdout))) -> (i64 (cap stdout))
  (%k (const i64 {add_val}))
  (%s (prim add %x %k))
  (%m (const str "dbg"))
  (%o (bedrock stdout_write %out %m))
  (results %s %o))"#
                )
            } else {
                format!(
                    r#"(program [] ((%x i64) (%out (cap stdout))) -> (i64 (cap stdout))
  (%k (const i64 {add_val}))
  (%s (prim add %x %k))
  (results %s %out))"#
                )
            };
            let c = canonicalize_and_hash(&parse_program(&src).unwrap()).unwrap();
            let h = store.put(&c).unwrap();
            (h, c)
        };

        let (v1_h, _) = mk_helper(1, false);
        let (v2_h, _) = mk_helper(7, false);
        let (v3_h, _) = mk_helper(7, true);
        store.bind_name("helper_v1", v1_h).unwrap();
        store.bind_name("helper_v2", v2_h).unwrap();
        store.bind_name("helper_v3", v3_h).unwrap();

        // Prefix resolution (>= 8 chars succeeds, < 8 chars fails)
        let pref8 = &v1_h.to_hex()[..8];
        assert_eq!(store.resolve_name(pref8).unwrap(), v1_h);
        assert!(matches!(
            store.resolve_name(&v1_h.to_hex()[..7]),
            Err(StoreError::NotFound(_))
        ));

        let mk_caller = |name: &str, is_io: bool, bias: i64| {
            let eff = if is_io { "[io]" } else { "[]" };
            let src = if is_io {
                format!(
                    r#"(program {eff} ((%x i64) (%out (cap stdout))) -> (i64 (cap stdout))
  ((%s %o1) (call #{} [] (i64 (cap stdout)) -> (i64 (cap stdout)) %x %out))
  (%b (const i64 {bias}))
  (%r (prim add %s %b))
  (%m (const str "{name}"))
  (%o2 (bedrock stdout_write %o1 %m))
  (results %r %o2))"#,
                    v1_h.to_hex()
                )
            } else {
                format!(
                    r#"(program {eff} ((%x i64) (%out (cap stdout))) -> (i64 (cap stdout))
  ((%s %o1) (call #{} [] (i64 (cap stdout)) -> (i64 (cap stdout)) %x %out))
  (%b (const i64 {bias}))
  (%r (prim add %s %b))
  (results %r %o1))"#,
                    v1_h.to_hex()
                )
            };
            let c = canonicalize_and_hash(&parse_program(&src).unwrap()).unwrap();
            let h = store.put(&c).unwrap();
            store.bind_name(name, h).unwrap();
        };
        mk_caller("h_pure_1", false, 1);
        mk_caller("h_pure_2", false, 2);
        mk_caller("h_io_1", true, 3);
        mk_caller("other_fn", true, 4);

        // Pattern wildcard propagate v1 -> v2 across h_* only
        let rep1 = store
            .propagate_many(Some("h_*"), v1_h, v2_h, false)
            .unwrap();
        assert_eq!(rep1.propagated.len(), 3);
        assert!(rep1.rejected.is_empty());
        assert_eq!(
            store
                .deps_of(store.resolve_name("other_fn").unwrap())
                .unwrap(),
            [v1_h].into()
        );

        // Strict propagate_many v2 -> v3 fails atomically (h_io_1 remains on v2!)
        assert!(matches!(
            store.propagate_many(None, v2_h, v3_h, false),
            Err(StoreError::PropagationRejected(_))
        ));
        assert_eq!(
            store
                .deps_of(store.resolve_name("h_io_1").unwrap())
                .unwrap(),
            [v2_h].into()
        );

        // Selective compatible propagate_many v2 -> v3 updates h_io_1 and rejects h_pure_1 & h_pure_2
        let rep2 = store.propagate_many(None, v2_h, v3_h, true).unwrap();
        assert_eq!(rep2.propagated.len(), 1);
        assert_eq!(rep2.propagated[0].0, "h_io_1");
        assert_eq!(rep2.rejected.len(), 2);
        assert_eq!(
            store
                .deps_of(store.resolve_name("h_io_1").unwrap())
                .unwrap(),
            [v3_h].into()
        );
        assert_eq!(
            store
                .deps_of(store.resolve_name("h_pure_1").unwrap())
                .unwrap(),
            [v2_h].into()
        );

        // describe_manifest resolves dep names
        let desc = store.describe_manifest().unwrap();
        let h_io_row = desc.iter().find(|r| r.0 == "h_io_1").unwrap();
        assert_eq!(h_io_row.2, EffectMask::IO);
        assert_eq!(h_io_row.3, vec!["helper_v3".to_string()]);
    }

    fn make_const_leaf_committed(k: i64) -> CommittedProgram {
        let mut prog = Program::new_with_holes(EffectMask::PURE, vec![], vec![Type::I64]);
        let body = prog.body;
        prog.nodes.clear();
        let k_id = NodeId(0);
        prog.nodes.insert(
            k_id,
            Node {
                id: k_id,
                region: body,
                kind: NodeKind::Const(Lit::I64(k)),
                inputs: vec![],
            },
        );
        let reg = prog.regions.get_mut(&body).unwrap();
        reg.nodes = vec![k_id];
        reg.result_srcs = vec![SrcPort::NodeOut(k_id, 0)];
        canonicalize_and_hash(&prog).unwrap()
    }

    fn make_spawn_caller_committed(target: SubgraphHash) -> CommittedProgram {
        let mut prog = Program::new_with_holes(
            EffectMask::SCHED,
            vec![Type::Cap(ResourceId::Sched)],
            vec![
                Type::Cap(ResourceId::Sched),
                crate::ir::spawn_result_sum(&[]),
            ],
        );
        let body = prog.body;
        prog.nodes.clear();
        let sid = NodeId(0);
        prog.nodes.insert(
            sid,
            Node {
                id: sid,
                region: body,
                kind: NodeKind::Spawn {
                    target,
                    arg_types: vec![],
                    effects: EffectMask::PURE,
                },
                inputs: vec![SrcPort::RegionArg(body, 0)],
            },
        );
        let reg = prog.regions.get_mut(&body).unwrap();
        reg.nodes = vec![sid];
        reg.result_srcs = vec![SrcPort::NodeOut(sid, 0), SrcPort::NodeOut(sid, 1)];
        canonicalize_and_hash(&prog).unwrap()
    }

    #[test]
    fn store_layout_v2_upgrade_roundtrip_and_mixed_refusal() {
        let tmp = TempStoreDir::new("v2_roundtrip");
        let store = Store::open(&tmp.path).unwrap();

        // v1 by default: bind writes manifest.json, no format.json.
        let c1 = make_const_add_committed(1);
        let h1 = store.put(&c1).unwrap();
        store.bind_name("alpha", h1).unwrap();
        store.bind_name("pkg/beta", h1).unwrap();
        assert!(store.manifest_path().exists());
        assert!(!store.format_path().exists());

        // Upgrade to v2: manifest.json gone, format.json + names/*.ref present.
        store.upgrade_layout().unwrap();
        assert!(!store.manifest_path().exists());
        assert!(store.format_path().exists());

        let manifest = store.load_manifest().unwrap();
        assert_eq!(manifest.names.get("alpha").copied(), Some(h1));
        assert_eq!(manifest.names.get("pkg/beta").copied(), Some(h1));
        // Namespaced name encodes '/' so it is not a path separator.
        assert!(store.names_dir().join("pkg%2fbeta.ref").exists());

        // Idempotent re-upgrade.
        store.upgrade_layout().unwrap();

        // Further writes stay in v2.
        let c2 = make_const_add_committed(2);
        let h2 = store.put(&c2).unwrap();
        store.bind_name("gamma", h2).unwrap();
        assert!(store.format_path().exists());
        assert!(!store.manifest_path().exists());
        assert_eq!(store.resolve_name("gamma").unwrap(), h2);

        // Mixed layout refused, then upgrade finishes the interrupted conversion.
        let tmp2 = TempStoreDir::new("v2_mixed");
        let s2 = Store::open(&tmp2.path).unwrap();
        let c3 = make_const_add_committed(3);
        let h3 = s2.put(&c3).unwrap();
        s2.bind_name("x", h3).unwrap();
        std::fs::write(s2.format_path(), br#"{"store_layout":2,"hash_version":3}"#).unwrap();
        assert!(matches!(s2.load_manifest(), Err(StoreError::MixedLayout)));
        s2.upgrade_layout().unwrap();
        assert!(!s2.manifest_path().exists());
        assert_eq!(s2.resolve_name("x").unwrap(), h3);
    }

    #[test]
    fn store_v2_ref_strict_format_and_bin_only_clone() {
        let tmp = TempStoreDir::new("v2_ref_strict");
        let store = Store::open(&tmp.path).unwrap();
        store.init_v2().unwrap();

        let c = make_const_add_committed(7);
        let h = store.put(&c).unwrap();
        store.bind_name("add7", h).unwrap();

        // .ref is exactly 65 bytes: 64 lowercase hex + '\n'.
        let ref_path = store.names_dir().join("add7.ref");
        let bytes = std::fs::read(&ref_path).unwrap();
        let hex = h.to_hex();
        assert_eq!(bytes.len(), 65);
        assert_eq!(&bytes[..64], hex.as_bytes());
        assert_eq!(bytes[64], b'\n');

        // Clone scenario: delete .sexpr sidecars; get() still loads from .bin.
        for entry in std::fs::read_dir(store.objects_dir()).unwrap() {
            let p = entry.unwrap().path();
            if p.extension().and_then(|e| e.to_str()) == Some("sexpr") {
                std::fs::remove_file(p).unwrap();
            }
        }
        assert_eq!(store.resolve_name("add7").unwrap(), h);
        assert_eq!(store.get(h).unwrap().hash, c.hash);

        // Non-65-byte .ref is a load error.
        std::fs::write(&ref_path, b"short\n").unwrap();
        assert!(matches!(
            store.load_manifest(),
            Err(StoreError::Tampered(_))
        ));

        // Uppercase hex is rejected (strict lowercase format).
        std::fs::write(&ref_path, format!("{}\n", hex.to_ascii_uppercase())).unwrap();
        assert!(matches!(
            store.load_manifest(),
            Err(StoreError::Tampered(_))
        ));
    }

    #[test]
    fn store_v2_write_sexpr_cache_flag() {
        let tmp = TempStoreDir::new("v2_no_sexpr");
        let store = Store::open(&tmp.path).unwrap();
        store.init_v2().unwrap();

        // Default: sidecars are written.
        let c1 = make_const_add_committed(1);
        let h1 = store.put(&c1).unwrap();
        assert!(store.sexpr_path(h1).exists());

        // Toggle off: put writes .bin only, get() still loads from .bin.
        store.set_write_sexpr_cache(false).unwrap();
        let c2 = make_const_add_committed(2);
        let h2 = store.put(&c2).unwrap();
        assert!(store.bin_path(h2).exists());
        assert!(!store.sexpr_path(h2).exists());
        assert_eq!(store.get(h2).unwrap().hash, c2.hash);

        // format.json records the flag; a re-open preserves it.
        let fmt_bytes = std::fs::read(store.format_path()).unwrap();
        let fmt: StoreFormat = serde_json::from_slice(&fmt_bytes).unwrap();
        assert!(!fmt.write_sexpr_cache);

        let reopened = Store::open(&tmp.path).unwrap();
        assert!(!reopened.write_sexpr_cache_enabled().unwrap());
        let c3 = make_const_add_committed(3);
        let h3 = reopened.put(&c3).unwrap();
        assert!(!reopened.sexpr_path(h3).exists());

        // Toggle back on.
        reopened.set_write_sexpr_cache(true).unwrap();
        let c4 = make_const_add_committed(4);
        let h4 = reopened.put(&c4).unwrap();
        assert!(reopened.sexpr_path(h4).exists());
    }

    #[test]
    fn store_v2_case_collision_and_name_length() {
        let tmp = TempStoreDir::new("v2_collision");
        let store = Store::open(&tmp.path).unwrap();
        store.init_v2().unwrap();

        let c1 = make_const_add_committed(1);
        let h1 = store.put(&c1).unwrap();
        store.bind_name("Foo", h1).unwrap();

        let c2 = make_const_add_committed(2);
        let h2 = store.put(&c2).unwrap();
        assert!(matches!(
            store.bind_name("foo", h2),
            Err(StoreError::NameCollision(a, b)) if a == "Foo" && b == "foo"
        ));

        // 252 ASCII chars -> 252 + 4 (".ref") = 256 > 255.
        let long_name = "a".repeat(252);
        assert!(matches!(
            store.bind_name(&long_name, h2),
            Err(StoreError::NameTooLong(name, 252)) if name == long_name
        ));
    }

    #[test]
    fn store_gc_keeps_call_spawn_and_prunes_orphans() {
        let tmp = TempStoreDir::new("gc");
        let store = Store::open(&tmp.path).unwrap();

        let leaf = make_const_add_committed(5);
        let leaf_h = store.put(&leaf).unwrap();
        let worker = make_const_leaf_committed(9);
        let worker_h = store.put(&worker).unwrap();
        let caller = make_caller_committed(
            EffectMask::PURE,
            leaf_h,
            vec![Type::I64],
            vec![Type::I64],
            EffectMask::PURE,
        );
        let caller_h = store.put(&caller).unwrap();
        store.bind_name("caller", caller_h).unwrap();
        let spawner = make_spawn_caller_committed(worker_h);
        let spawner_h = store.put(&spawner).unwrap();
        store.bind_name("spawner", spawner_h).unwrap();
        let orphan = make_const_add_committed(77);
        let orphan_h = store.put(&orphan).unwrap();

        // Dry run removes nothing on disk.
        let report = store.gc(true, false).unwrap();
        assert!(report.dry_run);
        assert_eq!(report.removed, vec![orphan_h]);
        assert!(store.bin_path(orphan_h).exists());

        // Real gc prunes the orphan and keeps Call + Spawn closures.
        let report = store.gc(false, false).unwrap();
        assert_eq!(report.removed, vec![orphan_h]);
        assert!(!store.bin_path(orphan_h).exists());
        assert!(store.bin_path(caller_h).exists());
        assert!(store.bin_path(leaf_h).exists());
        assert!(store.bin_path(spawner_h).exists());
        assert!(store.bin_path(worker_h).exists());
    }

    #[test]
    fn store_gc_history_closures_and_prune_history() {
        let tmp = TempStoreDir::new("gc_history");
        let store = Store::open(&tmp.path).unwrap();

        let c1 = make_const_add_committed(1);
        let h1 = store.put(&c1).unwrap();
        let c2 = make_const_add_committed(2);
        let h2 = store.put(&c2).unwrap();

        store.bind_name("f", h1).unwrap();
        store.bind_name("f", h2).unwrap(); // history [h1, h2], name -> h2

        // Default: history keeps the superseded h1 alive.
        let report = store.gc(false, false).unwrap();
        assert!(report.removed.is_empty());

        // --prune-history drops the history-only object h1.
        let report = store.gc(false, true).unwrap();
        assert_eq!(report.removed, vec![h1]);
        assert!(store.bin_path(h2).exists());
        assert!(!store.bin_path(h1).exists());
    }

    #[test]
    fn store_unbind_name_releases_objects_for_gc() {
        let tmp = TempStoreDir::new("unbind");
        let store = Store::open(&tmp.path).unwrap();

        let probe = make_const_add_committed(101);
        let probe_h = store.put(&probe).unwrap();
        store.bind_name("probe", probe_h).unwrap();

        let keep = make_const_add_committed(202);
        let keep_h = store.put(&keep).unwrap();
        store.bind_name("keep", keep_h).unwrap();

        // Unbinding drops the name and its history entry so gc can reclaim the object.
        store.unbind_name("probe").unwrap();
        assert!(matches!(
            store.resolve_name("probe"),
            Err(StoreError::NotFound(_))
        ));
        assert!(!store.list_names().unwrap().contains_key("probe"));

        let report = store.gc(false, false).unwrap();
        assert_eq!(report.removed, vec![probe_h]);
        assert!(!store.bin_path(probe_h).exists());
        assert!(store.bin_path(keep_h).exists());

        // Unbinding a name that is not bound is a NotFound error.
        assert!(matches!(
            store.unbind_name("probe"),
            Err(StoreError::NotFound(_))
        ));
    }

    #[test]
    fn mixed_layout_manifest_and_names_dir_rejected_and_recoverable() {
        let tmp = TempStoreDir::new("mixed_manifest_names");
        let store = Store::open(&tmp.path).unwrap();
        let c = make_const_add_committed(11);
        let h = store.put(&c).unwrap();
        store.bind_name("fn_a", h).unwrap();

        // Simulate an interrupted upgrade that created names/ before format.json.
        std::fs::create_dir_all(store.names_dir()).unwrap();
        std::fs::write(
            store.names_dir().join("fn_a.ref"),
            format!("{}\n", h.to_hex()),
        )
        .unwrap();

        assert!(matches!(
            store.load_manifest(),
            Err(StoreError::MixedLayout)
        ));
        assert!(matches!(store.get(h), Err(StoreError::MixedLayout)));
        assert!(matches!(store.put(&c), Err(StoreError::MixedLayout)));

        // upgrade_layout completes cleanly and removes manifest.json.
        store.upgrade_layout().unwrap();
        assert!(!store.manifest_path().exists());
        assert!(store.format_path().exists());
        assert_eq!(store.resolve_name("fn_a").unwrap(), h);
    }

    #[test]
    fn orphaned_names_dir_without_format_rejected() {
        let tmp = TempStoreDir::new("orphaned_names");
        let store = Store::open(&tmp.path).unwrap();
        let c = make_const_add_committed(12);
        let h = store.put(&c).unwrap();

        std::fs::create_dir_all(store.names_dir()).unwrap();
        std::fs::write(
            store.names_dir().join("fn_b.ref"),
            format!("{}\n", h.to_hex()),
        )
        .unwrap();

        assert!(matches!(
            store.load_manifest(),
            Err(StoreError::MixedLayout)
        ));
        assert!(matches!(store.get(h), Err(StoreError::MixedLayout)));
        assert!(matches!(store.put(&c), Err(StoreError::MixedLayout)));
        assert!(matches!(store.init_v2(), Err(StoreError::MixedLayout)));
    }
}
