// Copyright (c) 2026 Creative Artistic Technology Camp

//! Semantic diff between two Binaric snapshots.
//!
//! A [`Snapshot`] is a resolved `name -> hash` map plus the transitive call-closure of
//! committed objects reachable from those names. Snapshots can be built from a [`Store`],
//! a signed bundle, a `.binaric/` directory, or two Git refs read straight from
//! `git ls-tree` / `git show` with zero working-tree checkout.
//!
//! The diff reports four things a text VCS cannot see for binary objects:
//!   1. name changes (added / removed / modified / renamed / aliased),
//!   2. the effect + capability delta (declared vs. derived transitive masks),
//!   3. ABI signature changes (`args`, `results`, `declared_effects`, `entry_caps`), and
//!   4. caller blast radius (unpropagated vs. annotation-mismatched call sites).
//!
//! No new crate dependencies: the readable `.sexpr` diff is an in-tree LCS.

use crate::bundle::{derive_root_imports_from_map, Bundle};
use crate::hash::{decode_and_verify_canonical, CommittedProgram, HASH_FORMAT_VERSION};
use crate::ir::{EffectMask, NodeKind, SubgraphHash, Type};
use crate::sexpr::print_program;
use crate::store::{decode_history_name, encode_history_name, Manifest, Store};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::process::Command;

/// A resolved, decodable snapshot of a Binaric store at some point in time.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub names: BTreeMap<String, SubgraphHash>,
    pub objects: BTreeMap<SubgraphHash, CommittedProgram>,
    pub label: String,
}

/// Loads the transitive call-closure reachable from `names` out of `store`.
fn load_closure(
    store: &Store,
    names: BTreeMap<String, SubgraphHash>,
) -> Result<BTreeMap<SubgraphHash, CommittedProgram>, String> {
    let mut objects = BTreeMap::new();
    let mut queue: VecDeque<SubgraphHash> = names.values().copied().collect();
    let mut visited = BTreeSet::new();
    while let Some(hash) = queue.pop_front() {
        if !visited.insert(hash) {
            continue;
        }
        let committed = store.get(hash).map_err(|e| e.to_string())?;
        for dep in committed.program.call_targets() {
            queue.push_back(dep);
        }
        objects.insert(hash, committed);
    }
    Ok(objects)
}

/// Builds a snapshot from an opened [`Store`].
pub fn snapshot_from_store(store: &Store, label: impl Into<String>) -> Result<Snapshot, String> {
    let names = store.list_names().map_err(|e| e.to_string())?;
    let objects = load_closure(store, names.clone())?;
    Ok(Snapshot {
        names,
        objects,
        label: label.into(),
    })
}

/// Builds a single-subgraph snapshot (used by `binaric diff --store <dir> <old> <new>`).
pub fn snapshot_from_hash(
    store: &Store,
    name: &str,
    hash: SubgraphHash,
) -> Result<Snapshot, String> {
    let mut names = BTreeMap::new();
    names.insert(name.to_string(), hash);
    let objects = load_closure(store, names.clone())?;
    Ok(Snapshot {
        names,
        objects,
        label: name.to_string(),
    })
}

/// Builds a snapshot from a `.bnr` bundle file on disk.
pub fn snapshot_from_bundle(path: &Path, label: impl Into<String>) -> Result<Snapshot, String> {
    let bytes = std::fs::read(path)
        .map_err(|e| format!("failed to read bundle '{}': {e}", path.display()))?;
    let bundle = Bundle::from_bytes(&bytes).map_err(|e| e.to_string())?;
    let mut names = BTreeMap::new();
    for root in &bundle.roots {
        names.entry(root.name.clone()).or_insert(root.hash);
    }
    for entry in &bundle.names {
        names.entry(entry.name.clone()).or_insert(entry.hash);
    }
    Ok(Snapshot {
        names,
        objects: bundle.objects.clone(),
        label: label.into(),
    })
}

/// Runs `git` in `repo`, returning stdout as lossy UTF-8 text.
fn git_text(repo: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run git: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Reads a blob at `rev:path` as raw bytes (binary-safe).
fn git_blob(repo: &Path, rev: &str, path: &str) -> Result<Vec<u8>, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["show", &format!("{rev}:{path}")])
        .output()
        .map_err(|e| format!("failed to run git show: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git show {rev}:{path} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(out.stdout)
}

/// Reads a blob at `rev:path` if that path exists in `rev`'s tree, or `Ok(None)` if absent.
fn git_blob_opt(repo: &Path, rev: &str, path: &str) -> Result<Option<Vec<u8>>, String> {
    let spec = format!("{rev}:{path}");
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["cat-file", "-e", &spec])
        .output()
        .map_err(|e| format!("failed to run git cat-file: {e}"))?;
    if !out.status.success() {
        return Ok(None);
    }
    git_blob(repo, rev, path).map(Some)
}

#[derive(Deserialize)]
struct GitStoreFormat {
    store_layout: u32,
    hash_version: u32,
}

/// Reads `names/*.ref` (or falls back to v1 `manifest.json`) and the reachable object closure
/// for `rev`, straight from Git's object database. `store_prefix` is the store's path inside
/// the repo (e.g. `.binaric`, or `examples/dogfood/.binaric` for a subdirectory store).
pub fn snapshot_from_git_ref(
    repo: &Path,
    rev: &str,
    store_prefix: &str,
) -> Result<Snapshot, String> {
    if rev.is_empty() || rev.starts_with('-') {
        return Err(format!("invalid git ref '{rev}'"));
    }
    // Paths inside Git's tree always use `/`.
    let store_prefix = if cfg!(windows) {
        store_prefix.replace('\\', "/")
    } else {
        store_prefix.to_string()
    };
    let store_prefix = store_prefix.trim_end_matches('/');
    if store_prefix.is_empty() || store_prefix.starts_with('-') {
        return Err(format!("invalid git store path '{store_prefix}'"));
    }

    // Fail loudly if `rev` is not a valid commit/tree in `repo`.
    git_text(repo, &["rev-parse", "--verify", &format!("{rev}^{{tree}}")])?;

    let mut names: BTreeMap<String, SubgraphHash> = BTreeMap::new();
    let names_dir = format!("{store_prefix}/names/");

    let format_bytes = git_blob_opt(repo, rev, &format!("{store_prefix}/format.json"))?;
    let manifest_bytes = git_blob_opt(repo, rev, &format!("{store_prefix}/manifest.json"))?;
    let names_listing = git_text(
        repo,
        &["ls-tree", "-r", "--name-only", rev, "--", &names_dir],
    )?;
    let has_names = names_listing.lines().any(|l| l.trim().ends_with(".ref"));

    if manifest_bytes.is_some() && (format_bytes.is_some() || has_names) {
        return Err(format!(
            "mixed store layout at '{rev}' in '{store_prefix}' (both manifest.json and v2 files present)"
        ));
    }
    if has_names && format_bytes.is_none() && manifest_bytes.is_none() {
        return Err(format!(
            "incomplete v2 store layout at '{rev}' in '{store_prefix}' (names/*.ref without format.json)"
        ));
    }

    if let Some(fmt_bytes) = format_bytes {
        let fmt: GitStoreFormat = serde_json::from_slice(&fmt_bytes)
            .map_err(|e| format!("failed to parse format.json at '{rev}': {e}"))?;
        if fmt.store_layout != 2 {
            return Err(format!(
                "unsupported store_layout {} at '{rev}' (expected 2)",
                fmt.store_layout
            ));
        }
        if fmt.hash_version != HASH_FORMAT_VERSION {
            return Err(format!(
                "unsupported store hash_version {} at '{rev}' (expected {HASH_FORMAT_VERSION})",
                fmt.hash_version
            ));
        }

        // Layout v2: one names/<encoded>.ref per name.
        for line in names_listing.lines() {
            let line = line.trim();
            let Some(rel) = line.strip_prefix(&names_dir) else {
                continue;
            };
            let Some(filename) = rel.strip_suffix(".ref") else {
                continue;
            };
            let Some(name) = decode_history_name(filename) else {
                return Err(format!("invalid name filename in git tree: '{line}'"));
            };
            if encode_history_name(&name) != filename {
                return Err(format!("non-canonical name filename in git tree: '{line}'"));
            }
            let bytes = git_blob(repo, rev, line)?;
            if bytes.len() != 65
                || bytes[64] != b'\n'
                || !bytes[..64]
                    .iter()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err(format!("invalid .ref content at '{rev}:{line}'"));
            }
            let hex = std::str::from_utf8(&bytes[..64])
                .map_err(|_| format!("invalid .ref hash at '{rev}:{line}'"))?;
            let hash = SubgraphHash::from_hex(hex).map_err(|e| e.to_string())?;
            if names.insert(name.clone(), hash).is_some() {
                return Err(format!("duplicate name '{name}' at '{rev}'"));
            }
        }
    } else if let Some(mf_bytes) = manifest_bytes {
        // Layout v1 fallback.
        let text = String::from_utf8(mf_bytes)
            .map_err(|_| format!("manifest.json at '{rev}' is not UTF-8"))?;
        let manifest: Manifest = serde_json::from_str(&text)
            .map_err(|e| format!("failed to parse manifest.json at '{rev}': {e}"))?;
        if manifest.hash_version != HASH_FORMAT_VERSION {
            return Err(format!(
                "unsupported store hash_version {} in manifest.json at '{rev}' (expected {HASH_FORMAT_VERSION})",
                manifest.hash_version
            ));
        }
        names = manifest.names;
    }

    // Transitive object closure, decoded and hash-verified straight from git blobs.
    let mut objects = BTreeMap::new();
    let mut queue: VecDeque<SubgraphHash> = names.values().copied().collect();
    let mut visited = BTreeSet::new();
    while let Some(hash) = queue.pop_front() {
        if !visited.insert(hash) {
            continue;
        }
        let path = format!("{store_prefix}/objects/{}.bin", hash.to_hex());
        let bytes = git_blob(repo, rev, &path)?;
        if *blake3::hash(&bytes).as_bytes() != hash.0 {
            return Err(format!(
                "tampered object at '{rev}:{path}': blake3 digest mismatch"
            ));
        }
        let committed = decode_and_verify_canonical(HASH_FORMAT_VERSION, &bytes)
            .map_err(|e| format!("failed to decode '{rev}:{path}': {e}"))?;
        if committed.hash != hash.0 {
            return Err(format!(
                "tampered object at '{rev}:{path}': canonical hash mismatch"
            ));
        }
        for dep in committed.program.call_targets() {
            queue.push_back(dep);
        }
        objects.insert(hash, committed);
    }

    Ok(Snapshot {
        names,
        objects,
        label: rev.to_string(),
    })
}

// ============================================================================
// Report types
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffFormat {
    Text,
    Markdown,
    Json,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameChange {
    pub kind: NameChangeKind,
    pub name: String,
    pub old_name: Option<String>,
    pub old_hash: Option<String>,
    pub new_hash: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameChangeKind {
    Added,
    Removed,
    Modified,
    Renamed,
    Aliased,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectDelta {
    pub name: String,
    pub old_hash: Option<String>,
    pub new_hash: String,
    pub old_declared: Option<Vec<String>>,
    pub new_declared: Vec<String>,
    pub old_derived: Option<Vec<String>>,
    pub new_derived: Vec<String>,
    pub old_caps: Option<Vec<String>>,
    pub new_caps: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contracts_added: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contracts_removed: Vec<String>,
    pub declared_widened: bool,
    pub derived_widened: bool,
    pub caps_widened: bool,
    pub widened: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureChange {
    pub name: String,
    pub changed: bool,
    pub args_changed: bool,
    pub results_changed: bool,
    pub declared_effects_changed: bool,
    pub entry_caps_changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlastFinding {
    pub kind: BlastKind,
    pub caller_hash: String,
    pub caller_name: Option<String>,
    pub target_hash: String,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlastKind {
    Unpropagated,
    AnnotationMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SexprDiff {
    pub name: String,
    pub old_hash: Option<String>,
    pub new_hash: String,
    pub diff: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffReport {
    pub old: String,
    pub new: String,
    pub name_changes: Vec<NameChange>,
    pub effect_deltas: Vec<EffectDelta>,
    pub signature_changes: Vec<SignatureChange>,
    pub blast_radius: Vec<BlastFinding>,
    pub sexpr_diffs: Vec<SexprDiff>,
    pub widening: bool,
}

#[derive(Debug, Clone)]
pub struct DiffOptions {
    pub format: DiffFormat,
    pub include_sexpr: bool,
    pub deny_effect_widening: bool,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            format: DiffFormat::Text,
            include_sexpr: true,
            deny_effect_widening: false,
        }
    }
}

// ============================================================================
// Effect / capability helpers
// ============================================================================

pub fn effect_names(mask: EffectMask) -> Vec<String> {
    crate::cloud::format_effect_names(mask)
}

/// Entry capabilities in signature order, with multiplicity (top-level `Type::Cap` args only).
fn entry_caps(committed: &CommittedProgram) -> Vec<String> {
    committed
        .program
        .regions
        .get(&committed.program.body)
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

fn cap_counts(caps: &[String]) -> BTreeMap<&str, usize> {
    let mut out = BTreeMap::new();
    for c in caps {
        *out.entry(c.as_str()).or_insert(0) += 1;
    }
    out
}

/// True when `new` requires a capability that `old` did not (new name or higher multiplicity).
pub fn caps_widened(old: &[String], new: &[String]) -> bool {
    let old_counts = cap_counts(old);
    let new_counts = cap_counts(new);
    new_counts
        .iter()
        .any(|(cap, &count)| old_counts.get(cap).copied().unwrap_or(0) < count)
}

fn caps_equal_multiset(old: &[String], new: &[String]) -> bool {
    cap_counts(old) == cap_counts(new)
}

pub fn effect_widened(old: EffectMask, new: EffectMask) -> bool {
    (new.bits() & !old.bits()) != 0
}

/// Shared subset helper (seam with `PACKAGE-PLAN.md` §9): reports which comparison widened.
pub fn check_no_widening(
    label: &str,
    old_mask: EffectMask,
    new_mask: EffectMask,
    old_caps: &[String],
    new_caps: &[String],
) -> Result<(), String> {
    if effect_widened(old_mask, new_mask) {
        let gained = effect_names(EffectMask(new_mask.bits() & !old_mask.bits()));
        return Err(format!(
            "{label}: effect mask widened by [{}]",
            gained.join(",")
        ));
    }
    if caps_widened(old_caps, new_caps) {
        return Err(format!("{label}: entry capability multiset widened"));
    }
    Ok(())
}

// ============================================================================
// Diff engine
// ============================================================================

fn short(hash: &SubgraphHash) -> String {
    hash.to_hex()[..12].to_string()
}

fn hex(hash: &SubgraphHash) -> String {
    hash.to_hex()
}

pub fn diff(old: &Snapshot, new: &Snapshot, opts: &DiffOptions) -> Result<DiffReport, String> {
    // ---- 1. Name-level changes -------------------------------------------
    let mut name_changes = Vec::new();
    let mut modified: BTreeMap<SubgraphHash, BTreeSet<SubgraphHash>> = BTreeMap::new();
    let mut removed_hashes: BTreeSet<SubgraphHash> = BTreeSet::new();

    let old_by_hash: BTreeMap<SubgraphHash, BTreeSet<String>> = {
        let mut m: BTreeMap<SubgraphHash, BTreeSet<String>> = BTreeMap::new();
        for (name, &hash) in &old.names {
            m.entry(hash).or_default().insert(name.clone());
        }
        m
    };
    let new_by_hash: BTreeMap<SubgraphHash, BTreeSet<String>> = {
        let mut m: BTreeMap<SubgraphHash, BTreeSet<String>> = BTreeMap::new();
        for (name, &hash) in &new.names {
            m.entry(hash).or_default().insert(name.clone());
        }
        m
    };

    // Modified: same name, different hash.
    for (name, &new_hash) in &new.names {
        if let Some(&old_hash) = old.names.get(name) {
            if old_hash != new_hash {
                modified.entry(old_hash).or_default().insert(new_hash);
                name_changes.push(NameChange {
                    kind: NameChangeKind::Modified,
                    name: name.clone(),
                    old_name: None,
                    old_hash: Some(hex(&old_hash)),
                    new_hash: Some(hex(&new_hash)),
                });
            }
        }
    }

    // Added (brand-new subgraph), plus rename/alias for hashes that existed before.
    for (name, &hash) in &new.names {
        if old.names.contains_key(name) {
            continue;
        }
        if !old_by_hash.contains_key(&hash) {
            name_changes.push(NameChange {
                kind: NameChangeKind::Added,
                name: name.clone(),
                old_name: None,
                old_hash: None,
                new_hash: Some(hex(&hash)),
            });
        }
        // shared-hash rename/alias handled below
    }

    // Removed: name gone entirely.
    for (name, &hash) in &old.names {
        if !new.names.contains_key(name) && !new_by_hash.contains_key(&hash) {
            removed_hashes.insert(hash);
            name_changes.push(NameChange {
                kind: NameChangeKind::Removed,
                name: name.clone(),
                old_name: None,
                old_hash: Some(hex(&hash)),
                new_hash: None,
            });
        }
    }

    // Rename vs alias for hashes present in both snapshots.
    for (hash, new_names) in &new_by_hash {
        let Some(old_names) = old_by_hash.get(hash) else {
            continue;
        };
        let mut removed: Vec<String> = old_names.difference(new_names).cloned().collect();
        let mut added: Vec<String> = new_names.difference(old_names).cloned().collect();
        removed.sort();
        added.sort();
        while !removed.is_empty() && !added.is_empty() {
            let from = removed.remove(0);
            let to = added.remove(0);
            name_changes.push(NameChange {
                kind: NameChangeKind::Renamed,
                name: to.clone(),
                old_name: Some(from),
                old_hash: Some(hex(hash)),
                new_hash: Some(hex(hash)),
            });
        }
        for extra in added {
            name_changes.push(NameChange {
                kind: NameChangeKind::Aliased,
                name: extra.clone(),
                old_name: old_names.iter().next().cloned(),
                old_hash: Some(hex(hash)),
                new_hash: Some(hex(hash)),
            });
        }
        for gone in removed {
            name_changes.push(NameChange {
                kind: NameChangeKind::Removed,
                name: gone,
                old_name: None,
                old_hash: Some(hex(hash)),
                new_hash: None,
            });
        }
    }

    // ---- 2. Effect / capability delta ------------------------------------
    let mut effect_deltas = Vec::new();
    let mut widening = false;

    // Modified roots: report four masks (old/new declared + old/new derived).
    for (name, &new_hash) in &new.names {
        let Some(&old_hash) = old.names.get(name) else {
            continue;
        };
        if old_hash == new_hash {
            continue;
        }
        let old_c = old.objects.get(&old_hash);
        let new_c = new
            .objects
            .get(&new_hash)
            .ok_or_else(|| format!("missing new object #{} for '{name}'", hex(&new_hash)))?;

        let old_declared_mask = old_c.map(|c| c.program.declared_effects);
        let new_declared_mask = new_c.program.declared_effects;
        let old_imports = old_c
            .map(|_| derive_root_imports_from_map(old_hash, &old.objects))
            .transpose()?;
        let new_imports = derive_root_imports_from_map(new_hash, &new.objects)?;
        let old_derived_mask = old_imports.as_ref().map(|r| r.effects);
        let new_derived_mask = new_imports.effects;
        let old_caps = old_c.map(entry_caps);
        let new_caps = entry_caps(new_c);
        let (contracts_added, contracts_removed) = match old_imports {
            Some(ref old_imp) => {
                let old_set: BTreeSet<&str> =
                    old_imp.contracts.iter().map(String::as_str).collect();
                let new_set: BTreeSet<&str> =
                    new_imports.contracts.iter().map(String::as_str).collect();
                let added = new_set
                    .difference(&old_set)
                    .map(|s| (*s).to_string())
                    .collect();
                let removed = old_set
                    .difference(&new_set)
                    .map(|s| (*s).to_string())
                    .collect();
                (added, removed)
            }
            None => (new_imports.contracts.clone(), Vec::new()),
        };

        let declared_widened = old_declared_mask
            .map(|m| effect_widened(m, new_declared_mask))
            .unwrap_or(false);
        let derived_widened = old_derived_mask
            .map(|m| effect_widened(m, new_derived_mask))
            .unwrap_or(false);
        let caps_widened = old_caps
            .as_ref()
            .map(|o| caps_widened(o, &new_caps))
            .unwrap_or(false);

        let widened = declared_widened || derived_widened || caps_widened;
        widening |= widened;

        effect_deltas.push(EffectDelta {
            name: name.clone(),
            old_hash: Some(hex(&old_hash)),
            new_hash: hex(&new_hash),
            old_declared: old_declared_mask.map(effect_names),
            new_declared: effect_names(new_declared_mask),
            old_derived: old_derived_mask.map(effect_names),
            new_derived: effect_names(new_derived_mask),
            old_caps,
            new_caps,
            contracts_added,
            contracts_removed,
            declared_widened,
            derived_widened,
            caps_widened,
            widened,
        });
    }

    // Added roots: report their new masks (no prior mask, so not a "widening").
    for (name, &hash) in &new.names {
        if old.names.contains_key(name) || old_by_hash.contains_key(&hash) {
            continue;
        }
        let Some(c) = new.objects.get(&hash) else {
            return Err(format!("missing new object #{} for '{name}'", hex(&hash)));
        };
        let imports = derive_root_imports_from_map(hash, &new.objects)?;
        effect_deltas.push(EffectDelta {
            name: name.clone(),
            old_hash: None,
            new_hash: hex(&hash),
            old_declared: None,
            new_declared: effect_names(c.program.declared_effects),
            old_derived: None,
            new_derived: effect_names(imports.effects),
            old_caps: None,
            new_caps: imports.entry_caps,
            contracts_added: imports.contracts,
            contracts_removed: Vec::new(),
            declared_widened: false,
            derived_widened: false,
            caps_widened: false,
            widened: false,
        });
    }

    // ---- 3. ABI signature delta ------------------------------------------
    let mut signature_changes = Vec::new();
    for (name, &new_hash) in &new.names {
        let Some(&old_hash) = old.names.get(name) else {
            continue;
        };
        if old_hash == new_hash {
            continue;
        }
        let (Some(old_c), Some(new_c)) = (old.objects.get(&old_hash), new.objects.get(&new_hash))
        else {
            continue;
        };
        let old_body = old_c.program.regions.get(&old_c.program.body);
        let new_body = new_c.program.regions.get(&new_c.program.body);
        let (old_args, old_results) = old_body
            .map(|b| (b.args.clone(), b.results.clone()))
            .unwrap_or_default();
        let (new_args, new_results) = new_body
            .map(|b| (b.args.clone(), b.results.clone()))
            .unwrap_or_default();
        let old_caps = entry_caps(old_c);
        let new_caps = entry_caps(new_c);

        let args_changed = old_args != new_args;
        let results_changed = old_results != new_results;
        let declared_effects_changed =
            old_c.program.declared_effects != new_c.program.declared_effects;
        let entry_caps_changed = !caps_equal_multiset(&old_caps, &new_caps);
        let changed =
            args_changed || results_changed || declared_effects_changed || entry_caps_changed;

        signature_changes.push(SignatureChange {
            name: name.clone(),
            changed,
            args_changed,
            results_changed,
            declared_effects_changed,
            entry_caps_changed,
        });
    }

    // ---- 4. Caller blast radius ------------------------------------------
    let mut blast_radius = Vec::new();
    let new_hashes: BTreeSet<SubgraphHash> =
        modified.values().flat_map(|s| s.iter().copied()).collect();

    // caller_name lookup from the new snapshot's names (first name wins).
    let caller_name_map: BTreeMap<SubgraphHash, String> = {
        let mut m = BTreeMap::new();
        for (name, &hash) in &new.names {
            m.entry(hash).or_insert_with(|| name.clone());
        }
        m
    };

    for (&caller_hash, caller) in &new.objects {
        for node in caller.program.nodes.values() {
            let Some(target) = node.kind.subgraph_target() else {
                continue;
            };
            if let Some(expected_set) = modified.get(&target) {
                let targets_str = expected_set
                    .iter()
                    .map(|h| format!("#{}", short(h)))
                    .collect::<Vec<_>>()
                    .join(", ");
                blast_radius.push(BlastFinding {
                    kind: BlastKind::Unpropagated,
                    caller_hash: hex(&caller_hash),
                    caller_name: caller_name_map.get(&caller_hash).cloned(),
                    target_hash: hex(&target),
                    reason: format!(
                        "still calls/spawns #{}; should be {targets_str}",
                        short(&target)
                    ),
                });
                continue;
            }
            if removed_hashes.contains(&target) {
                blast_radius.push(BlastFinding {
                    kind: BlastKind::Unpropagated,
                    caller_hash: hex(&caller_hash),
                    caller_name: caller_name_map.get(&caller_hash).cloned(),
                    target_hash: hex(&target),
                    reason: format!("calls/spawns removed subgraph #{}", short(&target)),
                });
                continue;
            }
            if new_hashes.contains(&target) {
                let Some(callee) = new.objects.get(&target) else {
                    continue;
                };
                let callee_body = callee.program.regions.get(&callee.program.body);
                let callee_args = callee_body.map(|b| b.args.clone()).unwrap_or_default();
                let callee_results = callee_body.map(|b| b.results.clone()).unwrap_or_default();
                let callee_declared = callee.program.declared_effects;
                let mut problems: Vec<&'static str> = Vec::new();
                match &node.kind {
                    NodeKind::Call {
                        arg_types,
                        result_types,
                        effects,
                        ..
                    } => {
                        if arg_types != &callee_args {
                            problems.push("arg_types");
                        }
                        if result_types != &callee_results {
                            problems.push("result_types");
                        }
                        if *effects != callee_declared {
                            problems.push("effects");
                        }
                    }
                    NodeKind::Spawn {
                        arg_types, effects, ..
                    } => {
                        if arg_types != &callee_args {
                            problems.push("arg_types");
                        }
                        if *effects != callee_declared {
                            problems.push("effects");
                        }
                    }
                    _ => {}
                }
                if !problems.is_empty() {
                    blast_radius.push(BlastFinding {
                        kind: BlastKind::AnnotationMismatch,
                        caller_hash: hex(&caller_hash),
                        caller_name: caller_name_map.get(&caller_hash).cloned(),
                        target_hash: hex(&target),
                        reason: format!(
                            "calls/spawns #{} with mismatched {}",
                            short(&target),
                            problems.join(", ")
                        ),
                    });
                }
            }
        }
    }

    // ---- 5. Readable .sexpr diffs ----------------------------------------
    let mut sexpr_diffs = Vec::new();
    if opts.include_sexpr {
        let name_map = combined_name_map(old, new);
        for (name, &new_hash) in &new.names {
            let Some(&old_hash) = old.names.get(name) else {
                continue;
            };
            if old_hash == new_hash {
                continue;
            }
            let old_text = old
                .objects
                .get(&old_hash)
                .map(|c| annotate_sexpr(&print_program(&c.program), &name_map));
            let new_text = new
                .objects
                .get(&new_hash)
                .map(|c| annotate_sexpr(&print_program(&c.program), &name_map));
            if let (Some(old_text), Some(new_text)) = (old_text, new_text) {
                sexpr_diffs.push(SexprDiff {
                    name: name.clone(),
                    old_hash: Some(hex(&old_hash)),
                    new_hash: hex(&new_hash),
                    diff: unified_diff(&old_text, &new_text, 3),
                });
            }
        }
    }

    Ok(DiffReport {
        old: old.label.clone(),
        new: new.label.clone(),
        name_changes,
        effect_deltas,
        signature_changes,
        blast_radius,
        sexpr_diffs,
        widening,
    })
}

/// A hash -> name map for annotation, new names taking precedence over old.
fn combined_name_map(old: &Snapshot, new: &Snapshot) -> BTreeMap<SubgraphHash, String> {
    let mut m = BTreeMap::new();
    for (name, &hash) in &old.names {
        m.entry(hash).or_insert_with(|| name.clone());
    }
    for (name, &hash) in &new.names {
        m.insert(hash, name.clone());
    }
    m
}

/// Replaces `#<64-hex>` call/spawn targets with `@<name>` when a name is known.
fn annotate_sexpr(sexpr: &str, names: &BTreeMap<SubgraphHash, String>) -> String {
    let mut out = String::with_capacity(sexpr.len());
    let bytes = sexpr.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'#' && i + 64 < bytes.len() {
            let cand = &bytes[i + 1..i + 65];
            if cand.iter().all(|b| b.is_ascii_hexdigit()) {
                let hex_str = std::str::from_utf8(cand).unwrap_or("");
                if let Ok(hash) = SubgraphHash::from_hex(hex_str) {
                    if let Some(name) = names.get(&hash) {
                        out.push('@');
                        out.push_str(name);
                        i += 65;
                        continue;
                    }
                }
            }
        }
        let ch = sexpr[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

// ============================================================================
// In-tree LCS unified diff (zero dependencies)
// ============================================================================

#[derive(Clone, Copy)]
enum DiffOp {
    Keep,
    Delete,
    Insert,
}

struct DiffLine {
    kind: DiffOp,
    old_line: usize, // 1-based; 0 when Insert-only
    new_line: usize, // 1-based; 0 when Delete-only
    text: String,
}

/// Renders a unified diff between two strings with `context` lines of surrounding context.
pub fn unified_diff(old: &str, new: &str, context: usize) -> String {
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();

    // Cap quadratic memory; elide pathological inputs rather than OOM.
    let n = a.len();
    let m = b.len();
    if n.saturating_mul(m) > 4_000_000 {
        return format!("@@ diff elided: {n}x{m} lines too large @@\n");
    }

    // LCS table (rows = old lines, cols = new lines).
    let mut dp = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if a[i] == b[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }

    // Backtrack to a minimal edit script and lay out lines with 1-based numbers.
    let mut lines: Vec<DiffLine> = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    let (mut old_line, mut new_line) = (1usize, 1usize);
    while i < n && j < m {
        if a[i] == b[j] {
            lines.push(DiffLine {
                kind: DiffOp::Keep,
                old_line,
                new_line,
                text: a[i].to_string(),
            });
            i += 1;
            j += 1;
            old_line += 1;
            new_line += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            lines.push(DiffLine {
                kind: DiffOp::Delete,
                old_line,
                new_line: 0,
                text: a[i].to_string(),
            });
            i += 1;
            old_line += 1;
        } else {
            lines.push(DiffLine {
                kind: DiffOp::Insert,
                old_line: 0,
                new_line,
                text: b[j].to_string(),
            });
            j += 1;
            new_line += 1;
        }
    }
    while i < n {
        lines.push(DiffLine {
            kind: DiffOp::Delete,
            old_line,
            new_line: 0,
            text: a[i].to_string(),
        });
        i += 1;
        old_line += 1;
    }
    while j < m {
        lines.push(DiffLine {
            kind: DiffOp::Insert,
            old_line: 0,
            new_line,
            text: b[j].to_string(),
        });
        j += 1;
        new_line += 1;
    }

    if lines.iter().all(|l| matches!(l.kind, DiffOp::Keep)) {
        return String::new();
    }

    let total = lines.len();
    let mut out = String::new();
    let mut k = 0usize;
    while k < total {
        // Advance to the next changed line.
        while k < total && matches!(lines[k].kind, DiffOp::Keep) {
            k += 1;
        }
        if k >= total {
            break;
        }

        // Hunk start: back up over up to `context` unchanged lines, not crossing a change.
        let mut start = k;
        let mut kept = 0usize;
        while start > 0 {
            if matches!(lines[start - 1].kind, DiffOp::Keep) {
                if kept >= context {
                    break;
                }
                kept += 1;
                start -= 1;
            } else {
                break;
            }
        }

        // Hunk end: forward through changes plus up to `context` trailing unchanged lines.
        let mut end = k;
        let mut trailing = 0usize;
        while end < total {
            if matches!(lines[end].kind, DiffOp::Keep) {
                if trailing >= context {
                    break;
                }
                trailing += 1;
            } else {
                trailing = 0;
            }
            end += 1;
        }

        let old_count = lines[start..end].iter().filter(|l| l.old_line > 0).count();
        let new_count = lines[start..end].iter().filter(|l| l.new_line > 0).count();
        let old_start = if old_count == 0 {
            0
        } else {
            lines[start..end]
                .iter()
                .find(|l| l.old_line > 0)
                .unwrap()
                .old_line
        };
        let new_start = if new_count == 0 {
            0
        } else {
            lines[start..end]
                .iter()
                .find(|l| l.new_line > 0)
                .unwrap()
                .new_line
        };
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!("@@ -{old_start},{old_count} +{new_start},{new_count} @@\n"),
        );

        for line in &lines[start..end] {
            match line.kind {
                DiffOp::Keep => {
                    out.push(' ');
                    out.push_str(&line.text);
                    out.push('\n');
                }
                DiffOp::Delete => {
                    out.push('-');
                    out.push_str(&line.text);
                    out.push('\n');
                }
                DiffOp::Insert => {
                    out.push('+');
                    out.push_str(&line.text);
                    out.push('\n');
                }
            }
        }

        k = end;
    }

    out
}

// ============================================================================
// Rendering
// ============================================================================

pub fn render(report: &DiffReport, format: DiffFormat) -> String {
    match format {
        DiffFormat::Json => serde_json::to_string_pretty(report).unwrap_or_else(|e| e.to_string()),
        DiffFormat::Text => render_text(report),
        DiffFormat::Markdown => render_markdown(report),
    }
}

fn names_display(report: &DiffReport) -> String {
    if report.name_changes.is_empty() {
        return "  (no named subgraph changes)\n".to_string();
    }
    let mut out = String::new();
    for c in &report.name_changes {
        let arrow = match c.kind {
            NameChangeKind::Added => "added   ",
            NameChangeKind::Removed => "removed ",
            NameChangeKind::Modified => "modified",
            NameChangeKind::Renamed => "renamed ",
            NameChangeKind::Aliased => "aliased ",
        };
        let old_display_name = c.old_name.clone().unwrap_or_else(|| c.name.clone());
        let from = match &c.old_hash {
            Some(h) => format!("{old_display_name}@{}", &h[..12]),
            None => "-".to_string(),
        };
        let to = match &c.new_hash {
            Some(h) => format!("{}@{}", c.name, &h[..12]),
            None => "-".to_string(),
        };
        let _ = std::fmt::Write::write_fmt(&mut out, format_args!("  {arrow}  {from} -> {to}\n"));
    }
    out
}

fn effects_display(report: &DiffReport) -> String {
    if report.effect_deltas.is_empty() {
        return "  (no effect changes)\n".to_string();
    }
    let mut out = String::new();
    for d in &report.effect_deltas {
        let flag = if d.widened { "WIDENED" } else { "ok     " };
        let _ = std::fmt::Write::write_fmt(&mut out, format_args!("  {flag}  {}\n", d.name));
        let fmt_mask = |names: &Option<Vec<String>>| match names {
            Some(ns) if !ns.is_empty() => ns.join(","),
            Some(_) => "pure".to_string(),
            None => "-".to_string(),
        };
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "    declared: {} -> {}\n    derived:  {} -> {}\n    caps:     {} -> {}\n",
                fmt_mask(&d.old_declared),
                fmt_mask(&Some(d.new_declared.clone())),
                fmt_mask(&d.old_derived),
                fmt_mask(&Some(d.new_derived.clone())),
                fmt_mask(&d.old_caps),
                fmt_mask(&Some(d.new_caps.clone())),
            ),
        );
        if !d.contracts_added.is_empty() || !d.contracts_removed.is_empty() {
            let mut parts = Vec::new();
            for c in &d.contracts_added {
                parts.push(format!("+{c}"));
            }
            for c in &d.contracts_removed {
                parts.push(format!("-{c}"));
            }
            let _ = std::fmt::Write::write_fmt(
                &mut out,
                format_args!("    contracts: {}\n", parts.join(", ")),
            );
        }
    }
    out
}

fn signature_display(report: &DiffReport) -> String {
    if report.signature_changes.is_empty() {
        return "  (no modified roots)\n".to_string();
    }
    let mut out = String::new();
    for s in &report.signature_changes {
        let flag = if s.changed { "changed  " } else { "unchanged" };
        let mut parts = Vec::new();
        if s.args_changed {
            parts.push("args");
        }
        if s.results_changed {
            parts.push("results");
        }
        if s.declared_effects_changed {
            parts.push("declared_effects");
        }
        if s.entry_caps_changed {
            parts.push("entry_caps");
        }
        let detail = if parts.is_empty() {
            "body-only".to_string()
        } else {
            parts.join(",")
        };
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!("  {flag}  {}  ({detail})\n", s.name),
        );
    }
    out
}

fn blast_display(report: &DiffReport) -> String {
    if report.blast_radius.is_empty() {
        return "  (none)\n".to_string();
    }
    let mut out = String::new();
    for b in &report.blast_radius {
        let kind = match b.kind {
            BlastKind::Unpropagated => "unpropagated         ",
            BlastKind::AnnotationMismatch => "annotation-mismatch  ",
        };
        let caller = b
            .caller_name
            .as_deref()
            .map(|n| n.to_string())
            .unwrap_or_else(|| format!("#{}", &b.caller_hash[..12]));
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!("  {kind}  {caller}: {}\n", b.reason),
        );
    }
    out
}

fn sexpr_display(report: &DiffReport) -> String {
    if report.sexpr_diffs.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    for d in &report.sexpr_diffs {
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "\n---- {}: {} -> {} ----\n{}",
                d.name,
                d.old_hash.as_deref().map(|h| &h[..12]).unwrap_or("-"),
                &d.new_hash[..12],
                d.diff
            ),
        );
    }
    out
}

fn render_text(report: &DiffReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("binaric diff {} -> {}\n", report.old, report.new));
    if report.widening {
        out.push_str("\n⚠ EFFECT/CAPABILITY WIDENING DETECTED\n");
    }
    out.push_str("\nNamed subgraphs:\n");
    out.push_str(&names_display(report));
    out.push_str("\nEffect & capability delta:\n");
    out.push_str(&effects_display(report));
    out.push_str("\nABI signature:\n");
    out.push_str(&signature_display(report));
    out.push_str("\nCaller blast radius:\n");
    out.push_str(&blast_display(report));
    if !report.sexpr_diffs.is_empty() {
        out.push_str("\nReadable .sexpr diffs:");
        out.push_str(&sexpr_display(report));
    }
    out
}

fn render_markdown(report: &DiffReport) -> String {
    let mut out = String::new();
    let _ = std::fmt::Write::write_fmt(
        &mut out,
        format_args!("# Binaric diff `{}` → `{}`\n\n", report.old, report.new),
    );
    if report.widening {
        out.push_str("> ⚠ **Effect or capability widening detected.**\n\n");
    }

    out.push_str("## Named subgraphs\n\n");
    if report.name_changes.is_empty() {
        out.push_str("_No named subgraph changes._\n\n");
    } else {
        out.push_str("| change | from | to |\n|---|---|---|\n");
        for c in &report.name_changes {
            let kind = match c.kind {
                NameChangeKind::Added => "added",
                NameChangeKind::Removed => "removed",
                NameChangeKind::Modified => "modified",
                NameChangeKind::Renamed => "renamed",
                NameChangeKind::Aliased => "aliased",
            };
            let old_display_name = c.old_name.clone().unwrap_or_else(|| c.name.clone());
            let from = match &c.old_hash {
                Some(h) => format!("`{old_display_name}@{h}`", h = &h[..12]),
                None => "-".to_string(),
            };
            let to = match &c.new_hash {
                Some(h) => format!("`{}@{h}`", c.name, h = &h[..12]),
                None => "-".to_string(),
            };
            let _ =
                std::fmt::Write::write_fmt(&mut out, format_args!("| {kind} | {from} | {to} |\n"));
        }
        out.push('\n');
    }

    out.push_str("## Effect & capability delta\n\n");
    if report.effect_deltas.is_empty() {
        out.push_str("_No effect changes._\n\n");
    } else {
        out.push_str("| root | declared | derived | caps | contracts | widening |\n|---|---|---|---|---|---|\n");
        for d in &report.effect_deltas {
            let fmt_mask = |names: &Option<Vec<String>>| match names {
                Some(ns) if !ns.is_empty() => ns.join(","),
                Some(_) => "pure".to_string(),
                None => "-".to_string(),
            };
            let declared = format!(
                "{} → {}",
                fmt_mask(&d.old_declared),
                fmt_mask(&Some(d.new_declared.clone()))
            );
            let derived = format!(
                "{} → {}",
                fmt_mask(&d.old_derived),
                fmt_mask(&Some(d.new_derived.clone()))
            );
            let caps = format!(
                "{} → {}",
                fmt_mask(&d.old_caps),
                fmt_mask(&Some(d.new_caps.clone()))
            );
            let mut contract_parts = Vec::new();
            for c in &d.contracts_added {
                contract_parts.push(format!("+{c}"));
            }
            for c in &d.contracts_removed {
                contract_parts.push(format!("-{c}"));
            }
            let contracts = if contract_parts.is_empty() {
                "-".to_string()
            } else {
                contract_parts.join(", ")
            };
            let widening = if d.widened { "⚠ widened" } else { "ok" };
            let _ = std::fmt::Write::write_fmt(
                &mut out,
                format_args!(
                    "| `{}` | {declared} | {derived} | {caps} | {contracts} | {widening} |\n",
                    d.name
                ),
            );
        }
        out.push('\n');
    }

    out.push_str("## ABI signature\n\n");
    if report.signature_changes.is_empty() {
        out.push_str("_No modified roots._\n\n");
    } else {
        for s in &report.signature_changes {
            let mut parts = Vec::new();
            if s.args_changed {
                parts.push("args");
            }
            if s.results_changed {
                parts.push("results");
            }
            if s.declared_effects_changed {
                parts.push("declared_effects");
            }
            if s.entry_caps_changed {
                parts.push("entry_caps");
            }
            let detail = if parts.is_empty() {
                "body-only".to_string()
            } else {
                parts.join(", ")
            };
            let _ = std::fmt::Write::write_fmt(
                &mut out,
                format_args!(
                    "- `{}`: {} ({detail})\n",
                    s.name,
                    if s.changed { "changed" } else { "unchanged" }
                ),
            );
        }
        out.push('\n');
    }

    out.push_str("## Caller blast radius\n\n");
    if report.blast_radius.is_empty() {
        out.push_str("_No stale callers._\n\n");
    } else {
        for b in &report.blast_radius {
            let kind = match b.kind {
                BlastKind::Unpropagated => "unpropagated",
                BlastKind::AnnotationMismatch => "annotation-mismatch",
            };
            let caller = b
                .caller_name
                .as_deref()
                .map(|n| format!("`{n}`"))
                .unwrap_or_else(|| format!("`#{}`", &b.caller_hash[..12]));
            let _ = std::fmt::Write::write_fmt(
                &mut out,
                format_args!("- **{kind}** {caller}: {}\n", b.reason),
            );
        }
        out.push('\n');
    }

    if !report.sexpr_diffs.is_empty() {
        out.push_str("## Readable `.sexpr` diffs\n\n");
        for d in &report.sexpr_diffs {
            let _ = std::fmt::Write::write_fmt(
                &mut out,
                format_args!(
                    "<details>\n<summary>`{}` (#{} → #{})</summary>\n\n```diff\n{}```\n</details>\n\n",
                    d.name,
                    d.old_hash.as_deref().map(|h| &h[..12]).unwrap_or("-"),
                    &d.new_hash[..12],
                    d.diff
                ),
            );
        }
    }

    out
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::canonicalize_and_hash;
    use crate::ir::{
        BedrockId, EffectMask, Lit, Node, NodeId, PrimOp, Program, ResourceId, SrcPort,
        SubgraphHash, Type,
    };
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn committed(prog: &Program) -> CommittedProgram {
        canonicalize_and_hash(prog).unwrap()
    }

    /// A pure `i64 -> i64` root: `arg + k`.
    fn pure_i64_root_with_declared(k: i64, declared: EffectMask) -> CommittedProgram {
        let mut prog = Program::new_with_holes(declared, vec![Type::I64], vec![Type::I64]);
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
        committed(&prog)
    }

    fn pure_i64_root(k: i64) -> CommittedProgram {
        pure_i64_root_with_declared(k, EffectMask::PURE)
    }

    /// An effectful `Cap<Stdout> -> Cap<Stdout>` root (declared + derived IO).
    fn io_root() -> CommittedProgram {
        let mut prog = Program::new_with_holes(
            EffectMask::IO,
            vec![Type::Cap(ResourceId::Stdout)],
            vec![Type::Cap(ResourceId::Stdout)],
        );
        let body = prog.body;
        prog.nodes.clear();
        let s_id = NodeId(0);
        let w_id = NodeId(1);
        prog.nodes.insert(
            s_id,
            Node {
                id: s_id,
                region: body,
                kind: NodeKind::Const(Lit::Str("hi".into())),
                inputs: vec![],
            },
        );
        prog.nodes.insert(
            w_id,
            Node {
                id: w_id,
                region: body,
                kind: NodeKind::BedrockCall(BedrockId::StdoutWrite),
                inputs: vec![SrcPort::RegionArg(body, 0), SrcPort::NodeOut(s_id, 0)],
            },
        );
        let reg = prog.regions.get_mut(&body).unwrap();
        reg.nodes = vec![s_id, w_id];
        reg.result_srcs = vec![SrcPort::NodeOut(w_id, 0)];
        committed(&prog)
    }

    /// A caller whose body is a single `Call` to `target`.
    fn make_caller(
        declared: EffectMask,
        target: SubgraphHash,
        arg_types: Vec<Type>,
        result_types: Vec<Type>,
        call_effects: EffectMask,
    ) -> CommittedProgram {
        let mut prog = Program::new_with_holes(declared, arg_types.clone(), result_types.clone());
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
        committed(&prog)
    }

    fn snap(
        names: BTreeMap<String, SubgraphHash>,
        objects: BTreeMap<SubgraphHash, CommittedProgram>,
    ) -> Snapshot {
        Snapshot {
            names,
            objects,
            label: "test".to_string(),
        }
    }

    fn single_name(name: &str, committed: &CommittedProgram) -> Snapshot {
        let hash = SubgraphHash(committed.hash);
        snap(
            BTreeMap::from([(name.to_string(), hash)]),
            BTreeMap::from([(hash, committed.clone())]),
        )
    }

    #[test]
    fn effect_and_cap_widening_detected_and_narrowing_allowed() {
        let old = single_name("root", &pure_i64_root(1));
        let new = single_name("root", &io_root());

        let report = diff(&old, &new, &DiffOptions::default()).unwrap();
        assert!(report.widening);
        assert_eq!(report.effect_deltas.len(), 1);
        let delta = &report.effect_deltas[0];
        assert!(delta.declared_widened);
        assert!(delta.derived_widened);
        assert!(delta.caps_widened);
        assert!(delta.widened);

        // Narrowing in the other direction is allowed.
        let report = diff(&new, &old, &DiffOptions::default()).unwrap();
        assert!(!report.widening);

        // Direct helper checks.
        assert!(effect_widened(EffectMask::PURE, EffectMask::IO));
        assert!(!effect_widened(EffectMask::IO, EffectMask::PURE));
        assert!(caps_widened(&[], &["stdout".to_string()]));
        assert!(!caps_widened(&["stdout".to_string()], &[]));
    }

    #[test]
    fn declared_only_signature_change_flagged() {
        let old = single_name("root", &pure_i64_root_with_declared(1, EffectMask::PURE));
        let new = single_name("root", &pure_i64_root_with_declared(2, EffectMask::IO));

        let report = diff(&old, &new, &DiffOptions::default()).unwrap();
        assert_eq!(report.signature_changes.len(), 1);
        let sig = &report.signature_changes[0];
        assert!(sig.changed);
        assert!(sig.declared_effects_changed);
        assert!(!sig.args_changed);
        assert!(!sig.results_changed);
        assert!(!sig.entry_caps_changed);
    }

    #[test]
    fn rename_and_alias_are_distinguished() {
        let c = pure_i64_root(7);
        let hash = SubgraphHash(c.hash);

        // Rename: old name gone, new name added, same hash.
        let old = snap(
            BTreeMap::from([("old".to_string(), hash)]),
            BTreeMap::from([(hash, c.clone())]),
        );
        let new = snap(
            BTreeMap::from([("new".to_string(), hash)]),
            BTreeMap::from([(hash, c.clone())]),
        );
        let report = diff(&old, &new, &DiffOptions::default()).unwrap();
        assert_eq!(report.name_changes.len(), 1);
        assert_eq!(report.name_changes[0].kind, NameChangeKind::Renamed);
        assert_eq!(report.name_changes[0].name, "new");
        assert_eq!(report.name_changes[0].old_name.as_deref(), Some("old"));

        // Alias: old name kept, new name added, same hash.
        let new = snap(
            BTreeMap::from([("old".to_string(), hash), ("alias".to_string(), hash)]),
            BTreeMap::from([(hash, c.clone())]),
        );
        let report = diff(&old, &new, &DiffOptions::default()).unwrap();
        assert_eq!(report.name_changes.len(), 1);
        assert_eq!(report.name_changes[0].kind, NameChangeKind::Aliased);
        assert_eq!(report.name_changes[0].name, "alias");
        assert_eq!(report.name_changes[0].old_name.as_deref(), Some("old"));
    }

    #[test]
    fn unpropagated_and_annotation_mismatch_callers_listed() {
        let callee1 = pure_i64_root(1);
        let callee2 = pure_i64_root(2);
        let h1 = SubgraphHash(callee1.hash);
        let h2 = SubgraphHash(callee2.hash);

        // Caller still points at the old hash (unpropagated).
        let caller_old = make_caller(
            EffectMask::PURE,
            h1,
            vec![Type::I64],
            vec![Type::I64],
            EffectMask::PURE,
        );
        // Caller points at the new hash but mis-annotates effects (annotation mismatch).
        let caller_mismatch = make_caller(
            EffectMask::IO,
            h2,
            vec![Type::I64],
            vec![Type::I64],
            EffectMask::IO,
        );

        let old = snap(
            BTreeMap::from([("callee".to_string(), h1)]),
            BTreeMap::from([
                (h1, callee1),
                (SubgraphHash(caller_old.hash), caller_old.clone()),
            ]),
        );
        let new = snap(
            BTreeMap::from([("callee".to_string(), h2)]),
            BTreeMap::from([
                (h2, callee2),
                (SubgraphHash(caller_old.hash), caller_old),
                (SubgraphHash(caller_mismatch.hash), caller_mismatch),
            ]),
        );

        let report = diff(&old, &new, &DiffOptions::default()).unwrap();
        let unpropagated = report
            .blast_radius
            .iter()
            .filter(|b| b.kind == BlastKind::Unpropagated)
            .count();
        let mismatched = report
            .blast_radius
            .iter()
            .filter(|b| b.kind == BlastKind::AnnotationMismatch)
            .count();
        assert_eq!(unpropagated, 1, "blast_radius: {:?}", report.blast_radius);
        assert_eq!(mismatched, 1, "blast_radius: {:?}", report.blast_radius);
        // Both callers are unnamed intermediates.
        assert!(report.blast_radius.iter().all(|b| b.caller_name.is_none()));
    }

    #[test]
    fn caps_widened_is_multiset_sensitive() {
        assert!(!caps_widened(&["a".to_string()], &["a".to_string()]));
        assert!(caps_widened(
            &["a".to_string()],
            &["a".to_string(), "a".to_string()]
        ));
        assert!(caps_widened(&[], &["a".to_string()]));
        assert!(!caps_widened(
            &["a".to_string(), "b".to_string()],
            &["a".to_string()]
        ));
    }

    #[test]
    fn bundle_roundtrip_diff() {
        let old_root = pure_i64_root(1);
        let new_root = io_root();
        let old_bytes = crate::bundle::Bundle::build_with_ancillary_for_test(
            &[("root".to_string(), SubgraphHash(old_root.hash))],
            &BTreeMap::from([(SubgraphHash(old_root.hash), old_root.clone())]),
            None,
            None,
            &[],
        )
        .unwrap();
        let new_bytes = crate::bundle::Bundle::build_with_ancillary_for_test(
            &[("root".to_string(), SubgraphHash(new_root.hash))],
            &BTreeMap::from([(SubgraphHash(new_root.hash), new_root.clone())]),
            None,
            None,
            &[],
        )
        .unwrap();

        let dir = tempdir("bundle_diff");
        let old_path = dir.join("old.bnr");
        let new_path = dir.join("new.bnr");
        std::fs::write(&old_path, old_bytes).unwrap();
        std::fs::write(&new_path, new_bytes).unwrap();

        let old = snapshot_from_bundle(&old_path, "old").unwrap();
        let new = snapshot_from_bundle(&new_path, "new").unwrap();
        let report = diff(&old, &new, &DiffOptions::default()).unwrap();
        assert!(report.widening);
        assert_eq!(report.name_changes.len(), 1);
        assert_eq!(report.name_changes[0].kind, NameChangeKind::Modified);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn git_ref_diff_detects_modified_root() {
        let dir = tempdir("git_diff");
        git(&dir, &["init", "-q", "-b", "main"]);
        git(&dir, &["config", "user.email", "test@example.com"]);
        git(&dir, &["config", "user.name", "Binaric Test"]);
        git(&dir, &["config", "commit.gpgsign", "false"]);

        // Open a store in the temp repo, bind a pure root, commit.
        let store = crate::store::Store::open(dir.join(".binaric")).unwrap();
        let c1 = pure_i64_root(1);
        let h1 = store.put(&c1).unwrap();
        store.bind_name("root", h1).unwrap();
        git(&dir, &["add", ".binaric"]);
        git(&dir, &["commit", "-q", "-m", "v1"]);

        // Replace the root with an effectful one, commit again.
        let c2 = io_root();
        let h2 = store.put(&c2).unwrap();
        store.bind_name("root", h2).unwrap();
        git(&dir, &["add", ".binaric"]);
        git(&dir, &["commit", "-q", "-m", "v2"]);

        let old = snapshot_from_git_ref(&dir, "HEAD~1", ".binaric").unwrap();
        let new = snapshot_from_git_ref(&dir, "HEAD", ".binaric").unwrap();
        let report = diff(&old, &new, &DiffOptions::default()).unwrap();
        assert!(report.widening, "name_changes: {:?}", report.name_changes);
        assert_eq!(report.name_changes.len(), 1);
        assert_eq!(report.name_changes[0].kind, NameChangeKind::Modified);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn snapshot_from_bundle_includes_both_roots_and_names() {
        let old_callee = pure_i64_root(1);
        let h_callee_old = SubgraphHash(old_callee.hash);
        let old_caller = make_caller(
            EffectMask::PURE,
            h_callee_old,
            vec![Type::I64],
            vec![Type::I64],
            EffectMask::PURE,
        );
        let h_caller_old = SubgraphHash(old_caller.hash);
        let old_bytes = crate::bundle::Bundle::build_with_ancillary_for_test(
            &[("caller".to_string(), h_caller_old)],
            &BTreeMap::from([(h_callee_old, old_callee), (h_caller_old, old_caller)]),
            Some(&[("callee".to_string(), h_callee_old)]),
            None,
            &[],
        )
        .unwrap();

        let new_callee = io_root();
        let h_callee_new = SubgraphHash(new_callee.hash);
        let new_caller = make_caller(
            EffectMask::IO,
            h_callee_new,
            vec![Type::Cap(ResourceId::Stdout)],
            vec![Type::Cap(ResourceId::Stdout)],
            EffectMask::IO,
        );
        let h_caller_new = SubgraphHash(new_caller.hash);
        let new_bytes = crate::bundle::Bundle::build_with_ancillary_for_test(
            &[("caller".to_string(), h_caller_new)],
            &BTreeMap::from([(h_callee_new, new_callee), (h_caller_new, new_caller)]),
            Some(&[("callee".to_string(), h_callee_new)]),
            None,
            &[],
        )
        .unwrap();

        let dir = tempdir("bundle_roots_names");
        let old_path = dir.join("old.bnr");
        let new_path = dir.join("new.bnr");
        std::fs::write(&old_path, old_bytes).unwrap();
        std::fs::write(&new_path, new_bytes).unwrap();

        let old = snapshot_from_bundle(&old_path, "old").unwrap();
        let new = snapshot_from_bundle(&new_path, "new").unwrap();
        assert!(old.names.contains_key("caller"));
        assert!(old.names.contains_key("callee"));
        assert!(new.names.contains_key("caller"));
        assert!(new.names.contains_key("callee"));

        let report = diff(&old, &new, &DiffOptions::default()).unwrap();
        assert!(report.widening);
        assert!(
            report
                .effect_deltas
                .iter()
                .any(|d| d.name == "caller" && d.widened),
            "deltas: {:?}",
            report.effect_deltas
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn snapshot_from_git_ref_rejects_tampered_object_hash() {
        let dir = tempdir("git_tamper");
        git(&dir, &["init", "-q", "-b", "main"]);
        git(&dir, &["config", "user.email", "test@example.com"]);
        git(&dir, &["config", "user.name", "Binaric Test"]);
        git(&dir, &["config", "commit.gpgsign", "false"]);

        let store = crate::store::Store::open(dir.join(".binaric")).unwrap();
        store.init_v2().unwrap();
        let c1 = pure_i64_root(1);
        let h1 = store.put(&c1).unwrap();
        store.bind_name("root", h1).unwrap();

        // Replace objects/<h1.bin> with valid canonical bytes of a *different* object.
        let spoofed = io_root();
        std::fs::write(
            dir.join(".binaric/objects")
                .join(format!("{}.bin", h1.to_hex())),
            &spoofed.canonical_bytes,
        )
        .unwrap();
        git(&dir, &["add", ".binaric"]);
        git(&dir, &["commit", "-q", "-m", "tampered"]);

        let err = snapshot_from_git_ref(&dir, "HEAD", ".binaric").unwrap_err();
        assert!(err.contains("tampered object"), "got: {err}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn snapshot_from_git_ref_rejects_bad_ref_and_invalid_layouts() {
        let dir = tempdir("git_bad_ref");
        git(&dir, &["init", "-q", "-b", "main"]);
        git(&dir, &["config", "user.email", "test@example.com"]);
        git(&dir, &["config", "user.name", "Binaric Test"]);
        git(&dir, &["config", "commit.gpgsign", "false"]);

        let store = crate::store::Store::open(dir.join(".binaric")).unwrap();
        store.init_v2().unwrap();
        let c1 = pure_i64_root(1);
        let h1 = store.put(&c1).unwrap();
        store.bind_name("root", h1).unwrap();
        git(&dir, &["add", ".binaric"]);
        git(&dir, &["commit", "-q", "-m", "v1"]);

        // Nonexistent ref and flag-like ref fail loudly.
        assert!(snapshot_from_git_ref(&dir, "refs/heads/nonexistent", ".binaric").is_err());
        assert!(snapshot_from_git_ref(&dir, "--all", ".binaric").is_err());

        // Mixed layout (both manifest.json and format.json) refused.
        let mf_path = dir.join(".binaric/manifest.json");
        std::fs::write(&mf_path, br#"{"hash_version":3,"names":{}}"#).unwrap();
        git(&dir, &["add", ".binaric"]);
        git(&dir, &["commit", "-q", "-m", "mixed"]);
        let err = snapshot_from_git_ref(&dir, "HEAD", ".binaric").unwrap_err();
        assert!(err.contains("mixed store layout"), "got: {err}");
        std::fs::remove_file(&mf_path).unwrap();

        // Uppercase hex in .ref refused.
        let ref_path = dir.join(".binaric/names/root.ref");
        std::fs::write(&ref_path, format!("{}\n", h1.to_hex().to_ascii_uppercase())).unwrap();
        git(&dir, &["add", "-A", ".binaric"]);
        git(&dir, &["commit", "-q", "-m", "uppercase_ref"]);
        let err = snapshot_from_git_ref(&dir, "HEAD", ".binaric").unwrap_err();
        assert!(err.contains("invalid .ref content"), "got: {err}");

        // Restore valid .ref, write unsupported hash_version in format.json -> refused.
        std::fs::write(&ref_path, format!("{}\n", h1.to_hex())).unwrap();
        std::fs::write(
            dir.join(".binaric/format.json"),
            br#"{"store_layout":2,"hash_version":999}"#,
        )
        .unwrap();
        git(&dir, &["add", "-A", ".binaric"]);
        git(&dir, &["commit", "-q", "-m", "bad_version"]);
        let err = snapshot_from_git_ref(&dir, "HEAD", ".binaric").unwrap_err();
        assert!(err.contains("hash_version 999"), "got: {err}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn annotate_sexpr_preserves_utf8_literals() {
        let c = pure_i64_root(7);
        let h = SubgraphHash(c.hash);
        let names = BTreeMap::from([(h, "helper".to_string())]);
        let input = format!("(call #{} \"héllo 🚀\")", h.to_hex());
        let out = annotate_sexpr(&input, &names);
        assert_eq!(out, "(call @helper \"héllo 🚀\")");
    }

    #[test]
    fn blast_radius_flags_removed_callee_and_diverged_aliases() {
        // Case A: caller references a removed subgraph hash.
        let c_rem = pure_i64_root(1);
        let h_rem = SubgraphHash(c_rem.hash);
        let caller_orphaned = make_caller(
            EffectMask::PURE,
            h_rem,
            vec![Type::I64],
            vec![Type::I64],
            EffectMask::PURE,
        );
        let h_caller = SubgraphHash(caller_orphaned.hash);
        let old_rem = snap(
            BTreeMap::from([("rem".to_string(), h_rem), ("caller".to_string(), h_caller)]),
            BTreeMap::from([(h_rem, c_rem), (h_caller, caller_orphaned.clone())]),
        );
        let new_rem = snap(
            BTreeMap::from([("caller".to_string(), h_caller)]),
            BTreeMap::from([(h_caller, caller_orphaned)]),
        );
        let rep_rem = diff(&old_rem, &new_rem, &DiffOptions::default()).unwrap();
        assert!(
            rep_rem.blast_radius.iter().any(|b| {
                b.kind == BlastKind::Unpropagated && b.reason.contains("removed subgraph")
            }),
            "blast_radius: {:?}",
            rep_rem.blast_radius
        );

        // Case B: two aliases diverge from the same old hash (`a` -> h_new1, `b` -> h_new2).
        let c_old = pure_i64_root(10);
        let h_old = SubgraphHash(c_old.hash);
        let c_new1 = pure_i64_root(11);
        let h_new1 = SubgraphHash(c_new1.hash);
        let c_new2 = pure_i64_root(12);
        let h_new2 = SubgraphHash(c_new2.hash);
        let stale_caller = make_caller(
            EffectMask::PURE,
            h_old,
            vec![Type::I64],
            vec![Type::I64],
            EffectMask::PURE,
        );
        let mismatched_1 = make_caller(
            EffectMask::IO,
            h_new1,
            vec![Type::I64],
            vec![Type::I64],
            EffectMask::IO,
        );

        let old_div = snap(
            BTreeMap::from([("a".to_string(), h_old), ("b".to_string(), h_old)]),
            BTreeMap::from([(h_old, c_old)]),
        );
        let new_div = snap(
            BTreeMap::from([("a".to_string(), h_new1), ("b".to_string(), h_new2)]),
            BTreeMap::from([
                (h_new1, c_new1),
                (h_new2, c_new2),
                (SubgraphHash(stale_caller.hash), stale_caller),
                (SubgraphHash(mismatched_1.hash), mismatched_1),
            ]),
        );
        let rep_div = diff(&old_div, &new_div, &DiffOptions::default()).unwrap();
        let unprop = rep_div
            .blast_radius
            .iter()
            .find(|b| b.kind == BlastKind::Unpropagated)
            .expect("expected unpropagated finding");
        assert!(
            unprop.reason.contains(&hex(&h_new1)[..12])
                && unprop.reason.contains(&hex(&h_new2)[..12]),
            "expected both diverged hashes in reason, got: {}",
            unprop.reason
        );
        assert!(
            rep_div
                .blast_radius
                .iter()
                .any(|b| b.kind == BlastKind::AnnotationMismatch),
            "expected mismatch on h_new1 not overwritten by h_new2: {:?}",
            rep_div.blast_radius
        );
    }

    #[test]
    fn effect_delta_reports_added_and_removed_contracts() {
        let old = single_name("root", &pure_i64_root(1));
        let new = single_name("root", &io_root());

        let rep_add = diff(&old, &new, &DiffOptions::default()).unwrap();
        let d_add = &rep_add.effect_deltas[0];
        assert!(
            !d_add.contracts_added.is_empty(),
            "expected contracts_added: {d_add:?}"
        );
        assert!(d_add.contracts_removed.is_empty());

        let rep_rem = diff(&new, &old, &DiffOptions::default()).unwrap();
        let d_rem = &rep_rem.effect_deltas[0];
        assert!(d_rem.contracts_added.is_empty());
        assert_eq!(d_rem.contracts_removed, d_add.contracts_added);
    }

    fn tempdir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "binaric_diff_test_{label}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn git(dir: &std::path::Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .expect("failed to spawn git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}
