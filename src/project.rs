// Copyright (c) 2026 Creative Artistic Technology Camp

//! Project manifest (`binaric.json`) and `binaric project check|test|build|import-dir|export-sexpr`.
//!
//! Zero new dependencies: the manifest is plain `serde_json`, effect names parse through the
//! same strict table used by `cloud`/`device`, and builds reuse `Bundle`, `compile_to_bytecode`
//! and `compile_to_native`. Builds never mutate `.binaric/` and never sign.

use crate::advisory::{Enforcement, EntryRoot, Report};
use crate::bundle::{derive_root_imports, Bundle};
use crate::bytecode::{compile_to_bytecode, vm_exec};
use crate::cloud::{
    audit_cloud_function, check_policy, enforce_crypto_profile, format_effect_names, CryptoProfile,
};
use crate::device::DevicePolicy;
use crate::hash::{canonicalize_and_hash, CommittedProgram};
use crate::interp::{exec_with_resolver, HostArg, HostResult, RecordingHost};
use crate::ir::{EffectMask, ResourceId, SubgraphHash, Type};
use crate::llvm::{compile_to_native_with_options, LlvmEmitOptions};
use crate::sexpr::{
    parse_program_with_debug_info, print_program, CallTargetResolver, ResolvedCallTarget,
};
use crate::store::Store;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

const SCHEMA_VERSION: u32 = 1;
const DEFAULT_FUEL: u64 = 10_000;
/// Both engines recurse on the Rust stack, so a test thread gets what a main thread usually has.
const TEST_STACK: usize = 8 << 20;

fn default_store() -> String {
    ".binaric".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectTargetKind {
    Bundle,
    Birc,
    Elf,
}

impl ProjectTargetKind {
    fn as_str(self) -> &'static str {
        match self {
            ProjectTargetKind::Bundle => "bundle",
            ProjectTargetKind::Birc => "birc",
            ProjectTargetKind::Elf => "elf",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProjectTarget {
    pub kind: ProjectTargetKind,
    #[serde(default)]
    pub roots: Vec<String>,
    #[serde(default)]
    pub root: Option<String>,
    #[serde(default)]
    pub out: Option<String>,
    #[serde(default)]
    pub deny_effects: Vec<String>,
    #[serde(default)]
    pub allow_effects: Vec<String>,
    #[serde(default)]
    pub policy: Option<String>,
    /// `elf` only: link without symbols and debug info.
    #[serde(default)]
    pub strip: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProjectTest {
    pub name: String,
    pub root: String,
    #[serde(default)]
    pub args: Vec<serde_json::Value>,
    #[serde(default)]
    pub cli_args: Option<Vec<String>>,
    #[serde(default)]
    pub expect_bool: Option<bool>,
    #[serde(default)]
    pub expect_i64: Option<i64>,
    #[serde(default)]
    pub expect_str: Option<String>,
    /// Expected bytes in hex: `6162`, `0x6162` or `#x"6162"`.
    #[serde(default)]
    pub expect_bytes: Option<String>,
    /// Expected bytes as UTF-8 text.
    #[serde(default)]
    pub expect_bytes_utf8: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProjectDep {
    /// Pinned selector `<author_fp>/<name>[@<seq>]`.
    pub package: String,
    /// Import namespace; defaults to the package name.
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub indexes: Vec<String>,
    #[serde(default)]
    pub mirrors: Vec<String>,
    #[serde(default)]
    pub catalog_trust: Vec<String>,
    #[serde(default)]
    pub author_trust: Vec<String>,
    #[serde(default)]
    pub tls_ca: Option<String>,
    #[serde(default)]
    pub allow_licenses: Vec<String>,
    #[serde(default)]
    pub deny_licenses: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProjectManifest {
    pub schema_version: u32,
    pub name: String,
    #[serde(default = "default_store")]
    pub store: String,
    pub roots: BTreeMap<String, String>,
    #[serde(default)]
    pub targets: BTreeMap<String, ProjectTarget>,
    #[serde(default)]
    pub tests: Vec<ProjectTest>,
    #[serde(default, rename = "pkg-deps")]
    pub pkg_deps: Vec<ProjectDep>,
    #[serde(default)]
    pub license: Option<String>,
    #[serde(default)]
    pub copyright: Vec<String>,
}

/// Reads and validates a `binaric.json` manifest.
pub fn load_manifest(path: &Path) -> Result<ProjectManifest, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    // PowerShell and Notepad may put a byte order mark in front.
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text).to_string();
    let manifest: ProjectManifest = serde_json::from_str(&text).map_err(|e| {
        if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(&text)
        {
            if matches!(map.get("roots"), Some(serde_json::Value::Array(_)))
                || matches!(map.get("targets"), Some(serde_json::Value::Array(_)))
            {
                return format!(
                    "failed to parse '{}': 'roots' and 'targets' must be JSON objects (maps), not arrays (e.g. \"roots\": {{\"main\": \"main\"}}, \"targets\": {{}})",
                    path.display()
                );
            }
        }
        format!("failed to parse '{}': {e}", path.display())
    })?;
    if manifest.schema_version != SCHEMA_VERSION {
        return Err(format!(
            "unsupported schema_version {} in '{}' (expected {SCHEMA_VERSION})",
            manifest.schema_version,
            path.display()
        ));
    }
    if let Some(license) = &manifest.license {
        crate::license::validate_spdx_license(license)?;
    }
    if !manifest.copyright.is_empty() {
        crate::license::validate_copyright(&manifest.copyright)?;
    }
    for test in &manifest.tests {
        check_test_expectations(test).map_err(|e| format!("'{}': {e}", path.display()))?;
    }
    for dep in &manifest.pkg_deps {
        crate::license::validate_policy_ids(&dep.allow_licenses, "--allow-license")?;
        crate::license::validate_policy_ids(&dep.deny_licenses, "--deny-license")?;
    }
    crate::advisory::SecurityConfig::from_manifest_json(&text)
        .map_err(|e| format!("'{}': {e}", path.display()))?;
    Ok(manifest)
}

/// Directory that relative paths in the manifest (`store`, `out`, `policy`) resolve against.
pub fn project_base_dir(manifest_path: &Path) -> PathBuf {
    manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

fn parse_effect_name(name: &str) -> Result<EffectMask, String> {
    match name.trim().to_ascii_lowercase().as_str() {
        "pure" => Ok(EffectMask::PURE),
        "io" => Ok(EffectMask::IO),
        "kv" => Ok(EffectMask::KV),
        "secret" => Ok(EffectMask::SECRET),
        "clock" => Ok(EffectMask::CLOCK),
        "http" => Ok(EffectMask::HTTP),
        "fs" => Ok(EffectMask::FS),
        "net" => Ok(EffectMask::NET),
        "crypto" => Ok(EffectMask::CRYPTO),
        "hw" => Ok(EffectMask::HW),
        "raw" => Ok(EffectMask::RAW),
        "sched" => Ok(EffectMask::SCHED),
        "proc" => Ok(EffectMask::PROC),
        "env" => Ok(EffectMask::ENV),
        "ui" => Ok(EffectMask::UI),
        "clipboard" => Ok(EffectMask::CLIPBOARD),
        "trust" => Ok(EffectMask::TRUST),
        other => Err(format!(
            "unknown effect name '{other}' (expected pure, io, kv, secret, clock, http, fs, net, crypto, hw, raw, sched, proc, env, ui, clipboard, trust)"
        )),
    }
}

fn parse_effect_list(names: &[String]) -> Result<EffectMask, String> {
    let mut mask = EffectMask::PURE;
    for n in names {
        mask = mask.union(parse_effect_name(n)?);
    }
    Ok(mask)
}

/// Maps a target's `roots[]` / `root` to `(project_root_key, store_name)` pairs through the
/// top-level `roots` map. A referenced project-root key that is absent is a hard error.
fn target_root_store_names(
    manifest: &ProjectManifest,
    target: &ProjectTarget,
    target_name: &str,
) -> Result<Vec<(String, String)>, String> {
    if target.strip && target.kind != ProjectTargetKind::Elf {
        return Err(format!(
            "target '{target_name}' ({}) sets \"strip\": true, which applies only to \"elf\" targets",
            target.kind.as_str()
        ));
    }
    let keys: Vec<&str> = match target.kind {
        ProjectTargetKind::Bundle => {
            if !target.roots.is_empty() && target.root.is_some() {
                return Err(format!(
                    "target '{target_name}' (bundle) uses \"roots\", not \"root\""
                ));
            }
            if target.roots.is_empty() {
                return Err(format!(
                    "target '{target_name}' (bundle) requires a non-empty \"roots\" list"
                ));
            }
            if target.roots.iter().any(|r| r == "*") {
                if target.roots.len() != 1 {
                    return Err(format!(
                        "target '{target_name}' (bundle) cannot combine \"*\" with explicit root names"
                    ));
                }
                if manifest.roots.is_empty() {
                    return Err(format!(
                        "target '{target_name}' (bundle) uses \"roots\": [\"*\"], but manifest \"roots\" is empty"
                    ));
                }
                return Ok(manifest
                    .roots
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect());
            }
            target.roots.iter().map(String::as_str).collect()
        }
        ProjectTargetKind::Birc | ProjectTargetKind::Elf => {
            if !target.roots.is_empty() {
                return Err(format!(
                    "target '{target_name}' ({}) uses \"root\", not \"roots\"",
                    target.kind.as_str()
                ));
            }
            let root = target.root.as_deref().ok_or_else(|| {
                format!(
                    "target '{target_name}' ({}) requires a single \"root\"",
                    target.kind.as_str()
                )
            })?;
            vec![root]
        }
    };

    let mut out = Vec::with_capacity(keys.len());
    for key in keys {
        let store_name = manifest.roots.get(key).ok_or_else(|| {
            format!("target '{target_name}' references missing roots key '{key}'")
        })?;
        out.push((key.to_string(), store_name.clone()));
    }
    Ok(out)
}

#[derive(Serialize)]
struct TargetCheckResult {
    target: String,
    kind: String,
    status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    detail: String,
}

#[derive(Serialize)]
struct ProjectCheckReport {
    name: String,
    store: String,
    targets: Vec<TargetCheckResult>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    root_errors: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    strict_findings: Vec<StrictFinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    advisories: Option<Report>,
}

#[derive(Serialize)]
struct StrictFinding {
    kind: &'static str,
    caller_hash: String,
    caller_name: Option<String>,
    target_hash: String,
    reason: String,
}

/// `binaric project check [path] [--strict]`.
pub fn project_check(
    manifest: &ProjectManifest,
    base_dir: &Path,
    strict: bool,
) -> Result<(), String> {
    project_check_with_profile(manifest, base_dir, strict, CryptoProfile::Default)
}

/// [`project_check`] plus a crypto-hygiene `profile` (`--profile cnsa-2.0`) applied to every
/// target's roots across their whole call closure.
pub fn project_check_with_profile(
    manifest: &ProjectManifest,
    base_dir: &Path,
    strict: bool,
    profile: CryptoProfile,
) -> Result<(), String> {
    project_check_enforced(manifest, base_dir, strict, profile, None)
}

/// [`project_check_with_profile`] plus advisory enforcement over the closure of every
/// manifest root and test root.
pub fn project_check_enforced(
    manifest: &ProjectManifest,
    base_dir: &Path,
    strict: bool,
    profile: CryptoProfile,
    enforcement: Option<&Enforcement>,
) -> Result<(), String> {
    let store = Store::open(base_dir.join(&manifest.store)).map_err(|e| e.to_string())?;
    let known_names: BTreeMap<SubgraphHash, String> = store
        .list_names()
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|(name, hash)| (hash, name))
        .collect();

    let mut targets = Vec::new();
    let mut root_errors = Vec::new();
    let mut failed = 0usize;

    for (proj_key, store_name) in &manifest.roots {
        if let Err(msg) = validate_root_link(&store, store_name) {
            failed += 1;
            root_errors.push(format!(
                "root '{proj_key}' -> store name '{store_name}': {msg}"
            ));
        }
    }
    for test in &manifest.tests {
        let store_name = manifest.roots.get(&test.root).unwrap_or(&test.root);
        if let Err(msg) = validate_root_link(&store, store_name) {
            failed += 1;
            root_errors.push(format!(
                "test '{}' root '{}' (store name '{store_name}'): {msg}",
                test.name, test.root
            ));
        }
    }

    for (target_name, target) in &manifest.targets {
        let result = check_one_target(
            manifest,
            base_dir,
            target_name,
            target,
            &store,
            &known_names,
            profile,
        );
        match result {
            Ok(()) => targets.push(TargetCheckResult {
                target: target_name.clone(),
                kind: target.kind.as_str().to_string(),
                status: "PASS".to_string(),
                detail: String::new(),
            }),
            Err(msg) => {
                failed += 1;
                targets.push(TargetCheckResult {
                    target: target_name.clone(),
                    kind: target.kind.as_str().to_string(),
                    status: "FAIL".to_string(),
                    detail: msg,
                });
            }
        }
    }

    let mut strict_findings = Vec::new();
    if strict {
        strict_findings = strict_check(manifest, &store)?;
        if !strict_findings.is_empty() {
            failed += strict_findings.len();
        }
    }

    let advisories = match enforcement {
        Some(enforcement) => {
            let roots = entry_roots(manifest, &store);
            match enforcement.evaluate_store(&roots, &store) {
                Ok(report) => {
                    failed += report.blocking_count();
                    Some(report)
                }
                Err(e) => {
                    failed += 1;
                    root_errors.push(e);
                    None
                }
            }
        }
        None => None,
    };

    if let Some(report) = &advisories {
        let text = report.render();
        if !text.is_empty() {
            eprintln!("{text}");
        }
    }

    let report = ProjectCheckReport {
        name: manifest.name.clone(),
        store: manifest.store.clone(),
        targets,
        root_errors,
        strict_findings,
        advisories,
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
    );

    if failed > 0 {
        return Err(format!("project check failed: {failed} violation(s)"));
    }
    Ok(())
}

/// The manifest's roots and test roots that resolve in `store`, one per cell.
pub fn entry_roots(manifest: &ProjectManifest, store: &Store) -> Vec<EntryRoot> {
    let tests = manifest
        .tests
        .iter()
        .map(|t| manifest.roots.get(&t.root).unwrap_or(&t.root));
    let mut roots: BTreeMap<SubgraphHash, EntryRoot> = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for name in manifest.roots.values().chain(tests) {
        if !seen.insert(name) {
            continue;
        }
        let Ok(committed) = store.resolve_name(name).and_then(|h| store.get(h)) else {
            continue;
        };
        roots
            .entry(SubgraphHash(committed.hash))
            .and_modify(|r| r.name = format!("{}, {name}", r.name))
            .or_insert_with(|| EntryRoot::new(name.as_str(), &committed));
    }
    roots.into_values().collect()
}

fn validate_root_link(store: &Store, store_name: &str) -> Result<(), String> {
    let hash = store.resolve_name(store_name).map_err(|e| e.to_string())?;
    let committed = store.get(hash).map_err(|e| e.to_string())?;
    let _ = derive_root_imports(&committed, store).map_err(|e| format!("broken callee: {e}"))?;
    Ok(())
}

fn check_one_target(
    manifest: &ProjectManifest,
    base_dir: &Path,
    target_name: &str,
    target: &ProjectTarget,
    store: &Store,
    known_names: &BTreeMap<SubgraphHash, String>,
    profile: CryptoProfile,
) -> Result<(), String> {
    let roots = target_root_store_names(manifest, target, target_name)?;

    // Resolve each root cleanly (decode + verify) and link transitively (zero broken callees).
    let mut committed_roots: Vec<(String, CommittedProgram)> = Vec::with_capacity(roots.len());
    for (proj_key, store_name) in &roots {
        let hash = store
            .resolve_name(store_name)
            .map_err(|e| format!("root '{proj_key}' -> store name '{store_name}': {e}"))?;
        let committed = store
            .get(hash)
            .map_err(|e| format!("root '{proj_key}' ({store_name}): {e}"))?;
        let _ = derive_root_imports(&committed, store)
            .map_err(|e| format!("root '{proj_key}' ({store_name}): broken callee: {e}"))?;
        enforce_crypto_profile(
            &committed,
            Some(store_name),
            store,
            Some(known_names),
            profile,
        )
        .map_err(|e| format!("root '{proj_key}' ({store_name}): {e}"))?;
        committed_roots.push((store_name.clone(), committed));
    }

    match target.kind {
        ProjectTargetKind::Bundle => {
            let deny = parse_effect_list(&target.deny_effects)?;
            let allow = if target.allow_effects.is_empty() {
                None
            } else {
                Some(parse_effect_list(&target.allow_effects)?)
            };
            for (store_name, committed) in &committed_roots {
                let cbom = audit_cloud_function(
                    committed,
                    Some(store_name.as_str()),
                    store,
                    Some(known_names),
                )?;
                check_policy(&cbom, allow, deny)
                    .map_err(|e| format!("root '{store_name}': {e}"))?;
            }
        }
        ProjectTargetKind::Birc => {
            let policy_rel = target.policy.as_deref().ok_or_else(|| {
                format!("target '{target_name}' (birc) requires a \"policy\" path")
            })?;
            let policy_path = base_dir.join(policy_rel);
            let mut policy = DevicePolicy::load(&policy_path)
                .map_err(|e| format!("policy '{policy_rel}': {e}"))?;
            // `project check` validates the unsigned store closure's effects/caps/pins;
            // signatures are checked separately on signed `.bota`/`.bnr` artifacts.
            policy.require_signed = false;
            let store_names: Vec<String> = committed_roots.iter().map(|(n, _)| n.clone()).collect();
            let (_raw, bundle) = Bundle::export_from_store(store, &store_names, false, None)
                .map_err(|e| e.to_string())?;
            let report = policy.check_bundle(&bundle);
            if !report.accepted() {
                return Err(format!(
                    "device policy REJECT (code {}): {}",
                    report.code(),
                    serde_json::to_string(&report).unwrap_or_default()
                ));
            }
        }
        ProjectTargetKind::Elf => {
            if !target.deny_effects.is_empty() || !target.allow_effects.is_empty() {
                let deny = parse_effect_list(&target.deny_effects)?;
                let allow = if target.allow_effects.is_empty() {
                    None
                } else {
                    Some(parse_effect_list(&target.allow_effects)?)
                };
                for (store_name, committed) in &committed_roots {
                    let cbom = audit_cloud_function(
                        committed,
                        Some(store_name.as_str()),
                        store,
                        Some(known_names),
                    )?;
                    check_policy(&cbom, allow, deny)
                        .map_err(|e| format!("root '{store_name}': {e}"))?;
                }
            }
        }
    }
    Ok(())
}

/// Walk every root's transitive closure and flag superseded (unpropagated) call targets and
/// annotation-mismatched call sites.
fn strict_check(manifest: &ProjectManifest, store: &Store) -> Result<Vec<StrictFinding>, String> {
    let mf = store.load_manifest().map_err(|e| e.to_string())?;
    let mut superseded: BTreeMap<SubgraphHash, String> = BTreeMap::new();
    for (name, hist) in &mf.history {
        if let Some(cur) = mf.names.get(name) {
            for h in hist {
                if *h != *cur {
                    superseded.entry(*h).or_insert_with(|| name.clone());
                }
            }
        }
    }

    // Collect the reachable object set from every target root, standalone root, and test root.
    let mut queue: Vec<SubgraphHash> = Vec::new();
    for target in manifest.targets.values() {
        let roots = match target.kind {
            ProjectTargetKind::Bundle => target.roots.clone(),
            ProjectTargetKind::Birc | ProjectTargetKind::Elf => {
                target.root.iter().cloned().collect()
            }
        };
        for key in roots {
            if let Some(store_name) = manifest.roots.get(&key) {
                if let Ok(hash) = store.resolve_name(store_name) {
                    queue.push(hash);
                }
            }
        }
    }
    for store_name in manifest.roots.values() {
        if let Ok(hash) = store.resolve_name(store_name) {
            queue.push(hash);
        }
    }
    for test in &manifest.tests {
        let store_name = manifest.roots.get(&test.root).unwrap_or(&test.root);
        if let Ok(hash) = store.resolve_name(store_name) {
            queue.push(hash);
        }
    }

    let mut reachable: BTreeSet<SubgraphHash> = BTreeSet::new();
    while let Some(hash) = queue.pop() {
        if !reachable.insert(hash) {
            continue;
        }
        let committed = store.get(hash).map_err(|e| e.to_string())?;
        queue.extend(committed.program.call_targets());
    }

    let mut name_map: BTreeMap<SubgraphHash, String> = BTreeMap::new();
    for (name, hash) in &mf.names {
        name_map.entry(*hash).or_insert_with(|| name.clone());
    }

    let mut findings = Vec::new();
    for caller_hash in &reachable {
        let caller = store.get(*caller_hash).map_err(|e| e.to_string())?;
        for node in caller.program.nodes.values() {
            let Some(target) = node.kind.subgraph_target() else {
                continue;
            };
            if let Some(name) = superseded.get(&target) {
                findings.push(StrictFinding {
                    kind: "unpropagated",
                    caller_hash: caller_hash.to_hex(),
                    caller_name: name_map.get(caller_hash).cloned(),
                    target_hash: target.to_hex(),
                    reason: format!("calls/spawns superseded hash of '{name}'"),
                });
                continue;
            }
            // Annotation mismatch: compare the call site's annotation to the callee's body.
            let callee = match store.get(target) {
                Ok(c) => c,
                Err(_) => continue,
            };
            let callee_body = callee.program.regions.get(&callee.program.body);
            let callee_args = callee_body.map(|b| b.args.clone()).unwrap_or_default();
            let callee_results = callee_body.map(|b| b.results.clone()).unwrap_or_default();
            let callee_declared = callee.program.declared_effects;
            let mut problems: Vec<&'static str> = Vec::new();
            match &node.kind {
                crate::ir::NodeKind::Call {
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
                crate::ir::NodeKind::Spawn {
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
                findings.push(StrictFinding {
                    kind: "annotation-mismatch",
                    caller_hash: caller_hash.to_hex(),
                    caller_name: name_map.get(caller_hash).cloned(),
                    target_hash: target.to_hex(),
                    reason: format!("calls/spawns with mismatched {}", problems.join(", ")),
                });
            }
        }
    }
    Ok(findings)
}

#[derive(Serialize)]
struct TestResult {
    name: String,
    root: String,
    status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    detail: String,
    results: Vec<String>,
}

#[derive(Serialize)]
struct ProjectTestReport {
    name: String,
    tests: Vec<TestResult>,
}

/// How many tests `project test` runs at once unless told otherwise: one per CPU.
pub fn default_test_jobs() -> usize {
    std::thread::available_parallelism().map_or(1, usize::from)
}

/// [`project_test_with_options`] with the default fuel and one job per CPU.
pub fn project_test(manifest: &ProjectManifest, base_dir: &Path) -> Result<(), String> {
    project_test_with_options(manifest, base_dir, DEFAULT_FUEL, default_test_jobs())
}

/// `binaric project test [path] [--fuel <n>] [--jobs <n>]`. Each test gets `fuel` steps per
/// engine and a fresh host; the report lists tests in manifest order whatever `jobs` is.
pub fn project_test_with_options(
    manifest: &ProjectManifest,
    base_dir: &Path,
    fuel: u64,
    jobs: usize,
) -> Result<(), String> {
    if jobs == 0 {
        return Err("project test needs at least 1 job".to_string());
    }
    for test in &manifest.tests {
        check_test_expectations(test)?;
    }
    let store = Store::open(base_dir.join(&manifest.store)).map_err(|e| e.to_string())?;
    let tests = run_tests(&store, manifest, fuel, jobs)?;
    let failed = tests.iter().filter(|t| t.status == "FAIL").count();

    let report = ProjectTestReport {
        name: manifest.name.clone(),
        tests,
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
    );

    if failed > 0 {
        return Err(format!("project test failed: {failed} test(s)"));
    }
    Ok(())
}

/// Runs every manifest test on up to `jobs` threads. Results are in manifest order.
fn run_tests(
    store: &Store,
    manifest: &ProjectManifest,
    fuel: u64,
    jobs: usize,
) -> Result<Vec<TestResult>, String> {
    let next = AtomicUsize::new(0);
    let worker = || {
        let mut done = Vec::new();
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(test) = manifest.tests.get(i) else {
                return done;
            };
            done.push((i, test_result(store, manifest, test, fuel)));
        }
    };
    let mut done = Vec::with_capacity(manifest.tests.len());
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for i in 0..jobs.min(manifest.tests.len()).max(1) {
            let handle = std::thread::Builder::new()
                .name(format!("binaric-test-{i}"))
                .stack_size(TEST_STACK)
                .spawn_scoped(scope, worker)
                .map_err(|e| format!("start test thread: {e}"))?;
            handles.push(handle);
        }
        for handle in handles {
            match handle.join() {
                Ok(results) => done.extend(results),
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
        Ok::<(), String>(())
    })?;
    done.sort_by_key(|(i, _)| *i);
    Ok(done.into_iter().map(|(_, result)| result).collect())
}

fn test_result(
    store: &Store,
    manifest: &ProjectManifest,
    test: &ProjectTest,
    fuel: u64,
) -> TestResult {
    let (status, detail, results) = match run_one_test(store, manifest, test, fuel) {
        Ok(results) => ("PASS", String::new(), results),
        Err(msg) => ("FAIL", msg, Vec::new()),
    };
    TestResult {
        name: test.name.clone(),
        root: test.root.clone(),
        status: status.to_string(),
        detail,
        results,
    }
}

fn check_test_expectations(test: &ProjectTest) -> Result<(), String> {
    if test.expect_bytes.is_some() && test.expect_bytes_utf8.is_some() {
        return Err(format!(
            "test '{}' sets both \"expect_bytes\" (hex) and \"expect_bytes_utf8\" (text); use one",
            test.name
        ));
    }
    Ok(())
}

fn run_one_test(
    store: &Store,
    manifest: &ProjectManifest,
    test: &ProjectTest,
    fuel: u64,
) -> Result<Vec<String>, String> {
    let store_name = manifest
        .roots
        .get(&test.root)
        .cloned()
        .unwrap_or_else(|| test.root.clone());
    let hash = store
        .resolve_name(&store_name)
        .map_err(|e| format!("root '{store_name}': {e}"))?;
    let committed = store.get(hash).map_err(|e| e.to_string())?;
    let body = committed
        .program
        .regions
        .get(&committed.program.body)
        .ok_or_else(|| format!("root '{store_name}' missing body region"))?;
    let arg_types = body.args.clone();

    let has_args_cap = arg_types
        .iter()
        .any(|ty| matches!(ty, Type::Cap(ResourceId::Args)));
    let has_other_cap = arg_types.iter().any(
        |ty| matches!(ty, Type::Cap(res) if !matches!(res, ResourceId::Args | ResourceId::Exit)),
    );

    let (host_args, prog_args): (Vec<HostArg>, Vec<Vec<u8>>) = match test.cli_args {
        Some(ref cli_args) => {
            if has_other_cap {
                return Err(
                    "capability arguments other than (cap args) and (cap exit) are not grantable in project tests (schema_version 1 default-deny)"
                        .to_string(),
                );
            }
            if !has_args_cap {
                return Err(format!(
                    "test '{}' sets 'cli_args' but root '{store_name}' does not take (cap args)",
                    test.name
                ));
            }
            let non_cap_types: Vec<&Type> = arg_types
                .iter()
                .filter(|ty| !matches!(ty, Type::Cap(_)))
                .collect();
            if test.args.len() != non_cap_types.len() {
                return Err(format!(
                    "root '{store_name}' expects {} non-cap argument(s) ({non_cap_types:?}) plus cli_args for (cap args), test declares {}",
                    non_cap_types.len(),
                    test.args.len()
                ));
            }
            let mut built = Vec::with_capacity(arg_types.len());
            let mut cursor = 0usize;
            for ty in &arg_types {
                match ty {
                    Type::Cap(res @ (ResourceId::Args | ResourceId::Exit)) => {
                        built.push(HostArg::Cap(res.clone()));
                    }
                    other => {
                        built.push(parse_test_arg(&test.args[cursor], other, cursor)?);
                        cursor += 1;
                    }
                }
            }
            let prog_args = cli_args.iter().map(|s| s.as_bytes().to_vec()).collect();
            (built, prog_args)
        }
        None => {
            // `(cap exit)` reaches nothing outside the program, so it is granted without an entry
            // in "args".
            let is_exit = |ty: &Type| matches!(ty, Type::Cap(ResourceId::Exit));
            let wanted = arg_types.iter().filter(|ty| !is_exit(ty)).count();
            if test.args.len() != wanted {
                return Err(format!(
                    "root '{store_name}' expects {wanted} argument(s) ({arg_types:?}), test declares {}",
                    test.args.len()
                ));
            }
            let mut declared = test.args.iter().enumerate();
            let built = arg_types
                .iter()
                .map(|ty| {
                    if is_exit(ty) {
                        return Ok(HostArg::Cap(ResourceId::Exit));
                    }
                    let (i, json) = declared.next().expect("counted above");
                    parse_test_arg(json, ty, i)
                })
                .collect::<Result<Vec<_>, String>>()?;
            (built, Vec::new())
        }
    };

    let mut host_interp = RecordingHost::default().with_args(prog_args.clone());
    let interp_results =
        exec_with_resolver(&committed, host_args.clone(), &mut host_interp, store, fuel)
            .map_err(|e| format!("interpreter: {e}"))?;

    let image = compile_to_bytecode(&committed);
    let mut host_vm = RecordingHost::default().with_args(prog_args);
    let birc_results = vm_exec(&image, host_args.clone(), &mut host_vm, store, fuel)
        .map_err(|e| format!("BIRC VM: {e}"))?;

    if interp_results != birc_results {
        return Err(format!(
            "interp != BIRC: interp={:?} birc={:?}",
            format_host_results(&interp_results),
            format_host_results(&birc_results)
        ));
    }

    let first_val = interp_results
        .iter()
        .find(|r| !matches!(r, HostResult::Cap(_)));

    if let Some(expected) = test.expect_bool {
        match first_val {
            Some(HostResult::Bool(v)) if *v == expected => {}
            other => {
                return Err(format!(
                    "expected first result Bool({expected}), got {}",
                    describe_first_result(other)
                ));
            }
        }
    }
    if let Some(expected) = test.expect_i64 {
        match first_val {
            Some(HostResult::I64(v)) if *v == expected => {}
            other => {
                return Err(format!(
                    "expected first result I64({expected}), got {}",
                    describe_first_result(other)
                ));
            }
        }
    }
    if let Some(ref expected) = test.expect_str {
        match first_val {
            Some(HostResult::Str(v)) if v == expected => {}
            other => {
                return Err(format!(
                    "expected first result Str({expected:?}), got {}",
                    describe_first_result(other)
                ));
            }
        }
    }
    if let Some(ref expected_hex) = test.expect_bytes {
        let expected_bytes = decode_hex_bytes(expected_hex)
            .map_err(|e| format!("invalid expect_bytes '{expected_hex}': {e}"))?;
        match first_val {
            Some(HostResult::Bytes(v)) if v == &expected_bytes => {}
            other => {
                return Err(format!(
                    "expected first result Bytes(#x\"{expected_hex}\"), got {}",
                    describe_first_result(other)
                ));
            }
        }
    }

    if let Some(ref expected) = test.expect_bytes_utf8 {
        match first_val {
            Some(HostResult::Bytes(v)) if v == expected.as_bytes() => {}
            other => {
                return Err(format!(
                    "expected first result Bytes({expected:?} as UTF-8), got {}",
                    describe_first_result(other)
                ));
            }
        }
    }

    Ok(format_host_results(&interp_results))
}

fn decode_hex_bytes(raw: &str) -> Result<Vec<u8>, String> {
    let hex = if let Some(rest) = raw.strip_prefix("#x\"") {
        rest.strip_suffix('"')
            .ok_or_else(|| format!("unterminated #x\"...\" bytes literal: '{raw}'"))?
    } else if let Some(rest) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        rest
    } else {
        raw
    };
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(format!("hex byte literal must have even length: '{raw}'"));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).map_err(|e| e.to_string())?;
        let b =
            u8::from_str_radix(s, 16).map_err(|_| format!("invalid hex byte '{s}' in '{raw}'"))?;
        out.push(b);
    }
    Ok(out)
}

fn describe_first_result(r: Option<&HostResult>) -> String {
    match r {
        Some(v) => format_host_result(v),
        None => "no result".to_string(),
    }
}

fn parse_test_arg(json: &serde_json::Value, ty: &Type, idx: usize) -> Result<HostArg, String> {
    match ty {
        Type::I64 => json
            .as_i64()
            .map(HostArg::I64)
            .ok_or_else(|| format!("arg {idx}: expected i64 (JSON number), got {json}")),
        Type::Bool => json
            .as_bool()
            .map(HostArg::Bool)
            .ok_or_else(|| format!("arg {idx}: expected bool (JSON bool), got {json}")),
        Type::Str => json
            .as_str()
            .map(|s| HostArg::Str(s.to_string()))
            .ok_or_else(|| format!("arg {idx}: expected string (JSON string), got {json}")),
        Type::Bytes => json
            .as_str()
            .ok_or_else(|| format!("arg {idx}: expected bytes (JSON string), got {json}"))
            .and_then(|s| {
                if s.starts_with("#x\"") || s.starts_with("0x") || s.starts_with("0X") {
                    decode_hex_bytes(s)
                        .map(HostArg::Bytes)
                        .map_err(|e| format!("arg {idx}: {e}"))
                } else {
                    Ok(HostArg::Bytes(s.as_bytes().to_vec()))
                }
            }),
        Type::Buf => Err(format!("arg {idx}: Buf cannot be a test argument")),
        Type::Cap(ResourceId::Args) => Err(format!(
            "arg {idx}: (cap args) is denied by default in project tests; set \"cli_args\": [...] on the test entry to grant it"
        )),
        Type::Cap(_) => Err(format!(
            "arg {idx}: capability arguments are not grantable in project tests (schema_version 1 default-deny)"
        )),
        Type::Sum(_) => Err(format!(
            "arg {idx}: sum-type arguments are not supported in project tests"
        )),
    }
}

fn format_host_result(r: &HostResult) -> String {
    match r {
        HostResult::I64(v) => format!("I64({v})"),
        HostResult::Bool(b) => format!("Bool({b})"),
        HostResult::Str(s) => format!("Str({s:?})"),
        HostResult::Bytes(b) => format!(
            "Bytes(#x\"{}\")",
            b.iter().map(|x| format!("{x:02x}")).collect::<String>()
        ),
        HostResult::Cap(res) => format!("Cap({res:?})"),
        HostResult::Sum { tag, fields, .. } => {
            let inner: Vec<String> = fields.iter().map(format_host_result).collect();
            format!("Sum({tag}, [{}])", inner.join(", "))
        }
    }
}

fn format_host_results(results: &[HostResult]) -> Vec<String> {
    results.iter().map(format_host_result).collect()
}

#[derive(Debug, Serialize)]
struct BuildTargetResult {
    target: String,
    kind: String,
    output: String,
    bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    roots: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    objects: Option<usize>,
}

#[derive(Serialize)]
struct ProjectBuildReport {
    name: String,
    targets: Vec<BuildTargetResult>,
}

/// `binaric project build [target] [--all]`.
pub fn project_build(
    manifest: &ProjectManifest,
    base_dir: &Path,
    target_filter: Option<&str>,
    all: bool,
) -> Result<(), String> {
    if !all && target_filter.is_none() {
        return Err("usage: binaric project build <target> | --all".to_string());
    }
    let store = Store::open(base_dir.join(&manifest.store)).map_err(|e| e.to_string())?;

    let names: Vec<&String> = if all {
        manifest.targets.keys().collect()
    } else {
        let name = target_filter.expect("checked non-null");
        if !manifest.targets.contains_key(name) {
            return Err(format!(
                "unknown target '{name}' (available: {})",
                manifest
                    .targets
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let (key, _) = manifest
            .targets
            .get_key_value(name)
            .expect("checked contains_key");
        vec![key]
    };

    let mut results = Vec::new();
    for name in names {
        let target = &manifest.targets[name];
        let result = build_one_target(&store, manifest, base_dir, name, target)?;
        results.push(result);
    }

    let report = ProjectBuildReport {
        name: manifest.name.clone(),
        targets: results,
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn resolve_out_path(base_dir: &Path, out_rel: &str) -> PathBuf {
    let p = Path::new(out_rel);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    }
}

fn build_one_target(
    store: &Store,
    manifest: &ProjectManifest,
    base_dir: &Path,
    target_name: &str,
    target: &ProjectTarget,
) -> Result<BuildTargetResult, String> {
    let roots = target_root_store_names(manifest, target, target_name)?;
    let out_rel = target
        .out
        .as_deref()
        .ok_or_else(|| format!("target '{target_name}' requires an \"out\" path"))?;
    let out_path = resolve_out_path(base_dir, out_rel);
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create parent dir for '{out_rel}': {e}"))?;
        }
    }

    match target.kind {
        ProjectTargetKind::Bundle => {
            let store_names: Vec<String> = roots.iter().map(|(_, s)| s.clone()).collect();
            let (raw, bundle) = Bundle::export_from_store(store, &store_names, false, None)
                .map_err(|e| e.to_string())?;
            std::fs::write(&out_path, &raw)
                .map_err(|e| format!("write '{}': {e}", out_path.display()))?;
            Ok(BuildTargetResult {
                target: target_name.to_string(),
                kind: target.kind.as_str().to_string(),
                output: out_path.display().to_string(),
                bytes: raw.len(),
                roots: Some(bundle.roots.len()),
                objects: Some(bundle.index.len()),
            })
        }
        ProjectTargetKind::Birc => {
            let (_, store_name) = &roots[0];
            let hash = store.resolve_name(store_name).map_err(|e| e.to_string())?;
            let committed = store.get(hash).map_err(|e| e.to_string())?;
            let exec_bytes = compile_to_bytecode(&committed).to_exec_bytes();
            std::fs::write(&out_path, &exec_bytes)
                .map_err(|e| format!("write '{}': {e}", out_path.display()))?;
            Ok(BuildTargetResult {
                target: target_name.to_string(),
                kind: target.kind.as_str().to_string(),
                output: out_path.display().to_string(),
                bytes: exec_bytes.len(),
                roots: Some(1),
                objects: None,
            })
        }
        ProjectTargetKind::Elf => {
            let (_, store_name) = &roots[0];
            let hash = store.resolve_name(store_name).map_err(|e| e.to_string())?;
            let committed = store.get(hash).map_err(|e| e.to_string())?;
            let report = compile_to_native_with_options(
                &committed,
                store,
                &out_path,
                LlvmEmitOptions {
                    strip: target.strip,
                    ..LlvmEmitOptions::default()
                },
            )
            .map_err(|e| e.to_string())?;
            Ok(BuildTargetResult {
                target: target_name.to_string(),
                kind: target.kind.as_str().to_string(),
                output: report.output_path.display().to_string(),
                bytes: report.binary_bytes as usize,
                roots: Some(1),
                objects: None,
            })
        }
    }
}

/// The `.sexpr` files of `dir`, and of its subdirectories when `recursive`, in sorted path
/// order. Says on stderr which subdirectories it leaves out.
fn collect_sexpr_files(
    dir: &Path,
    recursive: bool,
    files: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let read_err = |e: std::io::Error| format!("read dir '{}': {e}", dir.display());
    let mut paths = std::fs::read_dir(dir)
        .map_err(read_err)?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(read_err)?;
    paths.sort();
    for path in paths {
        if !path.is_dir() {
            if path.extension().and_then(|e| e.to_str()) == Some("sexpr") {
                files.push(path);
            }
            continue;
        }
        let hidden = path
            .file_name()
            .is_some_and(|n| n.as_encoded_bytes().starts_with(b"."));
        if hidden {
            continue;
        }
        if path.is_symlink() {
            eprintln!(
                "warning: skipped subdirectory '{}' (symlinked directories are not followed)",
                path.display()
            );
        } else if recursive {
            collect_sexpr_files(&path, true, files)?;
        } else {
            eprintln!(
                "warning: skipped subdirectory '{}' (pass --recursive to import subdirectories)",
                path.display()
            );
        }
    }
    Ok(())
}

/// [`project_import_dir_with_options`] without subdirectories.
pub fn project_import_dir(dir: &Path, store: &Store) -> Result<(), String> {
    project_import_dir_with_options(dir, store, false)
}

/// `binaric project import-dir <dir> [--recursive]`: parses a folder of `.sexpr` files in
/// strict callee-before-caller order. A cycle or a missing `@name` callee fails the import; the
/// error lists root causes first (see [`format_import_failures`]). Two files for one cell name
/// fail it before anything is written.
pub fn project_import_dir_with_options(
    dir: &Path,
    store: &Store,
    recursive: bool,
) -> Result<(), String> {
    let mut paths = Vec::new();
    collect_sexpr_files(dir, recursive, &mut paths)?;
    let mut files: Vec<(String, String, PathBuf)> = Vec::with_capacity(paths.len());
    for path in paths {
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("non-UTF-8 filename '{}'", path.display()))?;
        let name = crate::store::decode_history_name(stem).ok_or_else(|| {
            format!(
                "invalid encoded filename stem '{stem}' in '{}'",
                path.display()
            )
        })?;
        let contents = std::fs::read_to_string(&path)
            .map_err(|e| format!("read '{}': {e}", path.display()))?;
        let contents = match contents.strip_prefix('\u{feff}') {
            Some(rest) => rest.to_string(),
            None => contents,
        };
        files.push((name, contents, path));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    if let Some([first, second]) = files.windows(2).find(|w| w[0].0 == w[1].0) {
        return Err(format!(
            "duplicate cell name '{}': both '{}' and '{}' define it",
            first.0,
            first.2.display(),
            second.2.display()
        ));
    }

    let incoming_names: BTreeSet<String> = files.iter().map(|(n, _, _)| n.clone()).collect();

    // Seed resolution from names already bound in the store, excluding incoming files so
    // callers wait for the freshly imported versions of any callees in this batch.
    let mut resolved: BTreeMap<String, ResolvedCallTarget> = BTreeMap::new();
    for (name, hash) in store.list_names().map_err(|e| e.to_string())? {
        if incoming_names.contains(&name) {
            continue;
        }
        let committed = store.get(hash).map_err(|e| e.to_string())?;
        let body = committed
            .program
            .regions
            .get(&committed.program.body)
            .ok_or_else(|| format!("store name '{name}' missing body region"))?;
        resolved.insert(
            name,
            ResolvedCallTarget {
                hash,
                effects: committed.program.declared_effects,
                arg_types: body.args.clone(),
                result_types: body.results.clone(),
            },
        );
    }

    let mut remaining: BTreeSet<usize> = (0..files.len()).collect();
    let mut last_errors: BTreeMap<usize, ImportFailure> = BTreeMap::new();
    let mut imported = 0usize;
    while !remaining.is_empty() {
        let mut progress = false;
        let batch: Vec<usize> = remaining.iter().copied().collect();
        for idx in batch {
            let (name, contents, _) = &files[idx];
            let pending = std::cell::RefCell::new(Vec::new());
            let resolver = ImportResolver {
                store,
                resolved: &resolved,
                incoming_names: &incoming_names,
                pending: &pending,
            };
            let (prog, raw_debug_names, raw_src_locs) =
                match parse_program_with_debug_info(contents, Some(&resolver)) {
                    Ok(res) => res,
                    Err(e) => {
                        // A callee from this batch not imported yet (retried next round),
                        // or a real error in this file.
                        let failure = match pending.into_inner().into_iter().next() {
                            Some(dep) => ImportFailure::Waiting(dep),
                            None => ImportFailure::Error(e.to_string()),
                        };
                        last_errors.insert(idx, failure);
                        continue;
                    }
                };
            let committed = match canonicalize_and_hash(&prog) {
                Ok(c) => c,
                Err(e) => {
                    let msg = match e {
                        crate::hash::HashError::Check(ref ce) => {
                            crate::check::format_check_error_with_debug(
                                &prog,
                                ce,
                                Some(&raw_debug_names),
                                Some(&raw_src_locs),
                            )
                        }
                        other => other.to_string(),
                    };
                    last_errors.insert(idx, ImportFailure::Error(msg));
                    continue;
                }
            };
            // `put` re-validates the closure: a missing callee or a mismatched link fails
            // here, so we only import complete, well-linked subgraphs.
            let hash = match store.put(&committed) {
                Ok(h) => h,
                Err(e) => {
                    last_errors.insert(idx, ImportFailure::Error(e.to_string()));
                    continue;
                }
            };
            let canon_debug = crate::hash::remap_debug_var_names(&committed, &raw_debug_names);
            store
                .save_debug_names(hash, &canon_debug)
                .map_err(|e| format!("save debug names '{name}': {e}"))?;
            store
                .bind_name(name, hash)
                .map_err(|e| format!("bind '{name}': {e}"))?;
            let body = committed
                .program
                .regions
                .get(&committed.program.body)
                .ok_or_else(|| format!("'{name}.sexpr' missing body region"))?;
            resolved.insert(
                name.clone(),
                ResolvedCallTarget {
                    hash,
                    effects: committed.program.declared_effects,
                    arg_types: body.args.clone(),
                    result_types: body.results.clone(),
                },
            );
            remaining.remove(&idx);
            last_errors.remove(&idx);
            imported += 1;
            progress = true;
        }
        if !progress {
            return Err(format_import_failures(&files, &remaining, &last_errors));
        }
    }

    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "imported": imported,
            "store": store.root().display().to_string(),
        }))
        .map_err(|e| e.to_string())?
    );
    Ok(())
}

/// Why a file in `import-dir` did not import (#37).
enum ImportFailure {
    /// The file itself is wrong: parse, type or link error, or an unknown `@name`.
    Error(String),
    /// It calls this not-yet-imported file from the same batch.
    Waiting(String),
}

/// Report an `import-dir` that stopped making progress: root-cause errors first, one per
/// line as `path:line:col: message`, then the files skipped because they call a failed
/// file, then any dependency cycle among the files left.
fn format_import_failures(
    files: &[(String, String, PathBuf)],
    remaining: &BTreeSet<usize>,
    failures: &BTreeMap<usize, ImportFailure>,
) -> String {
    let index_of: BTreeMap<&str, usize> = remaining
        .iter()
        .map(|&i| (files[i].0.as_str(), i))
        .collect();
    let waits_on = |i: usize| match failures.get(&i) {
        Some(ImportFailure::Waiting(dep)) => index_of.get(dep.as_str()).copied(),
        _ => None,
    };

    let mut roots: Vec<String> = Vec::new();
    for &i in remaining {
        if waits_on(i).is_none() {
            let msg = match failures.get(&i) {
                Some(ImportFailure::Error(e)) => e.as_str(),
                Some(ImportFailure::Waiting(dep)) => {
                    roots.push(format!(
                        "{}: calls '@{dep}', which was not imported",
                        files[i].2.display()
                    ));
                    continue;
                }
                None => "not imported",
            };
            roots.push(located_error(&files[i].2, msg));
        }
    }

    // Follow each waiting file's chain to the failed file it ends at, or to a cycle.
    let mut blocked_by: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut cycles: Vec<Vec<usize>> = Vec::new();
    let mut in_cycle: BTreeSet<usize> = BTreeSet::new();
    for &start in remaining {
        if waits_on(start).is_none() {
            continue;
        }
        let mut path = vec![start];
        let mut cur = start;
        let end = loop {
            match waits_on(cur) {
                None => break cur,
                Some(next) => {
                    if let Some(pos) = path.iter().position(|&p| p == next) {
                        let cycle = path[pos..].to_vec();
                        if !cycle.iter().any(|c| in_cycle.contains(c)) {
                            in_cycle.extend(cycle.iter().copied());
                            cycles.push(cycle);
                        }
                        break next;
                    }
                    path.push(next);
                    cur = next;
                }
            }
        };
        if !in_cycle.contains(&start) {
            blocked_by.entry(end).or_default().push(start);
        }
    }

    let mut out = vec![format!(
        "import-dir: {} file(s) not imported",
        remaining.len()
    )];
    out.extend(roots);
    for cycle in &cycles {
        let mut names: Vec<String> = cycle
            .iter()
            .map(|&i| format!("{}.sexpr", files[i].0))
            .collect();
        names.push(names[0].clone());
        out.push(format!("dependency cycle: {}", names.join(" -> ")));
    }
    for (end, waiting) in &blocked_by {
        let names: Vec<String> = waiting
            .iter()
            .map(|&i| format!("{}.sexpr", files[i].0))
            .collect();
        let what = if in_cycle.contains(end) {
            format!("{} (in a cycle)", files[*end].0)
        } else {
            files[*end].0.clone()
        };
        out.push(format!(
            "{} more file(s) were not checked because they call {what}: {}",
            names.len(),
            names.join(", ")
        ));
    }
    out.join("\n")
}

/// `path:line:col: message` for messages carrying a `line L:C:` location (parse and check
/// errors), else `path: message`.
fn located_error(path: &Path, msg: &str) -> String {
    let body = msg.strip_prefix("parse error: ").unwrap_or(msg);
    if let Some(rest) = body.strip_prefix("line ") {
        if let Some((loc, text)) = rest.split_once(": ") {
            if let Some((line, col)) = loc.split_once(':') {
                if line.parse::<u32>().is_ok() && col.parse::<u32>().is_ok() {
                    return format!("{}:{line}:{col}: {text}", path.display());
                }
            }
        }
    }
    format!("{}: {msg}", path.display())
}

/// `binaric project export-sexpr <dir>`: writes human-readable `<name>.sexpr` snapshots.
pub fn project_export_sexpr(dir: &Path, store: &Store) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let names = store.list_names().map_err(|e| e.to_string())?;
    let mut written = 0usize;
    for (name, hash) in names {
        let committed = store.get(hash).map_err(|e| e.to_string())?;
        let sexpr = print_program(&committed.program);
        let fname = format!("{}.sexpr", crate::store::encode_history_name(&name));
        std::fs::write(dir.join(fname), sexpr).map_err(|e| format!("write '{name}.sexpr': {e}"))?;
        written += 1;
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "exported": written,
            "dir": dir.display().to_string(),
        }))
        .map_err(|e| e.to_string())?
    );
    Ok(())
}

/// Collects the exact dead-code-free transitive call closure reachable from `root_hashes`
/// through `NodeKind::Call` / `NodeKind::Spawn` edges.
fn collect_closure(
    store: &Store,
    root_hashes: &[SubgraphHash],
) -> Result<BTreeSet<SubgraphHash>, String> {
    let mut queue: VecDeque<SubgraphHash> = root_hashes.iter().copied().collect();
    let mut reachable: BTreeSet<SubgraphHash> = BTreeSet::new();
    while let Some(hash) = queue.pop_front() {
        if !reachable.insert(hash) {
            continue;
        }
        let committed = store.get(hash).map_err(|e| e.to_string())?;
        queue.extend(committed.program.call_targets());
    }
    Ok(reachable)
}

fn sbom_hash(content: &str) -> serde_json::Value {
    serde_json::json!({ "alg": "BLAKE3", "content": content })
}

fn sbom_property(name: &str, value: String) -> serde_json::Value {
    serde_json::json!({ "name": name, "value": value })
}

/// One deterministic CycloneDX component collected from a joined provenance entry.
struct SbomComponent {
    author_fp: String,
    name: String,
    seq: u64,
    bundle_id: String,
    snapshot_hash: Option<String>,
    license: String,
    copyright: Vec<String>,
    effects: Vec<String>,
    entry_caps: Vec<String>,
    roots: BTreeSet<String>,
}

impl SbomComponent {
    fn to_value(&self) -> serde_json::Value {
        let mut properties = vec![
            sbom_property("binaric:author_fp", self.author_fp.clone()),
            sbom_property("binaric:seq", self.seq.to_string()),
        ];
        if let Some(snapshot) = &self.snapshot_hash {
            properties.push(sbom_property("binaric:snapshot_hash", snapshot.clone()));
        }
        properties.push(sbom_property("binaric:effects", self.effects.join(",")));
        properties.push(sbom_property(
            "binaric:entry_caps",
            self.entry_caps.join(","),
        ));
        properties.push(sbom_property(
            "binaric:roots",
            self.roots.iter().cloned().collect::<Vec<_>>().join(","),
        ));

        let name = self.name.replace('/', "%2F");
        serde_json::json!({
            "type": "library",
            "bom-ref": format!("binaric:{}/{}@{}", self.author_fp, self.name, self.seq),
            "purl": format!("pkg:generic/{}/{name}@{}", self.author_fp, self.seq),
            "name": self.name,
            "version": self.seq.to_string(),
            "licenses": [{ "expression": self.license }],
            "copyright": self.copyright.join("\n"),
            "hashes": [sbom_hash(&self.bundle_id)],
            "properties": properties,
        })
    }
}

/// `binaric project sbom`: emits a deterministic CycloneDX 1.5 JSON SBOM + CBOM for the
/// project's roots and their exact transitive call closure, joined against `.binaric/provenance/`.
pub fn project_sbom(
    manifest: &ProjectManifest,
    base_dir: &Path,
    out_path: &Path,
) -> Result<(), String> {
    let store = Store::open(base_dir.join(&manifest.store)).map_err(|e| e.to_string())?;

    // Resolve every manifest root to its committed store object, derive its effect/cap closure,
    // and seed the transitive call-closure walk.
    let mut root_hashes: BTreeMap<String, SubgraphHash> = BTreeMap::new();
    let mut seed_hashes: Vec<SubgraphHash> = Vec::new();
    let mut effects = EffectMask::PURE;
    let mut entry_caps: BTreeSet<String> = BTreeSet::new();
    for (proj_key, store_name) in &manifest.roots {
        let hash = store
            .resolve_name(store_name)
            .map_err(|e| format!("root '{proj_key}' -> store name '{store_name}': {e}"))?;
        let committed = store
            .get(hash)
            .map_err(|e| format!("root '{proj_key}' ({store_name}): {e}"))?;
        let imports = derive_root_imports(&committed, &store)
            .map_err(|e| format!("root '{proj_key}' ({store_name}): broken callee: {e}"))?;
        effects = effects.union(imports.effects);
        entry_caps.extend(imports.entry_caps);
        if root_hashes.insert(store_name.clone(), hash).is_none() {
            seed_hashes.push(hash);
        }
    }

    let reachable = collect_closure(&store, &seed_hashes)?;

    // Join the closure against persisted provenance, deduplicating by package identity while
    // merging the set of imported roots that are actually reachable.
    let provenance = crate::pkg::load_all_provenance(&store).map_err(|e| e.to_string())?;
    let mut by_key: BTreeMap<(String, String, u64), SbomComponent> = BTreeMap::new();
    for entry in provenance {
        let Ok(target_hash) = SubgraphHash::from_hex(&entry.target_hash) else {
            continue;
        };
        if !reachable.contains(&target_hash) {
            continue;
        }
        let key = (
            entry.author_fingerprint.clone(),
            entry.package_name.clone(),
            entry.seq,
        );
        let slot = by_key.entry(key).or_insert_with(|| {
            let (record_license, record_copyright, record_effects, record_caps) =
                match &entry.record {
                    Some(rec) => (
                        rec.license.clone(),
                        rec.copyright.clone(),
                        format_effect_names(rec.effects),
                        rec.entry_caps.clone(),
                    ),
                    None => (
                        entry.license.clone(),
                        entry.copyright.clone(),
                        Vec::new(),
                        Vec::new(),
                    ),
                };
            SbomComponent {
                author_fp: entry.author_fingerprint.clone(),
                name: entry.package_name.clone(),
                seq: entry.seq,
                bundle_id: entry.bundle_id.clone(),
                snapshot_hash: entry.snapshot_hash.clone(),
                license: record_license,
                copyright: record_copyright,
                effects: record_effects,
                entry_caps: record_caps,
                roots: BTreeSet::new(),
            }
        });
        slot.roots.insert(entry.imported_root);
    }

    let metadata_props = vec![
        sbom_property("binaric:effects", format_effect_names(effects).join(",")),
        sbom_property(
            "binaric:entry_caps",
            entry_caps.into_iter().collect::<Vec<_>>().join(","),
        ),
    ];
    let mut metadata_component = serde_json::json!({
        "type": "application",
        "name": manifest.name,
    });
    if let Some(license) = &manifest.license {
        if let Some(obj) = metadata_component.as_object_mut() {
            obj.insert(
                "licenses".to_string(),
                serde_json::json!([{ "expression": license }]),
            );
        }
    }
    if !manifest.copyright.is_empty() {
        if let Some(obj) = metadata_component.as_object_mut() {
            obj.insert(
                "copyright".to_string(),
                serde_json::Value::String(manifest.copyright.join("\n")),
            );
        }
    }
    if !root_hashes.is_empty() {
        let hashes: Vec<serde_json::Value> = root_hashes
            .values()
            .map(|h| sbom_hash(&h.to_hex()))
            .collect();
        if let Some(obj) = metadata_component.as_object_mut() {
            obj.insert("hashes".to_string(), serde_json::Value::Array(hashes));
        }
    }
    if let Some(obj) = metadata_component.as_object_mut() {
        obj.insert(
            "properties".to_string(),
            serde_json::Value::Array(metadata_props),
        );
    }

    let components: Vec<serde_json::Value> = by_key.values().map(SbomComponent::to_value).collect();

    let bom = serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": metadata_component,
        },
        "components": components,
    });

    let json = serde_json::to_string_pretty(&bom).map_err(|e| e.to_string())?;
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    std::fs::write(out_path, json)
        .map_err(|e| format!("failed to write '{}': {e}", out_path.display()))?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "status": "OK",
            "output": out_path.display().to_string(),
            "components": by_key.len(),
        }))
        .map_err(|e| e.to_string())?
    );
    Ok(())
}

struct ImportResolver<'a> {
    store: &'a Store,
    resolved: &'a BTreeMap<String, ResolvedCallTarget>,
    incoming_names: &'a BTreeSet<String>,
    /// Incoming names this file asked for that are not imported yet.
    pending: &'a std::cell::RefCell<Vec<String>>,
}

impl CallTargetResolver for ImportResolver<'_> {
    fn resolve_call_target(&self, spec: &str) -> Result<ResolvedCallTarget, String> {
        if let Some(rt) = self.resolved.get(spec) {
            return Ok(rt.clone());
        }
        if self.incoming_names.contains(spec) {
            self.pending.borrow_mut().push(spec.to_string());
            return Err(format!("pending import '{spec}'"));
        }
        let hash = self.store.resolve_name(spec).map_err(|e| e.to_string())?;
        let committed = self.store.get(hash).map_err(|e| e.to_string())?;
        let body = committed
            .program
            .regions
            .get(&committed.program.body)
            .ok_or_else(|| format!("callee '{spec}' missing body region"))?;
        Ok(ResolvedCallTarget {
            hash,
            effects: committed.program.declared_effects,
            arg_types: body.args.clone(),
            result_types: body.results.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{BedrockId, Lit, Node, NodeId, NodeKind, PrimOp, Program, ResourceId, SrcPort};
    use std::sync::atomic::{AtomicU64, Ordering};

    fn tempdir(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "binaric_project_test_{label}_{}_{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn pure_i64_root(k: i64) -> CommittedProgram {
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

    fn pure_bool_root() -> CommittedProgram {
        let mut prog = Program::new_with_holes(EffectMask::PURE, vec![], vec![Type::Bool]);
        let body = prog.body;
        prog.nodes.clear();
        let t_id = NodeId(0);
        prog.nodes.insert(
            t_id,
            Node {
                id: t_id,
                region: body,
                kind: NodeKind::Const(Lit::Bool(true)),
                inputs: vec![],
            },
        );
        let reg = prog.regions.get_mut(&body).unwrap();
        reg.nodes = vec![t_id];
        reg.result_srcs = vec![SrcPort::NodeOut(t_id, 0)];
        canonicalize_and_hash(&prog).unwrap()
    }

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
        canonicalize_and_hash(&prog).unwrap()
    }

    fn store_with(name: &str, committed: &CommittedProgram) -> (PathBuf, Store) {
        let dir = tempdir("store");
        let store = Store::open(&dir).unwrap();
        let hash = store.put(committed).unwrap();
        store.bind_name(name, hash).unwrap();
        (dir, store)
    }

    #[test]
    fn effect_names_parse_strictly() {
        assert_eq!(parse_effect_name("fs").unwrap(), EffectMask::FS);
        assert_eq!(parse_effect_name("pure").unwrap(), EffectMask::PURE);
        assert!(parse_effect_name("not_an_effect").is_err());
        let list = parse_effect_list(&["fs".to_string(), "proc".to_string()]).unwrap();
        assert_eq!(list, EffectMask::FS.union(EffectMask::PROC));
    }

    #[test]
    fn missing_roots_key_is_refused() {
        let manifest = ProjectManifest {
            schema_version: 1,
            name: "svc".to_string(),
            store: ".binaric".to_string(),
            roots: BTreeMap::new(),
            targets: BTreeMap::from([(
                "cloud".to_string(),
                ProjectTarget {
                    kind: ProjectTargetKind::Bundle,
                    roots: vec!["api".to_string()],
                    root: None,
                    out: Some("target/binaric/x.bnr".to_string()),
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
        let err =
            target_root_store_names(&manifest, &manifest.targets["cloud"], "cloud").unwrap_err();
        assert!(err.contains("missing roots key 'api'"), "got: {err}");
    }

    #[test]
    fn default_deny_cap_test_arg() {
        let cap_ty = Type::Cap(ResourceId::Stdout);
        let err = parse_test_arg(&serde_json::json!("stdout"), &cap_ty, 0).unwrap_err();
        assert!(err.contains("not grantable"), "got: {err}");
    }

    #[test]
    fn project_test_pure_passes_and_assertion_fails() {
        let committed = pure_i64_root(41);
        let (_dir, store) = store_with("add41", &committed);

        let manifest = ProjectManifest {
            schema_version: 1,
            name: "svc".to_string(),
            store: ".binaric".to_string(),
            roots: BTreeMap::new(),
            targets: BTreeMap::new(),
            tests: vec![ProjectTest {
                name: "add_one".to_string(),
                root: "add41".to_string(),
                args: vec![serde_json::json!(1)],
                cli_args: None,
                expect_bool: None,
                expect_i64: Some(42),
                expect_str: None,
                expect_bytes: None,
                expect_bytes_utf8: None,
            }],
            pkg_deps: vec![],
            license: None,
            copyright: vec![],
        };

        // Passing assertion.
        let result = run_one_test(&store, &manifest, &manifest.tests[0], DEFAULT_FUEL).unwrap();
        assert_eq!(result, vec!["I64(42)".to_string()]);

        // Wrong expectation must fail.
        let mut bad = manifest.clone();
        bad.tests[0].expect_i64 = Some(0);
        let err = run_one_test(&store, &bad, &bad.tests[0], DEFAULT_FUEL).unwrap_err();
        assert!(err.contains("expected first result I64(0)"), "got: {err}");
    }

    #[test]
    fn project_test_pure_bool_assertion() {
        let committed = pure_bool_root();
        let (_dir, store) = store_with("true_val", &committed);

        let manifest = ProjectManifest {
            schema_version: 1,
            name: "svc".to_string(),
            store: ".binaric".to_string(),
            roots: BTreeMap::new(),
            targets: BTreeMap::new(),
            tests: vec![ProjectTest {
                name: "is_true".to_string(),
                root: "true_val".to_string(),
                args: vec![],
                cli_args: None,
                expect_bool: Some(true),
                expect_i64: None,
                expect_str: None,
                expect_bytes: None,
                expect_bytes_utf8: None,
            }],
            pkg_deps: vec![],
            license: None,
            copyright: vec![],
        };

        // Passing bool assertion.
        let result = run_one_test(&store, &manifest, &manifest.tests[0], DEFAULT_FUEL).unwrap();
        assert_eq!(result, vec!["Bool(true)".to_string()]);

        // Wrong expectation must fail.
        let mut bad = manifest.clone();
        bad.tests[0].expect_bool = Some(false);
        let err = run_one_test(&store, &bad, &bad.tests[0], DEFAULT_FUEL).unwrap_err();
        assert!(
            err.contains("expected first result Bool(false)"),
            "got: {err}"
        );
    }

    #[test]
    fn default_deny_test_fails_on_cap_arg() {
        let committed = io_root();
        let (_dir, store) = store_with("io", &committed);
        let manifest = ProjectManifest {
            schema_version: 1,
            name: "svc".to_string(),
            store: ".binaric".to_string(),
            roots: BTreeMap::new(),
            targets: BTreeMap::new(),
            tests: vec![ProjectTest {
                name: "needs_stdout".to_string(),
                root: "io".to_string(),
                args: vec![serde_json::json!("stdout")],
                cli_args: None,
                expect_bool: None,
                expect_i64: None,
                expect_str: None,
                expect_bytes: None,
                expect_bytes_utf8: None,
            }],
            pkg_deps: vec![],
            license: None,
            copyright: vec![],
        };
        let err = run_one_test(&store, &manifest, &manifest.tests[0], DEFAULT_FUEL).unwrap_err();
        assert!(err.contains("not grantable"), "got: {err}");
    }

    #[test]
    fn deterministic_bundle_build_byte_identical() {
        let committed = pure_i64_root(7);
        let (_dir, store) = store_with("root", &committed);
        let base = tempdir("base");

        let manifest = ProjectManifest {
            schema_version: 1,
            name: "svc".to_string(),
            store: ".binaric".to_string(),
            roots: BTreeMap::from([("root".to_string(), "root".to_string())]),
            targets: BTreeMap::from([(
                "cloud".to_string(),
                ProjectTarget {
                    kind: ProjectTargetKind::Bundle,
                    roots: vec!["root".to_string()],
                    root: None,
                    out: Some("target/binaric/svc.bnr".to_string()),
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

        let _ = build_one_target(
            &store,
            &manifest,
            &base,
            "cloud",
            &manifest.targets["cloud"],
        )
        .unwrap();
        let first = std::fs::read(base.join("target/binaric/svc.bnr")).unwrap();
        let _ = build_one_target(
            &store,
            &manifest,
            &base,
            "cloud",
            &manifest.targets["cloud"],
        )
        .unwrap();
        let second = std::fs::read(base.join("target/binaric/svc.bnr")).unwrap();
        assert_eq!(first, second);
        assert!(!first.is_empty());
    }

    #[test]
    fn elf_refusal_leaves_no_partial_output() {
        // A `buf_new` primop passes check_commit (pure, flat-conserving) but has no LLVM
        // lowering; the emitter refuses it before clang writes any output.
        let mut prog = Program::new_with_holes(
            EffectMask::PURE,
            vec![Type::I64, Type::I64],
            vec![Type::Bool, Type::Buf],
        );
        let body = prog.body;
        prog.nodes.clear();
        let cid = NodeId(0);
        prog.nodes.insert(
            cid,
            Node {
                id: cid,
                region: body,
                kind: NodeKind::PrimOp(PrimOp::BufNew),
                inputs: vec![SrcPort::RegionArg(body, 0), SrcPort::RegionArg(body, 1)],
            },
        );
        let reg = prog.regions.get_mut(&body).unwrap();
        reg.nodes = vec![cid];
        reg.result_srcs = vec![SrcPort::NodeOut(cid, 0), SrcPort::NodeOut(cid, 1)];
        let committed = canonicalize_and_hash(&prog).unwrap();
        let (_dir, store) = store_with("buf", &committed);
        let base = tempdir("base");

        let manifest = ProjectManifest {
            schema_version: 1,
            name: "svc".to_string(),
            store: ".binaric".to_string(),
            roots: BTreeMap::from([("buf".to_string(), "buf".to_string())]),
            targets: BTreeMap::from([(
                "native".to_string(),
                ProjectTarget {
                    kind: ProjectTargetKind::Elf,
                    roots: vec![],
                    root: Some("buf".to_string()),
                    out: Some("target/binaric/buf".to_string()),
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

        let err = build_one_target(
            &store,
            &manifest,
            &base,
            "native",
            &manifest.targets["native"],
        )
        .unwrap_err();
        assert!(!err.is_empty());
        assert!(
            !base.join("target/binaric/buf").exists(),
            "no partial ELF may be left behind"
        );
    }

    #[test]
    fn import_dir_missing_callee_is_refused() {
        let dir = tempdir("importdir");
        std::fs::write(
            dir.join("caller.sexpr"),
            "(program [] () -> (i64)\n  (%r (call @missing 0))\n  (results %r))",
        )
        .unwrap();
        let store_dir = tempdir("store");
        let store = Store::open(&store_dir).unwrap();
        let err = project_import_dir(&dir, &store).unwrap_err();
        assert!(err.contains("caller.sexpr"), "got: {err}");
        assert!(err.contains("missing"), "got: {err}");
        assert!(!err.contains("cycle"), "no cycle here: {err}");
    }

    #[test]
    fn import_dir_reimport_updates_alphabetically_earlier_caller() {
        let base = tempdir("reimport_caller");
        let src = base.join("src");
        let store_dir = base.join(".binaric");
        std::fs::create_dir_all(&src).unwrap();
        let store = Store::open(&store_dir).unwrap();

        std::fs::write(
            src.join("z_callee.sexpr"),
            "(program [] ((%x i64)) -> (i64)\n  (%k (const i64 1))\n  (%r (prim add %x %k))\n  (results %r))",
        )
        .unwrap();
        std::fs::write(
            src.join("a_caller.sexpr"),
            "(program [] ((%x i64)) -> (i64)\n  (%r (call @z_callee [] (i64) -> (i64) %x))\n  (results %r))",
        )
        .unwrap();

        project_import_dir(&src, &store).unwrap();
        let z_h1 = store.resolve_name("z_callee").unwrap();

        // Update z_callee.sexpr; a_caller sorts earlier alphabetically, so it must wait for the
        // new z_callee rather than re-binding to z_h1.
        std::fs::write(
            src.join("z_callee.sexpr"),
            "(program [] ((%x i64)) -> (i64)\n  (%k (const i64 2))\n  (%r (prim add %x %k))\n  (results %r))",
        )
        .unwrap();
        project_import_dir(&src, &store).unwrap();
        let z_h2 = store.resolve_name("z_callee").unwrap();
        assert_ne!(z_h1, z_h2);

        let caller_h = store.resolve_name("a_caller").unwrap();
        let caller = store.get(caller_h).unwrap();
        assert!(caller.program.call_targets().contains(&z_h2));
        assert!(!caller.program.call_targets().contains(&z_h1));

        let manifest = ProjectManifest {
            schema_version: 1,
            name: "reimport".to_string(),
            store: ".binaric".to_string(),
            roots: BTreeMap::from([("a".to_string(), "a_caller".to_string())]),
            targets: BTreeMap::from([(
                "bundle".to_string(),
                ProjectTarget {
                    kind: ProjectTargetKind::Bundle,
                    roots: vec!["a".to_string()],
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
        project_check(&manifest, &base, true).unwrap();
    }

    #[test]
    fn export_sexpr_import_dir_roundtrip_preserves_namespaced_names() {
        let base = tempdir("ns_roundtrip");
        let store1 = Store::open(base.join("s1")).unwrap();
        let helper = pure_i64_root(3);
        let h_helper = store1.put(&helper).unwrap();
        store1.bind_name("pkg/helper", h_helper).unwrap();

        let mut app = Program::new_with_holes(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
        let body = app.body;
        app.nodes.clear();
        let cid = NodeId(0);
        app.nodes.insert(
            cid,
            Node {
                id: cid,
                region: body,
                kind: NodeKind::Call {
                    target: h_helper,
                    arg_types: vec![Type::I64],
                    result_types: vec![Type::I64],
                    effects: EffectMask::PURE,
                },
                inputs: vec![SrcPort::RegionArg(body, 0)],
            },
        );
        let reg = app.regions.get_mut(&body).unwrap();
        reg.nodes = vec![cid];
        reg.result_srcs = vec![SrcPort::NodeOut(cid, 0)];
        let app_committed = canonicalize_and_hash(&app).unwrap();
        let h_app = store1.put(&app_committed).unwrap();
        store1.bind_name("app", h_app).unwrap();

        let exported_dir = base.join("exported");
        project_export_sexpr(&exported_dir, &store1).unwrap();
        // Verify export wrote encoded filename, and convert `#<hash>` to `@pkg/helper` for import-dir.
        assert!(exported_dir.join("pkg%2fhelper.sexpr").exists());
        let app_text = std::fs::read_to_string(exported_dir.join("app.sexpr")).unwrap();
        let symbolic = app_text.replace(&format!("#{}", h_helper.to_hex()), "@pkg/helper");
        std::fs::write(exported_dir.join("app.sexpr"), symbolic).unwrap();

        let store2 = Store::open(base.join("s2")).unwrap();
        project_import_dir(&exported_dir, &store2).unwrap();
        assert_eq!(store2.resolve_name("pkg/helper").unwrap(), h_helper);
        assert_eq!(store2.resolve_name("app").unwrap(), h_app);
    }

    const BAD_LEAF: &str =
        "(program [] () -> (i64)\n  (%t (const bool true))\n  (%r (prim add %t %t))\n  (results %r))";

    fn caller_of(callee: &str) -> String {
        format!("(program [] () -> (i64)\n  (%r (call @{callee}))\n  (results %r))")
    }

    #[test]
    fn import_dir_leads_with_root_cause_and_summarises_callers() {
        let dir = tempdir("rootcause");
        std::fs::write(dir.join("leaf.sexpr"), BAD_LEAF).unwrap();
        for u in ["a_user", "b_user", "user3"] {
            std::fs::write(dir.join(format!("{u}.sexpr")), caller_of("leaf")).unwrap();
        }
        let store = Store::open(tempdir("rootcause_store")).unwrap();
        let err = project_import_dir(&dir, &store).unwrap_err();
        let lines: Vec<&str> = err.lines().collect();
        assert!(lines[0].starts_with("import-dir: 4 file(s)"), "got: {err}");
        assert!(
            lines[1].contains("leaf.sexpr:") && lines[1].contains("add"),
            "root cause must come first: {err}"
        );
        assert!(
            err.contains(
                "3 more file(s) were not checked because they call leaf: a_user.sexpr, b_user.sexpr, user3.sexpr"
            ),
            "got: {err}"
        );
        assert!(!err.contains("pending import"), "got: {err}");
        assert!(!err.contains("cycle"), "got: {err}");
        assert_eq!(lines.len(), 3, "got: {err}");
    }

    #[test]
    fn import_dir_lists_independent_root_causes() {
        let dir = tempdir("tworoots");
        std::fs::write(dir.join("first.sexpr"), BAD_LEAF).unwrap();
        std::fs::write(dir.join("second.sexpr"), "(program not-valid").unwrap();
        std::fs::write(dir.join("ok.sexpr"), caller_of("nowhere_bound")).unwrap();
        let store = Store::open(tempdir("tworoots_store")).unwrap();
        let err = project_import_dir(&dir, &store).unwrap_err();
        let lines: Vec<&str> = err.lines().collect();
        assert_eq!(lines.len(), 4, "got: {err}");
        assert!(lines[1].contains("first.sexpr:"), "got: {err}");
        assert!(lines[2].contains("ok.sexpr:"), "got: {err}");
        assert!(lines[3].contains("second.sexpr:"), "got: {err}");
        assert!(!err.contains("not checked"), "got: {err}");
    }

    #[test]
    fn import_dir_reports_a_real_cycle() {
        let dir = tempdir("cycle");
        std::fs::write(dir.join("ping.sexpr"), caller_of("pong")).unwrap();
        std::fs::write(dir.join("pong.sexpr"), caller_of("ping")).unwrap();
        std::fs::write(dir.join("zed.sexpr"), caller_of("ping")).unwrap();
        let store = Store::open(tempdir("cycle_store")).unwrap();
        let err = project_import_dir(&dir, &store).unwrap_err();
        assert!(
            err.contains("dependency cycle: ping.sexpr -> pong.sexpr -> ping.sexpr"),
            "got: {err}"
        );
        assert!(
            err.contains(
                "1 more file(s) were not checked because they call ping (in a cycle): zed.sexpr"
            ),
            "got: {err}"
        );
    }

    #[test]
    fn import_dir_surfaces_syntax_error_detail() {
        let dir = tempdir("syntax_err");
        std::fs::write(dir.join("broken.sexpr"), "(program not-valid-syntax").unwrap();
        let store_dir = tempdir("syntax_store");
        let store = Store::open(&store_dir).unwrap();
        let err = project_import_dir(&dir, &store).unwrap_err();
        assert!(err.contains("broken.sexpr:"), "got: {err}");
    }

    #[test]
    fn project_check_rejects_broken_standalone_root_and_test_root() {
        let base = tempdir("standalone_roots");
        let store = Store::open(base.join(".binaric")).unwrap();
        let good = pure_i64_root(1);
        let h_good = store.put(&good).unwrap();
        store.bind_name("good", h_good).unwrap();

        // Broken standalone entry in manifest.roots (not referenced by any target).
        let bad_roots = ProjectManifest {
            schema_version: 1,
            name: "svc".to_string(),
            store: ".binaric".to_string(),
            roots: BTreeMap::from([
                ("good".to_string(), "good".to_string()),
                ("orphan".to_string(), "missing_in_store".to_string()),
            ]),
            targets: BTreeMap::from([(
                "elf".to_string(),
                ProjectTarget {
                    kind: ProjectTargetKind::Elf,
                    roots: vec![],
                    root: Some("good".to_string()),
                    out: Some("build/good".to_string()),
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
        assert!(project_check(&bad_roots, &base, false).is_err());

        // Broken test root.
        let bad_test_root = ProjectManifest {
            schema_version: 1,
            name: "svc".to_string(),
            store: ".binaric".to_string(),
            roots: BTreeMap::from([("good".to_string(), "good".to_string())]),
            targets: bad_roots.targets.clone(),
            tests: vec![ProjectTest {
                name: "broken_t".to_string(),
                root: "no_such_test_root".to_string(),
                args: vec![],
                cli_args: None,
                expect_bool: None,
                expect_i64: Some(1),
                expect_str: None,
                expect_bytes: None,
                expect_bytes_utf8: None,
            }],
            pkg_deps: vec![],
            license: None,
            copyright: vec![],
        };
        assert!(project_check(&bad_test_root, &base, false).is_err());
    }

    #[test]
    fn project_check_birc_allows_require_signed_policy_for_unsigned_store() {
        let base = tempdir("birc_req_signed");
        let (_sk, _pk) = crate::bundle::write_keypair_files(
            &base.join("policy/trusted"),
            crate::bundle::SIG_ALG_ED25519,
        )
        .unwrap();
        std::fs::write(
            base.join("policy/device.json"),
            r#"{
  "format": "binaric-device-policy/1",
  "device": "test-device",
  "allow_effects": ["io"],
  "caps": ["stdout"],
  "pins": [],
  "require_signed": true,
  "trust": ["trusted.bpub.json"]
}"#,
        )
        .unwrap();

        let store = Store::open(base.join(".binaric")).unwrap();
        let io = io_root();
        let h_io = store.put(&io).unwrap();
        store.bind_name("io_fn", h_io).unwrap();

        let manifest = ProjectManifest {
            schema_version: 1,
            name: "svc".to_string(),
            store: ".binaric".to_string(),
            roots: BTreeMap::from([("io_fn".to_string(), "io_fn".to_string())]),
            targets: BTreeMap::from([(
                "board".to_string(),
                ProjectTarget {
                    kind: ProjectTargetKind::Birc,
                    roots: vec![],
                    root: Some("io_fn".to_string()),
                    out: Some("build/io.birc".to_string()),
                    deny_effects: vec![],
                    allow_effects: vec![],
                    policy: Some("policy/device.json".to_string()),
                    strip: false,
                },
            )]),
            tests: vec![],
            pkg_deps: vec![],
            license: None,
            copyright: vec![],
        };
        // Valid unsigned closure under a require_signed: true policy passes project check.
        project_check(&manifest, &base, false).unwrap();

        // Effect violation under that same require_signed: true policy still rejects.
        std::fs::write(
            base.join("policy/device.json"),
            r#"{
  "format": "binaric-device-policy/1",
  "device": "test-device",
  "allow_effects": [],
  "caps": ["stdout"],
  "pins": [],
  "require_signed": true,
  "trust": ["trusted.bpub.json"]
}"#,
        )
        .unwrap();
        let err = project_check(&manifest, &base, false).unwrap_err();
        assert!(err.contains("project check failed"), "got: {err}");
    }

    #[test]
    fn load_manifest_rejects_array_roots_or_targets_clearly() {
        let base = tempdir("manifest_arr");
        let p1 = base.join("arr_targets.json");
        std::fs::write(
            &p1,
            r#"{"schema_version":1,"name":"p","roots":{"main":"main"},"targets":[]}"#,
        )
        .unwrap();
        let err = load_manifest(&p1).unwrap_err();
        assert!(err.contains("JSON objects (maps), not arrays"), "{err}");

        let p2 = base.join("arr_roots.json");
        std::fs::write(
            &p2,
            r#"{"schema_version":1,"name":"p","roots":[],"targets":{}}"#,
        )
        .unwrap();
        let err = load_manifest(&p2).unwrap_err();
        assert!(err.contains("JSON objects (maps), not arrays"), "{err}");
    }

    #[test]
    fn load_manifest_validates_license_copyright_and_policy_ids() {
        let base = tempdir("manifest_lic");

        // Invalid license expression is rejected.
        let p_bad_lic = base.join("bad_lic.json");
        std::fs::write(
            &p_bad_lic,
            r#"{"schema_version":1,"name":"p","roots":{"main":"main"},"license":"do whatever","copyright":["Copyright (c) 2026 A"]}"#,
        )
        .unwrap();
        let err = load_manifest(&p_bad_lic).unwrap_err();
        assert!(err.contains("SPDX"), "{err}");

        // Invalid copyright (embedded ASCII control char) is rejected.
        let p_bad_copy = base.join("bad_copy.json");
        std::fs::write(
            &p_bad_copy,
            "{\"schema_version\":1,\"name\":\"p\",\"roots\":{\"main\":\"main\"},\"license\":\"MIT\",\"copyright\":[\"Copyright (c) 2026 A\\nB\"]}",
        )
        .unwrap();
        let err = load_manifest(&p_bad_copy).unwrap_err();
        assert!(err.contains("control"), "{err}");

        // Compound policy id in a pkg-deps entry is rejected.
        let p_bad_policy = base.join("bad_policy.json");
        std::fs::write(
            &p_bad_policy,
            r#"{"schema_version":1,"name":"p","roots":{"main":"main"},"pkg-deps":[{"package":"a/p","allow_licenses":["MIT OR Apache-2.0"]}]}"#,
        )
        .unwrap();
        let err = load_manifest(&p_bad_policy).unwrap_err();
        assert!(err.contains("single license id"), "{err}");

        // A fully valid manifest (license + copyright + policy ids) loads.
        let p_ok = base.join("ok.json");
        std::fs::write(
            &p_ok,
            r#"{"schema_version":1,"name":"p","roots":{"main":"main"},"license":"Apache-2.0 WITH LLVM-exception","copyright":["Copyright (c) 2026 A"],"pkg-deps":[{"package":"a/p","allow_licenses":["MIT"],"deny_licenses":["GPL-3.0-only"]}]}"#,
        )
        .unwrap();
        let manifest = load_manifest(&p_ok).unwrap();
        assert_eq!(
            manifest.license.as_deref(),
            Some("Apache-2.0 WITH LLVM-exception")
        );
        assert_eq!(manifest.copyright, vec!["Copyright (c) 2026 A".to_string()]);
        assert_eq!(manifest.pkg_deps[0].allow_licenses, vec!["MIT".to_string()]);
        assert_eq!(
            manifest.pkg_deps[0].deny_licenses,
            vec!["GPL-3.0-only".to_string()]
        );
    }

    #[test]
    fn project_test_expect_str_and_expect_bytes_with_hex_args() {
        let concat_bytes_prog = crate::sexpr::parse_program(
            r#"(program [] ((%a bytes) (%b bytes)) -> (bytes)
  (%c (prim bytes_concat %a %b))
  (results %c))"#,
        )
        .unwrap();
        let concat_bytes = canonicalize_and_hash(&concat_bytes_prog).unwrap();

        let concat_str_prog = crate::sexpr::parse_program(
            r#"(program [] ((%a str) (%b str)) -> (str)
  (%c (prim str_concat %a %b))
  (results %c))"#,
        )
        .unwrap();
        let concat_str = canonicalize_and_hash(&concat_str_prog).unwrap();

        let (_dir, store) = store_with("bcat", &concat_bytes);
        let h_str = store.put(&concat_str).unwrap();
        store.bind_name("scat", h_str).unwrap();

        let manifest = ProjectManifest {
            schema_version: 1,
            name: "svc".to_string(),
            store: ".binaric".to_string(),
            roots: BTreeMap::new(),
            targets: BTreeMap::new(),
            tests: vec![
                ProjectTest {
                    name: "bytes_ok".to_string(),
                    root: "bcat".to_string(),
                    args: vec![serde_json::json!("0x61"), serde_json::json!("#x\"62\"")],
                    cli_args: None,
                    expect_bool: None,
                    expect_i64: None,
                    expect_str: None,
                    expect_bytes: Some("6162".to_string()),
                    expect_bytes_utf8: None,
                },
                ProjectTest {
                    name: "str_ok".to_string(),
                    root: "scat".to_string(),
                    args: vec![serde_json::json!("hi "), serde_json::json!("qwen")],
                    cli_args: None,
                    expect_bool: None,
                    expect_i64: None,
                    expect_str: Some("hi qwen".to_string()),
                    expect_bytes: None,
                    expect_bytes_utf8: None,
                },
            ],
            pkg_deps: vec![],
            license: None,
            copyright: vec![],
        };
        assert_eq!(
            run_one_test(&store, &manifest, &manifest.tests[0], DEFAULT_FUEL).unwrap(),
            vec!["Bytes(#x\"6162\")".to_string()]
        );
        assert_eq!(
            run_one_test(&store, &manifest, &manifest.tests[1], DEFAULT_FUEL).unwrap(),
            vec!["Str(\"hi qwen\")".to_string()]
        );

        let mut bad_bytes = manifest.tests[0].clone();
        bad_bytes.expect_bytes = Some("0x6163".to_string());
        let err = run_one_test(&store, &manifest, &bad_bytes, DEFAULT_FUEL).unwrap_err();
        assert!(err.contains("expected first result Bytes"), "{err}");

        let mut bad_str = manifest.tests[1].clone();
        bad_str.expect_str = Some("nope".to_string());
        let err = run_one_test(&store, &manifest, &bad_str, DEFAULT_FUEL).unwrap_err();
        assert!(err.contains("expected first result Str"), "{err}");
    }

    fn manifest_from(tests: serde_json::Value, targets: serde_json::Value) -> ProjectManifest {
        serde_json::from_value(serde_json::json!({
            "schema_version": 1, "name": "m", "roots": {"main": "main"},
            "tests": tests, "targets": targets,
        }))
        .unwrap()
    }

    #[test]
    fn run_tests_keeps_manifest_order() {
        let (_dir, store) = store_with("main", &pure_i64_root(42));
        let tests: Vec<_> = (0..9)
            .map(|i| serde_json::json!({"name": format!("t{i}"), "root": "main", "args": [i]}))
            .collect();
        let manifest = manifest_from(tests.into(), serde_json::json!({}));
        for jobs in [1, 4, 64] {
            let done = run_tests(&store, &manifest, DEFAULT_FUEL, jobs).unwrap();
            let names: Vec<&str> = done.iter().map(|t| t.name.as_str()).collect();
            let want = ["t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8"];
            assert_eq!(names, want, "{jobs}");
            assert!(done.iter().all(|t| t.status == "PASS"));
        }
        assert!(project_test_with_options(&manifest, Path::new("."), 1, 0).is_err());
    }

    #[test]
    fn expect_bytes_utf8_is_text_and_excludes_expect_bytes() {
        let prog = crate::sexpr::parse_program(
            "(program [] () -> (bytes)\n  (%b (const bytes #x\"6162\"))\n  (results %b))",
        )
        .unwrap();
        let (_dir, store) = store_with("main", &canonicalize_and_hash(&prog).unwrap());
        let tests = serde_json::json!([
            {"name": "text", "root": "main", "expect_bytes_utf8": "ab"},
            {"name": "hex", "root": "main", "expect_bytes": "6162"},
            {"name": "hex as text", "root": "main", "expect_bytes_utf8": "6162"},
            {"name": "both", "root": "main", "expect_bytes": "6162", "expect_bytes_utf8": "ab"},
        ]);
        let m = manifest_from(tests, serde_json::json!({}));
        let passes = |i: usize| run_one_test(&store, &m, &m.tests[i], DEFAULT_FUEL).is_ok();
        assert!(passes(0) && passes(1) && !passes(2));
        assert!(check_test_expectations(&m.tests[0]).is_ok());
        let err = check_test_expectations(&m.tests[3]).unwrap_err();
        assert!(err.contains("'both'"), "{err}");
    }

    #[test]
    fn strip_is_for_elf_targets_only() {
        let targets = serde_json::json!({
            "elf": {"kind": "elf", "root": "main", "strip": true},
            "birc": {"kind": "birc", "root": "main", "strip": true},
            "bundle": {"kind": "bundle", "roots": ["main"], "strip": true},
            "plain": {"kind": "bundle", "roots": ["main"]},
        });
        let m = manifest_from(serde_json::json!([]), targets);
        for (name, target) in &m.targets {
            let allowed = target_root_store_names(&m, target, name).is_ok();
            assert_eq!(allowed, name == "elf" || name == "plain", "{name}");
        }
    }

    #[test]
    fn project_test_cli_args_grants_only_cap_args() {
        let count_prog = crate::sexpr::parse_program(
            r#"(program [io] ((%a (cap args))) -> ((cap args) i64)
  ((%a1 %n) (bedrock args_count %a))
  (results %a1 %n))"#,
        )
        .unwrap();
        let count_root = canonicalize_and_hash(&count_prog).unwrap();

        let first_prog = crate::sexpr::parse_program(
            r#"(program [io] ((%a (cap args))) -> ((cap args) bytes)
  (%z (const i64 0))
  ((%a1 %_ok %v) (bedrock args_get %a %z))
  (results %a1 %v))"#,
        )
        .unwrap();
        let first_root = canonicalize_and_hash(&first_prog).unwrap();

        let hybrid_prog = crate::sexpr::parse_program(
            r#"(program [io] ((%offset i64) (%a (cap args))) -> ((cap args) i64)
  ((%a1 %n) (bedrock args_count %a))
  (%sum (prim add %offset %n))
  (results %a1 %sum))"#,
        )
        .unwrap();
        let hybrid_root = canonicalize_and_hash(&hybrid_prog).unwrap();

        let (_dir, store) = store_with("argc", &count_root);
        let h_first = store.put(&first_root).unwrap();
        store.bind_name("arg0", h_first).unwrap();
        let h_hybrid = store.put(&hybrid_root).unwrap();
        store.bind_name("hybrid", h_hybrid).unwrap();
        let h_io = store.put(&io_root()).unwrap();
        store.bind_name("io_only", h_io).unwrap();
        let h_pure = store.put(&pure_i64_root(1)).unwrap();
        store.bind_name("pure_fn", h_pure).unwrap();

        let manifest = ProjectManifest {
            schema_version: 1,
            name: "svc".to_string(),
            store: ".binaric".to_string(),
            roots: BTreeMap::new(),
            targets: BTreeMap::new(),
            tests: vec![],
            pkg_deps: vec![],
            license: None,
            copyright: vec![],
        };

        // 1. (cap args) root with cli_args: passes expect_i64 and expect_bytes (skipping cap).
        let t_count = ProjectTest {
            name: "count_two".to_string(),
            root: "argc".to_string(),
            args: vec![],
            cli_args: Some(vec!["--port".to_string(), "8080".to_string()]),
            expect_bool: None,
            expect_i64: Some(2),
            expect_str: None,
            expect_bytes: None,
            expect_bytes_utf8: None,
        };
        assert_eq!(
            run_one_test(&store, &manifest, &t_count, DEFAULT_FUEL).unwrap(),
            vec!["Cap(Args)".to_string(), "I64(2)".to_string()]
        );

        let t_first = ProjectTest {
            name: "first_arg".to_string(),
            root: "arg0".to_string(),
            args: vec![],
            cli_args: Some(vec!["--port".to_string(), "8080".to_string()]),
            expect_bool: None,
            expect_i64: None,
            expect_str: None,
            expect_bytes: Some("2d2d706f7274".to_string()),
            expect_bytes_utf8: None,
        };
        assert!(run_one_test(&store, &manifest, &t_first, DEFAULT_FUEL).is_ok());

        // 2. Empty cli_args.
        let t_empty = ProjectTest {
            cli_args: Some(vec![]),
            expect_i64: Some(0),
            ..t_count.clone()
        };
        assert!(run_one_test(&store, &manifest, &t_empty, DEFAULT_FUEL).is_ok());

        // 3. Hybrid root with non-cap arg + (cap args).
        let t_hybrid = ProjectTest {
            name: "hybrid_ok".to_string(),
            root: "hybrid".to_string(),
            args: vec![serde_json::json!(10)],
            cli_args: Some(vec!["a".to_string(), "b".to_string()]),
            expect_bool: None,
            expect_i64: Some(12),
            expect_str: None,
            expect_bytes: None,
            expect_bytes_utf8: None,
        };
        assert!(run_one_test(&store, &manifest, &t_hybrid, DEFAULT_FUEL).is_ok());

        // 4. Default-deny when cli_args is absent (mentions cli_args hint).
        let t_denied = ProjectTest {
            name: "denied".to_string(),
            root: "argc".to_string(),
            args: vec![serde_json::json!("args")],
            cli_args: None,
            expect_bool: None,
            expect_i64: None,
            expect_str: None,
            expect_bytes: None,
            expect_bytes_utf8: None,
        };
        let err = run_one_test(&store, &manifest, &t_denied, DEFAULT_FUEL).unwrap_err();
        assert!(err.contains("cli_args"), "got: {err}");

        // 5. Non-args cap still denied even when cli_args is set.
        let t_io = ProjectTest {
            name: "io_denied".to_string(),
            root: "io_only".to_string(),
            args: vec![],
            cli_args: Some(vec![]),
            expect_bool: None,
            expect_i64: None,
            expect_str: None,
            expect_bytes: None,
            expect_bytes_utf8: None,
        };
        let err = run_one_test(&store, &manifest, &t_io, DEFAULT_FUEL).unwrap_err();
        assert!(err.contains("not grantable"), "got: {err}");

        // 6. Pure root with cli_args fails cleanly.
        let t_pure = ProjectTest {
            name: "pure_with_cli".to_string(),
            root: "pure_fn".to_string(),
            args: vec![],
            cli_args: Some(vec![]),
            expect_bool: None,
            expect_i64: None,
            expect_str: None,
            expect_bytes: None,
            expect_bytes_utf8: None,
        };
        let err = run_one_test(&store, &manifest, &t_pure, DEFAULT_FUEL).unwrap_err();
        assert!(err.contains("does not take (cap args)"), "got: {err}");
    }

    #[test]
    fn bundle_target_wildcard_roots_exports_all_manifest_roots() {
        let base = tempdir("wildcard_roots");
        let store = Store::open(base.join(".binaric")).unwrap();
        let h_a = store.put(&pure_i64_root(1)).unwrap();
        let h_b = store.put(&pure_i64_root(2)).unwrap();
        store.bind_name("alpha", h_a).unwrap();
        store.bind_name("beta", h_b).unwrap();

        let manifest = ProjectManifest {
            schema_version: 1,
            name: "wildcard-lib".to_string(),
            store: ".binaric".to_string(),
            roots: BTreeMap::from([
                ("alpha".to_string(), "alpha".to_string()),
                ("beta".to_string(), "beta".to_string()),
            ]),
            targets: BTreeMap::from([(
                "lib".to_string(),
                ProjectTarget {
                    kind: ProjectTargetKind::Bundle,
                    roots: vec!["*".to_string()],
                    root: None,
                    out: Some("dist/wildcard.bnr".to_string()),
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

        project_check(&manifest, &base, true).unwrap();
        project_build(&manifest, &base, Some("lib"), false).unwrap();

        let bytes = std::fs::read(base.join("dist/wildcard.bnr")).unwrap();
        let bundle = Bundle::from_bytes(&bytes).unwrap();
        let names: Vec<&str> = bundle.roots.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["alpha", "beta"]);

        // Reject combining "*" with explicit root names.
        let combined = ProjectTarget {
            roots: vec!["*".to_string(), "alpha".to_string()],
            ..manifest.targets["lib"].clone()
        };
        let err = target_root_store_names(&manifest, &combined, "lib").unwrap_err();
        assert!(err.contains("cannot combine \"*\""), "{err}");

        // Reject "*" when manifest.roots is empty.
        let mut empty_manifest = manifest.clone();
        empty_manifest.roots.clear();
        let err =
            target_root_store_names(&empty_manifest, &manifest.targets["lib"], "lib").unwrap_err();
        assert!(err.contains("manifest \"roots\" is empty"), "{err}");
    }
}
