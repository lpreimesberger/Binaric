use crate::check::CheckError;
use crate::hash::{canonicalize_and_hash, CommittedProgram, HashError};
use crate::interp::{InterpError, SubgraphResolver};
use crate::ir::{NodeKind, SubgraphHash};
use crate::sexpr::{parse_program, print_program, ParseError};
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
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub names: BTreeMap<String, SubgraphHash>,
    pub history: BTreeMap<String, Vec<SubgraphHash>>,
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

    fn bin_path(&self, hash: SubgraphHash) -> PathBuf {
        self.objects_dir().join(format!("{}.bin", hash.to_hex()))
    }

    fn sexpr_path(&self, hash: SubgraphHash) -> PathBuf {
        self.objects_dir().join(format!("{}.sexpr", hash.to_hex()))
    }

    fn manifest_path(&self) -> PathBuf {
        self.root.join("manifest.json")
    }

    pub fn put(&self, committed: &CommittedProgram) -> Result<SubgraphHash, StoreError> {
        let mut loaded_callees: BTreeMap<SubgraphHash, CommittedProgram> = BTreeMap::new();
        for node in committed.program.nodes.values() {
            if let NodeKind::Call {
                target,
                arg_types,
                result_types,
                effects,
            } = &node.kind
            {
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
                if callee_body.results != *result_types {
                    return Err(StoreError::LinkMismatch {
                        target: target.to_hex(),
                        reason: format!(
                            "result_types mismatch: caller expects {:?}, callee has {:?}",
                            result_types, callee_body.results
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
        let sexpr_text = print_program(&committed.program);
        atomic_write(&self.bin_path(hash), &committed.canonical_bytes)?;
        atomic_write(&self.sexpr_path(hash), sexpr_text.as_bytes())?;
        Ok(hash)
    }

    pub fn get(&self, hash: SubgraphHash) -> Result<CommittedProgram, StoreError> {
        let bin_path = self.bin_path(hash);
        let sexpr_path = self.sexpr_path(hash);
        if !bin_path.exists() || !sexpr_path.exists() {
            return Err(StoreError::NotFound(hash.to_hex()));
        }

        let bin = std::fs::read(&bin_path)?;
        let sexpr_text = std::fs::read_to_string(&sexpr_path)?;

        if *blake3::hash(&bin).as_bytes() != hash.0 {
            return Err(StoreError::Tampered(hash.to_hex()));
        }

        let prog = parse_program(&sexpr_text)?;
        let committed = canonicalize_and_hash(&prog)?;
        if committed.canonical_bytes != bin || committed.hash != hash.0 {
            return Err(StoreError::Tampered(hash.to_hex()));
        }

        Ok(committed)
    }

    pub fn bind_name(&self, name: &str, hash: SubgraphHash) -> Result<(), StoreError> {
        self.get(hash)?;
        let mut manifest = self.load_manifest()?;
        manifest.names.insert(name.to_string(), hash);
        let hist = manifest.history.entry(name.to_string()).or_default();
        if hist.last().copied() != Some(hash) {
            hist.push(hash);
        }
        self.save_manifest(&manifest)?;
        Ok(())
    }

    pub fn resolve_name(&self, name_or_hash: &str) -> Result<SubgraphHash, StoreError> {
        let manifest = self.load_manifest()?;
        if let Some(&hash) = manifest.names.get(name_or_hash) {
            return Ok(hash);
        }
        if name_or_hash.len() == 64 {
            if let Ok(hash) = SubgraphHash::from_hex(name_or_hash) {
                return Ok(hash);
            }
        }
        Err(StoreError::NotFound(name_or_hash.to_string()))
    }

    pub fn list_names(&self) -> Result<BTreeMap<String, SubgraphHash>, StoreError> {
        Ok(self.load_manifest()?.names)
    }

    pub fn load_manifest(&self) -> Result<Manifest, StoreError> {
        let path = self.manifest_path();
        if !path.exists() {
            return Ok(Manifest::default());
        }
        let bytes = std::fs::read(&path)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub fn save_manifest(&self, manifest: &Manifest) -> Result<(), StoreError> {
        let bytes = serde_json::to_vec_pretty(manifest)?;
        atomic_write(&self.manifest_path(), &bytes)?;
        Ok(())
    }

    pub fn deps_of(&self, hash: SubgraphHash) -> Result<BTreeSet<SubgraphHash>, StoreError> {
        let committed = self.get(hash)?;
        Ok(committed.program.call_targets())
    }

    pub fn propagate(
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

        let new_committed = canonicalize_and_hash(&updated_prog).map_err(|e| match e {
            HashError::Check(CheckError::EffectViolation { declared, derived }) => {
                StoreError::PropagationRejected(format!(
                    "effect violation in caller '{caller_name}': declared {declared:?}, derived {derived:?}"
                ))
            }
            other => StoreError::PropagationRejected(other.to_string()),
        })?;

        self.put(&new_committed)?;
        self.bind_name(caller_name, SubgraphHash(new_committed.hash))?;
        Ok(new_committed)
    }
}

impl SubgraphResolver for Store {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
        self.get(hash)
            .map_err(|e| InterpError::RuntimeError(e.to_string()))
    }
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
        let o_prefix = base.iter().zip(ours.iter()).take_while(|(a, b)| a == b).count();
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

pub fn merge_manifests(
    base: &Manifest,
    ours: &Manifest,
    theirs: &Manifest,
) -> ManifestMergeResult {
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
    use crate::ir::{EffectMask, Lit, Node, NodeId, PrimOp, Program, SrcPort, Type};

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
        let mut prog =
            Program::new_with_holes(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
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

        assert_eq!(
            res.merged.history.get("same"),
            Some(&vec![h_a1, h_a2])
        );
        assert_eq!(
            res.merged.history.get("ours_only"),
            Some(&vec![h_b1, h_b2])
        );
        assert_eq!(
            res.merged.history.get("theirs_only"),
            Some(&vec![h_c1])
        );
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
        let mut prog = Program::new_with_holes(
            declared_effects,
            arg_types.clone(),
            result_types.clone(),
        );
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
        assert_eq!(store.deps_of(updated_hash).unwrap(), BTreeSet::from([v2_hash]));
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
        let mut eff_prog = Program::new_with_holes(
            EffectMask::KV,
            vec![Type::I64],
            vec![Type::I64],
        );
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
}
