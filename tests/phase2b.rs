use binaric::check::check_edit;
use binaric::edit::{EditOp, EditOutcome, Editor};
use binaric::hash::canonicalize_and_hash;
use binaric::interp::{exec_with_resolver, HostArg, HostResult, RecordingHost};
use binaric::ir::{
    BedrockId, DstPort, EffectMask, NodeBlueprint, ResourceId, SrcPort, SubgraphHash, Type,
};
use binaric::sexpr::{parse_program, print_program};
use binaric::store::{merge_manifests, Manifest, Store, StoreError, CURRENT_HASH_VERSION};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("binaric_p2b_{name}_{}_{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn test_cloud_function_composition_and_multi_cap_isolation() {
    let tmp = TempDir::new("cloud_comp");
    let store = Store::open(&tmp.path).unwrap();

    // 1. Publish bump_counter [kv]
    let bump_src = r#"(program [kv] ((%kv (cap kv)) (%key str)) -> ((cap kv) i64)
  ((%kv1 %cur) (bedrock kv_get %kv %key))
  (%one (const i64 1))
  (%next (prim add %cur %one))
  (%kv2 (bedrock kv_put %kv1 %key %next))
  (results %kv2 %next))"#;
    let bump = canonicalize_and_hash(&parse_program(bump_src).unwrap()).unwrap();
    let bump_hash = store.put(&bump).unwrap();

    // 2. Publish handle_request [io kv] calling bump_counter + logging via StdoutWrite
    let req_src = format!(
        r#"(program [io kv] ((%out (cap stdout)) (%kv (cap kv)) (%key str)) -> ((cap stdout) (cap kv) i64)
  ((%kv1 %cnt) (call #{bump} [kv] ((cap kv) str) -> ((cap kv) i64) %kv %key))
  (%one (const i64 1))
  (%is_repeat (prim lt %one %cnt))
  (%out1
    (gamma %is_repeat ((%g_out (cap stdout) %out)) -> ((cap stdout))
      (branch false ((%f_out (cap stdout))) -> ((cap stdout))
        (%m0 (const str "first"))
        (%w0 (bedrock stdout_write %f_out %m0))
        (results %w0))
      (branch true ((%t_out (cap stdout))) -> ((cap stdout))
        (%m1 (const str "repeat"))
        (%w1 (bedrock stdout_write %t_out %m1))
        (results %w1))))
  (results %out1 %kv1 %cnt))"#,
        bump = bump_hash.to_hex()
    );
    let req = canonicalize_and_hash(&parse_program(&req_src).unwrap()).unwrap();
    let req_hash = store.put(&req).unwrap();
    assert_eq!(req.derived_effects, EffectMask::IO.union(EffectMask::KV));

    let loaded = store.get(req_hash).unwrap();
    let mut host = RecordingHost::default();
    let res1 = exec_with_resolver(
        &loaded,
        vec![
            HostArg::Cap(ResourceId::Stdout),
            HostArg::Cap(ResourceId::Kv),
            HostArg::Str("hits".into()),
        ],
        &mut host,
        &store,
        10_000,
    )
    .unwrap();
    assert_eq!(
        res1,
        vec![
            HostResult::Cap(ResourceId::Stdout),
            HostResult::Cap(ResourceId::Kv),
            HostResult::I64(1),
        ]
    );
    assert_eq!(host.lines, vec!["first"]);
    assert_eq!(host.kv.get("hits"), Some(&1));

    let res2 = exec_with_resolver(
        &loaded,
        vec![
            HostArg::Cap(ResourceId::Stdout),
            HostArg::Cap(ResourceId::Kv),
            HostArg::Str("hits".into()),
        ],
        &mut host,
        &store,
        10_000,
    )
    .unwrap();
    assert_eq!(res2[2], HostResult::I64(2));
    assert_eq!(host.lines, vec!["first", "repeat"]);
    assert_eq!(host.kv.get("hits"), Some(&2));

    // 3. Multi-capability isolation: Editor & check_edit reject swapping Cap<Kv> and Cap<Stdout>
    let mut ed = Editor::new(
        EffectMask::IO.union(EffectMask::KV),
        vec![Type::Cap(ResourceId::Stdout), Type::Cap(ResourceId::Kv)],
        vec![Type::Cap(ResourceId::Stdout), Type::Cap(ResourceId::Kv)],
    );
    let root = ed.program().body;
    let sw = match ed
        .apply(EditOp::AddNode {
            region: root,
            blueprint: NodeBlueprint::BedrockCall(BedrockId::StdoutWrite),
        })
        .unwrap()
    {
        EditOutcome::Edited { created_nodes, .. } => created_nodes[0],
        _ => unreachable!(),
    };
    assert!(ed
        .apply(EditOp::Wire {
            src: SrcPort::RegionArg(root, 1), // Cap<Kv> into StdoutWrite!
            dst: DstPort::NodeIn(sw, 0),
        })
        .is_err());

    let mut bad_prog = ed.program().clone();
    bad_prog.set_src_of_dst(DstPort::NodeIn(sw, 0), SrcPort::RegionArg(root, 1));
    assert!(check_edit(&bad_prog).is_err());
}

#[test]
fn test_store_link_validation_and_tamper_detection() {
    let tmp = TempDir::new("link_tamper");
    let store = Store::open(&tmp.path).unwrap();

    // 1. Missing target rejected with NotFound
    let missing_hash = SubgraphHash([0x99; 32]);
    let missing_caller_src = format!(
        "(program [] ((%x i64)) -> (i64)\n  (%r (call #{} [] (i64) -> (i64) %x))\n  (results %r))",
        missing_hash.to_hex()
    );
    let missing_caller =
        canonicalize_and_hash(&parse_program(&missing_caller_src).unwrap()).unwrap();
    assert!(matches!(
        store.put(&missing_caller),
        Err(StoreError::NotFound(_))
    ));

    // 2. Signature / effect mismatch rejected with LinkMismatch
    let callee_src = r#"(program [kv] ((%kv (cap kv)) (%k str)) -> ((cap kv) i64)
  ((%kv1 %v) (bedrock kv_get %kv %k))
  (results %kv1 %v))"#;
    let callee = canonicalize_and_hash(&parse_program(callee_src).unwrap()).unwrap();
    let callee_hash = store.put(&callee).unwrap();

    let bad_link_src = format!(
        "(program [] ((%kv (cap kv)) (%k str)) -> ((cap kv) i64)\n  ((%kv1 %v) (call #{} [] ((cap kv) str) -> ((cap kv) i64) %kv %k))\n  (results %kv1 %v))",
        callee_hash.to_hex()
    );
    let bad_link = canonicalize_and_hash(&parse_program(&bad_link_src).unwrap()).unwrap();
    assert!(matches!(
        store.put(&bad_link),
        Err(StoreError::LinkMismatch { .. })
    ));

    // 3. Tampering with .bin or .sexpr fails get() with Tampered
    let bin_path = tmp
        .path
        .join("objects")
        .join(format!("{}.bin", callee_hash.to_hex()));
    let sexpr_path = tmp
        .path
        .join("objects")
        .join(format!("{}.sexpr", callee_hash.to_hex()));

    let orig_bin = std::fs::read(&bin_path).unwrap();
    let mut bad_bin = orig_bin.clone();
    bad_bin[0] ^= 0xff;
    std::fs::write(&bin_path, &bad_bin).unwrap();
    assert!(matches!(
        store.get(callee_hash),
        Err(StoreError::Tampered(_))
    ));

    // Restore .bin, tamper with .sexpr
    std::fs::write(&bin_path, &orig_bin).unwrap();
    let orig_sexpr = std::fs::read_to_string(&sexpr_path).unwrap();
    let tampered_sexpr = orig_sexpr.replace("%v", "%val_tampered");
    // Only changing variable name keeps canonical hash identical! Change actual behavior:
    let _ = tampered_sexpr;
    let pure_src = "(program [] ((%x i64)) -> (i64)\n  (%one (const i64 1))\n  (%y (prim add %x %one))\n  (results %y))";
    let pure_c = canonicalize_and_hash(&parse_program(pure_src).unwrap()).unwrap();
    let pure_h = store.put(&pure_c).unwrap();
    let pure_sexpr_path = tmp
        .path
        .join("objects")
        .join(format!("{}.sexpr", pure_h.to_hex()));
    let pure_orig = std::fs::read_to_string(&pure_sexpr_path).unwrap();
    std::fs::write(
        &pure_sexpr_path,
        pure_orig.replace("const i64 1", "const i64 2"),
    )
    .unwrap();
    assert!(matches!(store.get(pure_h), Err(StoreError::Tampered(_))));
}

#[test]
fn test_selective_propagation_and_effect_rejection() {
    let tmp = TempDir::new("propagate");
    let store = Store::open(&tmp.path).unwrap();

    // Publish v1 (+1) and caller
    let v1_src = r#"(program [kv] ((%kv (cap kv)) (%k str)) -> ((cap kv) i64)
  ((%kv1 %c) (bedrock kv_get %kv %k))
  (%one (const i64 1))
  (%n (prim add %c %one))
  (%kv2 (bedrock kv_put %kv1 %k %n))
  (results %kv2 %n))"#;
    let v1 = canonicalize_and_hash(&parse_program(v1_src).unwrap()).unwrap();
    let v1_hash = store.put(&v1).unwrap();
    store.bind_name("bump", v1_hash).unwrap();

    let caller_src = format!(
        "(program [kv] ((%kv (cap kv)) (%k str)) -> ((cap kv) i64)\n  ((%kv1 %n) (call #{} [kv] ((cap kv) str) -> ((cap kv) i64) %kv %k))\n  (results %kv1 %n))",
        v1_hash.to_hex()
    );
    let caller = canonicalize_and_hash(&parse_program(&caller_src).unwrap()).unwrap();
    let caller_v1_hash = store.put(&caller).unwrap();
    store.bind_name("caller", caller_v1_hash).unwrap();

    // Publish v2 (+10)
    let v2_src = r#"(program [kv] ((%kv (cap kv)) (%k str)) -> ((cap kv) i64)
  ((%kv1 %c) (bedrock kv_get %kv %k))
  (%ten (const i64 10))
  (%n (prim add %c %ten))
  (%kv2 (bedrock kv_put %kv1 %k %n))
  (results %kv2 %n))"#;
    let v2 = canonicalize_and_hash(&parse_program(v2_src).unwrap()).unwrap();
    let v2_hash = store.put(&v2).unwrap();
    store.bind_name("bump", v2_hash).unwrap();

    // Before propagation: caller remains pinned to v1 (+1)
    let mut host = RecordingHost::default();
    let pinned = store.get(store.resolve_name("caller").unwrap()).unwrap();
    let r_pinned = exec_with_resolver(
        &pinned,
        vec![HostArg::Cap(ResourceId::Kv), HostArg::Str("k".into())],
        &mut host,
        &store,
        1_000,
    )
    .unwrap();
    assert_eq!(r_pinned[1], HostResult::I64(1));

    // After explicit propagation: caller updates to v2 (+10)
    let propagated = store.propagate("caller", v1_hash, v2_hash).unwrap();
    assert_ne!(SubgraphHash(propagated.hash), caller_v1_hash);
    let r_prop = exec_with_resolver(
        &propagated,
        vec![HostArg::Cap(ResourceId::Kv), HostArg::Str("k".into())],
        &mut host,
        &store,
        1_000,
    )
    .unwrap();
    assert_eq!(r_prop[1], HostResult::I64(11));

    // Effect rejection: pure caller cannot propagate to an effectful callee
    let pure_h1 = canonicalize_and_hash(
        &parse_program("(program [] ((%x i64)) -> (i64)\n  (%k (const i64 1))\n  (%r (prim add %x %k))\n  (results %r))").unwrap(),
    )
    .unwrap();
    let ph1 = store.put(&pure_h1).unwrap();

    let pure_caller_src = format!(
        "(program [] ((%x i64)) -> (i64)\n  (%r (call #{} [] (i64) -> (i64) %x))\n  (results %r))",
        ph1.to_hex()
    );
    let pure_caller = canonicalize_and_hash(&parse_program(&pure_caller_src).unwrap()).unwrap();
    let pc_h = store.put(&pure_caller).unwrap();
    store.bind_name("pure_caller", pc_h).unwrap();

    // Same signature (I64) -> (I64), but declares [io] via Gamma/unused-effect? Actually declare [io] on callee!
    let eff_h2 = canonicalize_and_hash(
        &parse_program("(program [io] ((%x i64)) -> (i64)\n  (%k (const i64 2))\n  (%r (prim add %x %k))\n  (results %r))").unwrap(),
    )
    .unwrap();
    let eh2 = store.put(&eff_h2).unwrap();

    assert!(matches!(
        store.propagate("pure_caller", ph1, eh2),
        Err(StoreError::PropagationRejected(_))
    ));
}

#[test]
fn test_manifest_three_way_merge() {
    let h1 = SubgraphHash([0x01; 32]);
    let h2 = SubgraphHash([0x02; 32]);
    let h3 = SubgraphHash([0x03; 32]);
    let h4 = SubgraphHash([0x04; 32]);

    let base = Manifest {
        hash_version: CURRENT_HASH_VERSION,
        names: BTreeMap::from([("alpha".into(), h1), ("beta".into(), h1)]),
        history: BTreeMap::from([("alpha".into(), vec![h1]), ("beta".into(), vec![h1])]),
    };

    // Disjoint updates merge with 0 conflicts
    let ours_disjoint = Manifest {
        hash_version: CURRENT_HASH_VERSION,
        names: BTreeMap::from([("alpha".into(), h2), ("beta".into(), h1)]),
        history: BTreeMap::from([("alpha".into(), vec![h1, h2]), ("beta".into(), vec![h1])]),
    };
    let theirs_disjoint = Manifest {
        hash_version: CURRENT_HASH_VERSION,
        names: BTreeMap::from([("alpha".into(), h1), ("beta".into(), h3)]),
        history: BTreeMap::from([("alpha".into(), vec![h1]), ("beta".into(), vec![h1, h3])]),
    };
    let clean = merge_manifests(&base, &ours_disjoint, &theirs_disjoint);
    assert!(clean.conflicts.is_empty());
    assert_eq!(clean.merged.names["alpha"], h2);
    assert_eq!(clean.merged.names["beta"], h3);
    assert_eq!(clean.merged.history["alpha"], vec![h1, h2]);
    assert_eq!(clean.merged.history["beta"], vec![h1, h3]);

    // Identical updates merge cleanly
    let same = merge_manifests(&base, &ours_disjoint, &ours_disjoint);
    assert!(same.conflicts.is_empty());
    assert_eq!(same.merged.names["alpha"], h2);

    // Divergent updates on same name emit a ManifestConflict
    let theirs_conflict = Manifest {
        hash_version: CURRENT_HASH_VERSION,
        names: BTreeMap::from([("alpha".into(), h4), ("beta".into(), h3)]),
        history: BTreeMap::from([
            ("alpha".into(), vec![h1, h4]),
            ("beta".into(), vec![h1, h3]),
        ]),
    };
    let conflicted = merge_manifests(&base, &ours_disjoint, &theirs_conflict);
    assert_eq!(conflicted.conflicts.len(), 1);
    assert_eq!(conflicted.conflicts[0].name, "alpha");
    assert_eq!(conflicted.conflicts[0].base, Some(h1));
    assert_eq!(conflicted.conflicts[0].ours, Some(h2));
    assert_eq!(conflicted.conflicts[0].theirs, Some(h4));
}

#[test]
fn test_pure_call_cse_and_sexpr_roundtrip() {
    let tmp = TempDir::new("pure_cse");
    let store = Store::open(&tmp.path).unwrap();

    let inc_src = "(program [] ((%x i64)) -> (i64)\n  (%one (const i64 1))\n  (%r (prim add %x %one))\n  (results %r))";
    let inc = canonicalize_and_hash(&parse_program(inc_src).unwrap()).unwrap();
    let inc_h = store.put(&inc).unwrap();

    let dup_src = format!(
        "(program [] ((%a i64)) -> (i64)
  (%c1 (call #{h} [] (i64) -> (i64) %a))
  (%c2 (call #{h} [] (i64) -> (i64) %a))
  (%prod (prim mul %c1 %c2))
  (results %prod))",
        h = inc_h.to_hex()
    );
    let single_src = format!(
        "(program [] ((%a i64)) -> (i64)
  (%c (call #{h} [] (i64) -> (i64) %a))
  (%prod (prim mul %c %c))
  (results %prod))",
        h = inc_h.to_hex()
    );

    let dup_c = canonicalize_and_hash(&parse_program(&dup_src).unwrap()).unwrap();
    let single_c = canonicalize_and_hash(&parse_program(&single_src).unwrap()).unwrap();
    assert_eq!(dup_c.canonical_bytes, single_c.canonical_bytes);
    assert_eq!(dup_c.hash, single_c.hash);
    assert_eq!(dup_c.program.nodes.len(), 2);

    let printed = print_program(&dup_c.program);
    let reparsed = parse_program(&printed).unwrap();
    let recom = canonicalize_and_hash(&reparsed).unwrap();
    assert_eq!(recom.canonical_bytes, dup_c.canonical_bytes);
    assert_eq!(recom.hash, dup_c.hash);

    store.put(&dup_c).unwrap();
    let mut host = RecordingHost::default();
    let res = exec_with_resolver(&dup_c, vec![HostArg::I64(4)], &mut host, &store, 100).unwrap();
    assert_eq!(res, vec![HostResult::I64(25)]); // (4 + 1) * (4 + 1)
}

#[test]
fn test_cli_store_demo_cloud() {
    let bin = env!("CARGO_BIN_EXE_binaric");
    let out = Command::new(bin)
        .args(["store", "demo-cloud"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "demo-cloud stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("bump_counter_v1:"));
    assert!(stdout.contains("bump_counter_v2:"));
    assert!(stdout.contains("pinned_v1"));
    assert!(stdout.contains("propagated_v2"));
    assert!(stdout.contains("{\"hits\": 13}"));
    assert!(stdout.contains("stdout=[\"first\"]"));
    assert!(stdout.contains("stdout=[\"repeat\"]"));
}
