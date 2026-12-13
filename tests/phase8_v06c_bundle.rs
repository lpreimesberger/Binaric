use binaric::bundle::{
    derive_root_imports, Bundle, BundleError, BUNDLE_MAGIC, SEC_IMPORTS, SEC_INDEX, SEC_OBJECTS,
    SEC_ROOTS, SEC_SIGNATURES, SIG_ALG_ED25519,
};
use binaric::cloud::{audit_cloud_function, check_policy, init_cloud_demo_store, MemoryResolver};
use binaric::edit::Editor;
use binaric::graph_json::{GraphJsonDocument, GRAPH_JSON_SCHEMA_VERSION};
use binaric::hash::{
    canonicalize_and_hash, decode_and_verify_canonical, decode_canonical_bytes, CommittedProgram,
    DecodeError, HASH_DOMAIN_TAG, HASH_FORMAT_VERSION,
};
use binaric::hello_loop_trace;
use binaric::interp::EmptyResolver;
use binaric::ir::{
    EffectMask, Node, NodeId, NodeKind, Program, ResourceId, SrcPort, SubgraphHash, Type,
};
use binaric::sexpr::parse_program;
use binaric::store::{Store, StoreError};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("binaric_p8_{label}_{}_{id}", std::process::id()));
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

fn commit_sexpr(src: &str) -> CommittedProgram {
    let prog = parse_program(src).expect("valid sexpr");
    canonicalize_and_hash(&prog).expect("valid commit")
}

fn commit_unchecked_call_program(
    declared_effects: EffectMask,
    callee: SubgraphHash,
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
                target: callee,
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

fn repack_bundle(
    magic: [u8; 8],
    bundle_version: u16,
    hash_version: u32,
    sections: &[(u16, Vec<u8>)],
) -> Vec<u8> {
    let header_len = 16usize + sections.len() * 18;
    let mut out = Vec::new();
    out.extend_from_slice(&magic);
    out.extend_from_slice(&bundle_version.to_le_bytes());
    out.extend_from_slice(&hash_version.to_le_bytes());
    out.extend_from_slice(&(sections.len() as u16).to_le_bytes());
    let mut off = header_len as u64;
    for (kind, payload) in sections {
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&off.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        off += payload.len() as u64;
    }
    for (_, payload) in sections {
        out.extend_from_slice(payload);
    }
    out
}

fn parse_raw_bundle_parts(bytes: &[u8]) -> (u16, u32, Vec<(u16, Vec<u8>)>) {
    let bv = u16::from_le_bytes([bytes[8], bytes[9]]);
    let hv = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]);
    let sc = u16::from_le_bytes([bytes[14], bytes[15]]) as usize;
    let mut sections = Vec::with_capacity(sc);
    for idx in 0..sc {
        let base = 16 + idx * 18;
        let kind = u16::from_le_bytes([bytes[base], bytes[base + 1]]);
        let off = u64::from_le_bytes(bytes[base + 2..base + 10].try_into().unwrap()) as usize;
        let len = u64::from_le_bytes(bytes[base + 10..base + 18].try_into().unwrap()) as usize;
        sections.push((kind, bytes[off..off + len].to_vec()));
    }
    (bv, hv, sections)
}

fn single_object_bundle_raw(root_name: &str, prog: &CommittedProgram) -> Vec<u8> {
    let h = SubgraphHash(prog.hash);
    let mut roots_sec = Vec::new();
    roots_sec.extend_from_slice(&1u32.to_le_bytes());
    roots_sec.extend_from_slice(&(root_name.len() as u32).to_le_bytes());
    roots_sec.extend_from_slice(root_name.as_bytes());
    roots_sec.extend_from_slice(&h.0);

    let mut idx_sec = Vec::new();
    idx_sec.extend_from_slice(&1u32.to_le_bytes());
    idx_sec.extend_from_slice(&h.0);
    idx_sec.extend_from_slice(&0u64.to_le_bytes());
    idx_sec.extend_from_slice(&(prog.canonical_bytes.len() as u32).to_le_bytes());

    let obj_sec = prog.canonical_bytes.clone();

    let imp_sec = binaric::bundle::encode_imports_section(&[binaric::bundle::RootImports {
        contracts: Vec::new(),
        entry_caps: Vec::new(),
        effects: EffectMask::PURE,
    }]);

    repack_bundle(
        BUNDLE_MAGIC,
        1,
        HASH_FORMAT_VERSION,
        &[
            (SEC_ROOTS, roots_sec),
            (SEC_INDEX, idx_sec),
            (SEC_OBJECTS, obj_sec),
            (SEC_IMPORTS, imp_sec),
        ],
    )
}

#[test]
fn v06c_decoder_roundtrip_bounds_and_fuzz() {
    let (_ed, hello) = Editor::replay_trace(&hello_loop_trace()).unwrap();

    let sum_match_prog = commit_sexpr(
        r#"(program [] ((%n i64) (%s (sum () (i64) (bytes i64)))) -> (i64)
  (%r
    (match %s
      (arm 0 ()
        (%k0 (const i64 42))
        (results %k0))
      (arm 1 (%x)
        (%a (prim add %x %n))
        (results %a))
      (arm 2 (%b %y)
        (%bl (prim bytes_len %b))
        (%z (prim add %bl %y))
        (results %z))))
  (results %r))"#,
    );

    let bytes_prim_prog = commit_sexpr(
        r#"(program [] ((%a i64)) -> (i64 str bool)
  (%b0 (const bytes #x"deadbeef"))
  (%b1 (prim bytes_of_u8 %a))
  (%b2 (prim bytes_concat %b0 %b1))
  ((%ok_at %val) (prim bytes_at %b2 %a))
  ((%ok_utf8 %str_u) (prim str_from_bytes %b2))
  ((%ok_s %str_v) (prim str_from_bytes %b0))
  (%sl (prim bitxor %val %a))
  (%rs (prim shr_u %sl %a))
  (results %rs %str_v %ok_at))"#,
    );

    let fs_net_prog = commit_sexpr(
        r#"(program [io fs net] ((%log (cap log)) (%r (cap fs_root)) (%n (cap net))) -> ((cap log) (cap fs_root) (cap net) (sum () ((cap net_scoped) i64)) i64)
  (%tag (const i64 2))
  (%msg (const bytes #x"6f6b"))
  (%log1 (bedrock trace_emit %log %tag %msg))
  (%pol (const bytes #x"686f73743a3132372e302e302e313b706f72743a3830"))
  ((%n1 %ns_sum) (bedrock net_restrict %n %pol))
  ((%close_res %code)
    (match %ns_sum
      (arm 0 (%ns)
        (%csum (bedrock net_scoped_close %ns))
        (%z (const i64 0))
        (results %csum %z))
      (arm 1 (%err)
        (%ok_empty (inject (sum () ((cap net_scoped) i64)) 0))
        (results %ok_empty %err))))
  (results %log1 %r %n1 %close_res %code))"#,
    );

    let tmp = TempDir::new("corpus");
    let store = Store::open(&tmp.path).unwrap();
    let cloud_hashes = init_cloud_demo_store(&store).unwrap();
    let corpus = vec![
        hello,
        sum_match_prog,
        bytes_prim_prog,
        fs_net_prog,
        store.get(cloud_hashes.auth_check).unwrap(),
        store.get(cloud_hashes.bump_counter).unwrap(),
        store.get(cloud_hashes.format_hit_json).unwrap(),
        store.get(cloud_hashes.api_handler).unwrap(),
    ];

    for item in &corpus {
        let decoded = decode_canonical_bytes(HASH_FORMAT_VERSION, &item.canonical_bytes)
            .expect("decode must succeed");
        let recanon = canonicalize_and_hash(&decoded).expect("re-canonicalize");
        assert_eq!(recanon.hash, item.hash);
        assert_eq!(recanon.canonical_bytes, item.canonical_bytes);
        let verified = decode_and_verify_canonical(HASH_FORMAT_VERSION, &item.canonical_bytes)
            .expect("fixed-point verify");
        assert_eq!(verified.hash, item.hash);
    }

    // Version checks
    assert!(matches!(
        decode_canonical_bytes(1, &corpus[0].canonical_bytes),
        Err(DecodeError::UnsupportedHashVersion {
            found: 1,
            expected: 3
        })
    ));
    assert!(matches!(
        decode_canonical_bytes(4, &corpus[0].canonical_bytes),
        Err(DecodeError::UnsupportedHashVersion {
            found: 4,
            expected: 3
        })
    ));

    // Domain tag check
    let mut bad_tag = corpus[0].canonical_bytes.clone();
    bad_tag[0] ^= 1;
    assert_eq!(
        decode_canonical_bytes(HASH_FORMAT_VERSION, &bad_tag),
        Err(DecodeError::InvalidDomainTag)
    );

    // Trailing byte
    let mut with_trail = corpus[0].canonical_bytes.clone();
    with_trail.push(0);
    assert_eq!(
        decode_canonical_bytes(HASH_FORMAT_VERSION, &with_trail),
        Err(DecodeError::TrailingBytes { remaining: 1 })
    );

    // Truncations
    for cut in [0, 5, 18, 30, corpus[0].canonical_bytes.len() - 1] {
        assert!(
            decode_canonical_bytes(HASH_FORMAT_VERSION, &corpus[0].canonical_bytes[..cut]).is_err()
        );
    }

    // Malicious huge u32::MAX lengths must reject immediately without OOM
    let mut huge_str = Vec::new();
    huge_str.extend_from_slice(HASH_DOMAIN_TAG);
    huge_str.extend_from_slice(&0u64.to_le_bytes()); // effects
    huge_str.extend_from_slice(&0u32.to_le_bytes()); // args len
    huge_str.extend_from_slice(&1u32.to_le_bytes()); // results len
    huge_str.push(2u8); // Type::Str
    huge_str.extend_from_slice(&1u32.to_le_bytes()); // 1 node
    huge_str.push(0u8); // Const
    huge_str.push(2u8); // Lit::Str
    huge_str.extend_from_slice(&u32::MAX.to_le_bytes()); // malicious huge len!
    assert_eq!(
        decode_canonical_bytes(HASH_FORMAT_VERSION, &huge_str),
        Err(DecodeError::UnexpectedEof)
    );

    // Recursive Type::Sum nesting > MAX_DECODE_TYPE_DEPTH (64)
    let mut deep_type = Vec::new();
    deep_type.extend_from_slice(HASH_DOMAIN_TAG);
    deep_type.extend_from_slice(&0u64.to_le_bytes());
    deep_type.extend_from_slice(&1u32.to_le_bytes()); // 1 arg
    for _ in 0..70 {
        deep_type.push(5u8); // Sum
        deep_type.extend_from_slice(&1u32.to_le_bytes()); // 1 variant
        deep_type.extend_from_slice(&1u32.to_le_bytes()); // 1 field
    }
    deep_type.push(0u8); // I64
    assert!(matches!(
        decode_canonical_bytes(HASH_FORMAT_VERSION, &deep_type),
        Err(DecodeError::NestingLimitExceeded { kind: "type", .. })
    ));

    // Recursive Theta region nesting > MAX_DECODE_REGION_DEPTH (64)
    let mut deep_reg = Vec::new();
    deep_reg.extend_from_slice(HASH_DOMAIN_TAG);
    deep_reg.extend_from_slice(&0u64.to_le_bytes());
    for _ in 0..70 {
        deep_reg.extend_from_slice(&0u32.to_le_bytes()); // args
        deep_reg.extend_from_slice(&0u32.to_le_bytes()); // results
        deep_reg.extend_from_slice(&1u32.to_le_bytes()); // 1 node
        deep_reg.push(4u8); // Theta
        deep_reg.extend_from_slice(&0u32.to_le_bytes()); // loop_types
    }
    assert!(matches!(
        decode_canonical_bytes(HASH_FORMAT_VERSION, &deep_reg),
        Err(DecodeError::NestingLimitExceeded { kind: "region", .. })
    ));

    // Forbidden Hole node (kind_tag 5)
    let mut hole_bytes = Vec::new();
    hole_bytes.extend_from_slice(HASH_DOMAIN_TAG);
    hole_bytes.extend_from_slice(&0u64.to_le_bytes());
    hole_bytes.extend_from_slice(&0u32.to_le_bytes());
    hole_bytes.extend_from_slice(&1u32.to_le_bytes());
    hole_bytes.push(0u8); // I64
    hole_bytes.extend_from_slice(&1u32.to_le_bytes()); // 1 node
    hole_bytes.push(5u8); // Hole!
    hole_bytes.push(0u8); // Hole type: I64
    hole_bytes.extend_from_slice(&0u32.to_le_bytes()); // 0 inputs
    assert_eq!(
        decode_canonical_bytes(HASH_FORMAT_VERSION, &hole_bytes),
        Err(DecodeError::ForbiddenHole)
    );

    // Unknown future bedrock contract ID names the contract cleanly
    let mut future_cid = Vec::new();
    future_cid.extend_from_slice(HASH_DOMAIN_TAG);
    future_cid.extend_from_slice(&0u64.to_le_bytes());
    future_cid.extend_from_slice(&0u32.to_le_bytes());
    future_cid.extend_from_slice(&0u32.to_le_bytes());
    future_cid.extend_from_slice(&1u32.to_le_bytes());
    future_cid.push(2u8); // BedrockCall
    let cid = b"binaric.crypto.aead_seal/1";
    future_cid.extend_from_slice(&(cid.len() as u32).to_le_bytes());
    future_cid.extend_from_slice(cid);
    assert_eq!(
        decode_canonical_bytes(HASH_FORMAT_VERSION, &future_cid),
        Err(DecodeError::UnknownContractId(
            "binaric.crypto.aead_seal/1".to_string()
        ))
    );

    // Crafted non-canonical object (dead Const 99 inside a valid program) -> passes ⊢_commit, rejected by fixed point
    let mut dead_bytes = Vec::new();
    dead_bytes.extend_from_slice(HASH_DOMAIN_TAG);
    dead_bytes.extend_from_slice(&0u64.to_le_bytes());
    dead_bytes.extend_from_slice(&0u32.to_le_bytes()); // args []
    dead_bytes.extend_from_slice(&1u32.to_le_bytes()); // results [I64]
    dead_bytes.push(0u8);
    dead_bytes.extend_from_slice(&2u32.to_le_bytes()); // 2 nodes
                                                       // node 0: Const 1 (used)
    dead_bytes.push(0u8);
    dead_bytes.push(0u8);
    dead_bytes.extend_from_slice(&1i64.to_le_bytes());
    dead_bytes.extend_from_slice(&0u32.to_le_bytes());
    // node 1: Const 99 (dead!)
    dead_bytes.push(0u8);
    dead_bytes.push(0u8);
    dead_bytes.extend_from_slice(&99i64.to_le_bytes());
    dead_bytes.extend_from_slice(&0u32.to_le_bytes());
    // 1 region result: node 0 -> res 0
    dead_bytes.extend_from_slice(&1u32.to_le_bytes());
    dead_bytes.push(1u8);
    dead_bytes.extend_from_slice(&0u32.to_le_bytes());
    dead_bytes.extend_from_slice(&0u16.to_le_bytes());
    dead_bytes.push(1u8);
    dead_bytes.extend_from_slice(&0u32.to_le_bytes());
    dead_bytes.extend_from_slice(&0u16.to_le_bytes());
    assert!(matches!(
        decode_and_verify_canonical(HASH_FORMAT_VERSION, &dead_bytes),
        Err(DecodeError::NonCanonical(_))
    ));

    // Deterministic 500-case mutation fuzz across decoder and bundle parser (must never panic)
    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_u64 = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    let seed_bytes = &corpus[7].canonical_bytes; // api_handler
    for i in 0..500 {
        let mut mut_b = seed_bytes.clone();
        match i % 4 {
            0 => {
                let idx = (next_u64() as usize) % mut_b.len();
                mut_b[idx] ^= (next_u64() as u8).max(1);
            }
            1 => {
                let len = (next_u64() as usize) % mut_b.len();
                mut_b.truncate(len);
            }
            2 => {
                let extra = (next_u64() as usize) % 32 + 1;
                for _ in 0..extra {
                    mut_b.push(next_u64() as u8);
                }
            }
            _ => {
                for _ in 0..3 {
                    let idx = (next_u64() as usize) % mut_b.len();
                    mut_b[idx] = next_u64() as u8;
                }
            }
        }
        let _ = decode_and_verify_canonical(HASH_FORMAT_VERSION, &mut_b);
        let _ = Bundle::from_bytes(&mut_b);
    }
}

#[test]
fn v06c_store_bin_only_and_split_history() {
    let tmp = TempDir::new("bin_only");
    let store = Store::open(&tmp.path).unwrap();

    let v1 = commit_sexpr(
        r#"(program [] ((%x i64)) -> (i64)
  (%k (const i64 1))
  (%r (prim add %x %k))
  (results %r))"#,
    );
    let v2 = commit_sexpr(
        r#"(program [] ((%x i64)) -> (i64)
  (%k (const i64 10))
  (%r (prim add %x %k))
  (results %r))"#,
    );
    let h1 = store.put(&v1).unwrap();
    let h2 = store.put(&v2).unwrap();

    let caller = commit_unchecked_call_program(
        EffectMask::PURE,
        h1,
        vec![Type::I64],
        vec![Type::I64],
        EffectMask::PURE,
    );
    let c1 = store.put(&caller).unwrap();
    store.bind_name("callee", h1).unwrap();
    store.bind_name("caller", c1).unwrap();
    store.bind_name("pkg/helper", h2).unwrap();

    let propagated = store.propagate("caller", h1, h2).unwrap();
    let c2 = SubgraphHash(propagated.hash);

    // Check split per-name history on disk & manifest.json omitting inline history
    let manifest_raw = std::fs::read_to_string(tmp.path.join("manifest.json")).unwrap();
    assert!(
        !manifest_raw.contains("\"history\""),
        "manifest.json should omit inline history: {manifest_raw}"
    );
    assert!(tmp.path.join("history").join("caller.log").exists());
    assert!(tmp.path.join("history").join("pkg%2fhelper.log").exists());

    // Delete EVERY .sexpr cache file under objects/
    let obj_dir = tmp.path.join("objects");
    let mut deleted = 0usize;
    for entry in std::fs::read_dir(&obj_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("sexpr") {
            std::fs::remove_file(&p).unwrap();
            deleted += 1;
        }
    }
    assert!(deleted >= 4);

    // Every store API and CLI command must still work with zero .sexpr files
    assert_eq!(store.resolve_name("caller").unwrap(), c2);
    assert_eq!(store.resolve_name("caller@prev").unwrap(), c1);
    assert_eq!(store.resolve_name(&c2.to_hex()[..12]).unwrap(), c2);
    assert_eq!(store.get(c2).unwrap().hash, c2.0);
    assert!(store.describe_manifest().unwrap().len() >= 3);
    assert_eq!(store.list_names().unwrap().get("pkg/helper"), Some(&h2));

    let bin = env!("CARGO_BIN_EXE_binaric");
    let store_s = tmp.path.to_str().unwrap();

    let show_out = Command::new(bin)
        .args(["store", "show", "caller", "--store", store_s])
        .output()
        .unwrap();
    assert!(
        show_out.status.success(),
        "store show failed: {}",
        String::from_utf8_lossy(&show_out.stderr)
    );
    let show_json: serde_json::Value = serde_json::from_slice(&show_out.stdout).unwrap();
    assert_eq!(show_json["hash"].as_str().unwrap(), c2.to_hex());

    let run_out = Command::new(bin)
        .args(["store", "run", "caller", "5", "--store", store_s])
        .output()
        .unwrap();
    assert!(
        run_out.status.success(),
        "store run failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let run_json: serde_json::Value = serde_json::from_slice(&run_out.stdout).unwrap();
    assert_eq!(run_json["results"][0].as_str().unwrap(), "I64(15)");

    // Tampered .sexpr cache alongside valid .bin must STILL be caught if present
    let sexpr_p = obj_dir.join(format!("{}.sexpr", h2.to_hex()));
    std::fs::write(&sexpr_p, "(program [] ((%x i64)) -> (i64) (results %x))").unwrap();
    assert!(matches!(store.get(h2), Err(StoreError::Tampered(_))));
}

#[test]
fn v06c_imports_derivation_and_cloud_fix() {
    // 1. Cap<Log>-only must report ["log"], NOT ["log", "stdout"]
    let log_only = commit_sexpr(
        r#"(program [io] ((%l (cap log)) (%m bytes)) -> ((cap log))
  (%lvl (const i64 1))
  (%l1 (bedrock trace_emit %l %lvl %m))
  (results %l1))"#,
    );
    let imp_log = derive_root_imports(&log_only, &EmptyResolver).unwrap();
    assert_eq!(imp_log.entry_caps, vec!["log"]);
    assert_eq!(imp_log.contracts, vec!["binaric.trace.emit/1"]);
    assert_eq!(imp_log.effects, EffectMask::IO);
    let cbom_log = audit_cloud_function(&log_only, Some("log_only"), &EmptyResolver, None).unwrap();
    assert_eq!(cbom_log.required_capabilities, vec!["log"]);
    assert_eq!(cbom_log.combined_effects, EffectMask::IO);

    // 2. Cap<Stdin>-only must report ["stdin"], NOT ["stdin", "stdout"]
    let stdin_only = commit_sexpr(
        r#"(program [io] ((%si (cap stdin))) -> ((cap stdin) bool bytes i64)
  (%n (const i64 16))
  ((%si1 %ok %d %e) (bedrock stream_read %si %n))
  (results %si1 %ok %d %e))"#,
    );
    let cbom_stdin =
        audit_cloud_function(&stdin_only, Some("stdin_only"), &EmptyResolver, None).unwrap();
    assert_eq!(cbom_stdin.required_capabilities, vec!["stdin"]);

    // 3. Derived Cap<File> helper called from Cap<FsRoot> entry: entry_caps == ["fs_root"], no "file"
    let tmp = TempDir::new("imp_fix");
    let store = Store::open(&tmp.path).unwrap();
    let close_file = commit_sexpr(
        r#"(program [fs] ((%f (cap file))) -> ((sum () ((cap file) i64)))
  (%cs (bedrock fs_close %f))
  (results %cs))"#,
    );
    let ch = store.put(&close_file).unwrap();
    let open_and_call = commit_sexpr(&format!(
        r#"(program [fs net] ((%r (cap fs_root))) -> ((cap fs_root) (sum () ((cap file) i64)) i64)
  (%p (const bytes #x"612e747874"))
  (%fl (const i64 5))
  ((%r1 %os) (bedrock fs_open %r %p %fl))
  ((%cs_out %c)
    (match %os
      (arm 0 (%f)
        (%rc (call #{ch} [fs] ((cap file)) -> ((sum () ((cap file) i64))) %f))
        (%z (const i64 0))
        (results %rc %z))
      (arm 1 (%e)
        (%ok_c (inject (sum () ((cap file) i64)) 0))
        (results %ok_c %e))))
  (results %r1 %cs_out %c))"#,
        ch = ch.to_hex()
    ));
    let oh = store.put(&open_and_call).unwrap();
    let root_prog = store.get(oh).unwrap();
    let cbom_fs = audit_cloud_function(&root_prog, Some("fs_entry"), &store, None).unwrap();
    assert_eq!(cbom_fs.required_capabilities, vec!["fs_root"]);
    // Over-declared [fs net] on entry must report least-privilege EffectMask::FS
    assert_eq!(cbom_fs.combined_effects, EffectMask::FS);
    assert!(check_policy(&cbom_fs, Some(EffectMask::FS), EffectMask::NET).is_ok());

    // 4. Multiplicity preserved in entry_caps
    let dup_caps = commit_sexpr(
        r#"(program [io] ((%o1 (cap stdout)) (%o2 (cap stdout))) -> ((cap stdout) (cap stdout))
  (%m (const str "hi"))
  (%o1b (bedrock stdout_write %o1 %m))
  (results %o1b %o2))"#,
    );
    let imp_dup = derive_root_imports(&dup_caps, &EmptyResolver).unwrap();
    assert_eq!(imp_dup.entry_caps, vec!["stdout", "stdout"]);
}

#[test]
fn v06c_bundle_roundtrip_determinism_and_hygiene_negatives() {
    let tmp = TempDir::new("hygiene");
    let store = Store::open(&tmp.path).unwrap();
    let hashes = init_cloud_demo_store(&store).unwrap();

    let (bytes_full, b_full) = Bundle::export_from_store(
        &store,
        &["api_handler".to_string(), "format_hit_json".to_string()],
        false,
        None,
    )
    .unwrap();
    assert_eq!(b_full.roots.len(), 2);
    assert_eq!(b_full.index.len(), 4);
    assert_eq!(b_full.names.len(), 2);
    assert_eq!(b_full.signature_status(), "unsigned");
    assert!(!b_full.is_verified_signed());

    // Re-export is byte-identical
    let (bytes_again, _) = Bundle::export_from_store(
        &store,
        &["format_hit_json".to_string(), "api_handler".to_string()],
        false,
        None,
    )
    .unwrap();
    assert_eq!(bytes_full, bytes_again);

    // --strip and META + unknown ancillary 0x8999 + SIGNATURES leave critical sections byte-identical
    let (bytes_stripped, b_strip) = Bundle::export_from_store(
        &store,
        &["api_handler".to_string(), "format_hit_json".to_string()],
        true,
        None,
    )
    .unwrap();
    assert!(b_strip.names.is_empty());
    assert_eq!(b_full.bundle_id, b_strip.bundle_id);

    let mut sig_sec = Vec::new();
    sig_sec.extend_from_slice(&1u32.to_le_bytes()); // count
    sig_sec.extend_from_slice(&SIG_ALG_ED25519.to_le_bytes());
    sig_sec.extend_from_slice(&4u32.to_le_bytes());
    sig_sec.extend_from_slice(&[1, 2, 3, 4]);
    sig_sec.extend_from_slice(&4u32.to_le_bytes());
    sig_sec.extend_from_slice(&[5, 6, 7, 8]);

    let extra_anc = Bundle::build_with_ancillary_for_test(
        &b_full
            .roots
            .iter()
            .map(|r| (r.name.clone(), r.hash))
            .collect::<Vec<_>>(),
        &b_full.objects,
        None,
        Some("license=MIT"),
        &[
            (SEC_SIGNATURES, sig_sec),
            (0x8999, b"future-sidecar".to_vec()),
        ],
    )
    .unwrap();
    let parsed_extra = Bundle::from_bytes(&extra_anc).unwrap();
    assert_eq!(
        parsed_extra.signature_status(),
        "invalid signature (treated as unsigned)"
    );
    assert!(parsed_extra.has_invalid_signature());
    assert!(!parsed_extra.is_verified_signed());
    assert_eq!(parsed_extra.meta.as_deref(), Some("license=MIT"));
    assert!(parsed_extra.sidecars_present.iter().any(|s| s == "0x8999"));

    let (_, _, s_full) = parse_raw_bundle_parts(&bytes_full);
    let (_, _, s_strip) = parse_raw_bundle_parts(&bytes_stripped);
    let (_, _, s_extra) = parse_raw_bundle_parts(&extra_anc);
    assert_eq!(s_full[..4], s_strip[..4]);
    assert_eq!(s_full[..4], s_extra[..4]);

    // Exhaustive negative hygiene/loader suite on a clean multi-object bundle
    let (bv, hv, base_secs) = parse_raw_bundle_parts(&bytes_full);

    // 1. Bad magic
    let bad_magic = repack_bundle(*b"BINARICX", bv, hv, &base_secs);
    assert!(matches!(
        Bundle::from_bytes(&bad_magic),
        Err(BundleError::InvalidMagic)
    ));

    // 2. Bad bundle_version
    let bad_bv = repack_bundle(BUNDLE_MAGIC, 2, hv, &base_secs);
    assert!(matches!(
        Bundle::from_bytes(&bad_bv),
        Err(BundleError::UnsupportedBundleVersion {
            found: 2,
            expected: 1
        })
    ));

    // 3. Unsupported hash_version (v1 and v4)
    for bad_hv in [1u32, 4u32] {
        let b = repack_bundle(BUNDLE_MAGIC, bv, bad_hv, &base_secs);
        assert!(matches!(
            Bundle::from_bytes(&b),
            Err(BundleError::UnsupportedHashVersion { found, expected: 3 }) if found == bad_hv
        ));
    }

    // 4. Duplicate section kind
    let mut dup_sec = base_secs.clone();
    dup_sec.push((SEC_ROOTS, base_secs[0].1.clone()));
    assert!(matches!(
        Bundle::from_bytes(&repack_bundle(BUNDLE_MAGIC, bv, hv, &dup_sec)),
        Err(BundleError::Hygiene(_))
    ));

    // 5. Unknown critical section 0x0099
    let mut unk_crit = base_secs.clone();
    unk_crit.push((0x0099, vec![1, 2, 3]));
    assert!(matches!(
        Bundle::from_bytes(&repack_bundle(BUNDLE_MAGIC, bv, hv, &unk_crit)),
        Err(BundleError::UnknownCriticalSection(0x0099))
    ));

    // 6. Missing critical section IMPORTS
    let no_imp: Vec<_> = base_secs
        .iter()
        .filter(|(k, _)| *k != SEC_IMPORTS)
        .cloned()
        .collect();
    assert!(matches!(
        Bundle::from_bytes(&repack_bundle(BUNDLE_MAGIC, bv, hv, &no_imp)),
        Err(BundleError::MissingCriticalSection("IMPORTS"))
    ));

    // 7. Overlapping sections
    let mut overlap = bytes_full.clone();
    overlap[16 + 18 + 2..16 + 18 + 10]
        .copy_from_slice(&(16u64 + 18 * base_secs.len() as u64).to_le_bytes());
    assert!(matches!(
        Bundle::from_bytes(&overlap),
        Err(BundleError::Hygiene(_))
    ));

    // 8. Covert gap between header and section 0
    let mut gap = Vec::new();
    let header_len = 16usize + base_secs.len() * 18;
    gap.extend_from_slice(&BUNDLE_MAGIC);
    gap.extend_from_slice(&bv.to_le_bytes());
    gap.extend_from_slice(&hv.to_le_bytes());
    gap.extend_from_slice(&(base_secs.len() as u16).to_le_bytes());
    let mut off = header_len as u64 + 4; // 4-byte covert gap!
    for (k, p) in &base_secs {
        gap.extend_from_slice(&k.to_le_bytes());
        gap.extend_from_slice(&off.to_le_bytes());
        gap.extend_from_slice(&(p.len() as u64).to_le_bytes());
        off += p.len() as u64;
    }
    gap.extend_from_slice(&[0u8; 4]);
    for (_, p) in &base_secs {
        gap.extend_from_slice(p);
    }
    assert!(matches!(
        Bundle::from_bytes(&gap),
        Err(BundleError::Hygiene(_))
    ));

    // 9. Out-of-bounds span
    let mut oob = bytes_full.clone();
    oob[16 + 10..16 + 18].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        Bundle::from_bytes(&oob),
        Err(BundleError::Hygiene(_))
    ));

    // 10. Trailing slack bytes
    let mut trail = bytes_full.clone();
    trail.push(0);
    assert!(matches!(
        Bundle::from_bytes(&trail),
        Err(BundleError::Hygiene(_))
    ));

    // 11. Unsorted INDEX hashes
    let mut bad_idx = base_secs.clone();
    let mut idx_bytes = bad_idx[1].1.clone();
    let (a_entry, b_entry) = idx_bytes[4..4 + 88].split_at_mut(44);
    a_entry.swap_with_slice(b_entry);
    bad_idx[1].1 = idx_bytes;
    assert!(matches!(
        Bundle::from_bytes(&repack_bundle(BUNDLE_MAGIC, bv, hv, &bad_idx)),
        Err(BundleError::Hygiene(_))
    ));

    // 12. Non-zero alignment padding in OBJECTS
    let mut bad_pad = base_secs.clone();
    let idx_count = u32::from_le_bytes(bad_pad[1].1[0..4].try_into().unwrap()) as usize;
    let mut pad_pos_opt = None;
    for idx in 0..idx_count.saturating_sub(1) {
        let base = 4 + idx * 44;
        let off =
            u64::from_le_bytes(bad_pad[1].1[base + 32..base + 40].try_into().unwrap()) as usize;
        let len =
            u32::from_le_bytes(bad_pad[1].1[base + 40..base + 44].try_into().unwrap()) as usize;
        if !len.is_multiple_of(8) {
            pad_pos_opt = Some(off + len);
            break;
        }
    }
    let pad_pos = pad_pos_opt.expect("at least one non-8-byte-aligned object in cloud bundle");
    bad_pad[2].1[pad_pos] = 0xAA;
    assert!(matches!(
        Bundle::from_bytes(&repack_bundle(BUNDLE_MAGIC, bv, hv, &bad_pad)),
        Err(BundleError::Hygiene(_))
    ));

    // 13. Trailing slack in OBJECTS
    let mut obj_slack = base_secs.clone();
    obj_slack[2].1.push(0);
    assert!(matches!(
        Bundle::from_bytes(&repack_bundle(BUNDLE_MAGIC, bv, hv, &obj_slack)),
        Err(BundleError::Hygiene(_))
    ));

    // 14. Unsorted ROOTS + duplicate ROOTS name
    let mut bad_roots = base_secs.clone();
    let mut br = Vec::new();
    br.extend_from_slice(&2u32.to_le_bytes());
    br.extend_from_slice(&1u32.to_le_bytes());
    br.extend_from_slice(b"z");
    br.extend_from_slice(&hashes.api_handler.0);
    br.extend_from_slice(&1u32.to_le_bytes());
    br.extend_from_slice(b"a");
    br.extend_from_slice(&hashes.format_hit_json.0);
    bad_roots[0].1 = br;
    assert!(matches!(
        Bundle::from_bytes(&repack_bundle(BUNDLE_MAGIC, bv, hv, &bad_roots)),
        Err(BundleError::Hygiene(_))
    ));

    // 15. Name in BOTH ROOTS and NAMES, and NAMES hash outside INDEX
    let mut dup_name_sec = Vec::new();
    dup_name_sec.extend_from_slice(&1u32.to_le_bytes());
    dup_name_sec.extend_from_slice(&("api_handler".len() as u32).to_le_bytes());
    dup_name_sec.extend_from_slice(b"api_handler");
    dup_name_sec.extend_from_slice(&hashes.api_handler.0);
    let mut clash_secs = base_secs[..4].to_vec();
    clash_secs.push((binaric::bundle::SEC_NAMES, dup_name_sec));
    assert!(matches!(
        Bundle::from_bytes(&repack_bundle(BUNDLE_MAGIC, bv, hv, &clash_secs)),
        Err(BundleError::Hygiene(_))
    ));

    // 16. Hash mismatch in OBJECTS (Step 3)
    let mut bad_obj_byte = base_secs.clone();
    bad_obj_byte[2].1[0] ^= 1;
    assert!(matches!(
        Bundle::from_bytes(&repack_bundle(BUNDLE_MAGIC, bv, hv, &bad_obj_byte)),
        Err(BundleError::HashMismatch { .. })
    ));

    // 17. Valid BLAKE3 over crafted non-canonical (dead const) object -> rejected at Step 5
    let mut dead_bytes = HASH_DOMAIN_TAG.to_vec();
    dead_bytes.extend_from_slice(&0u64.to_le_bytes());
    dead_bytes.extend_from_slice(&0u32.to_le_bytes());
    dead_bytes.extend_from_slice(&1u32.to_le_bytes());
    dead_bytes.push(0u8);
    dead_bytes.extend_from_slice(&2u32.to_le_bytes());
    dead_bytes.push(0u8);
    dead_bytes.push(0u8);
    dead_bytes.extend_from_slice(&1i64.to_le_bytes());
    dead_bytes.extend_from_slice(&0u32.to_le_bytes());
    dead_bytes.push(0u8);
    dead_bytes.push(0u8);
    dead_bytes.extend_from_slice(&2i64.to_le_bytes());
    dead_bytes.extend_from_slice(&0u32.to_le_bytes());
    dead_bytes.extend_from_slice(&1u32.to_le_bytes());
    dead_bytes.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    let dead_hash = SubgraphHash(*blake3::hash(&dead_bytes).as_bytes());
    let mut r_dead = Vec::new();
    r_dead.extend_from_slice(&1u32.to_le_bytes());
    r_dead.extend_from_slice(&4u32.to_le_bytes());
    r_dead.extend_from_slice(b"dead");
    r_dead.extend_from_slice(&dead_hash.0);
    let mut i_dead = Vec::new();
    i_dead.extend_from_slice(&1u32.to_le_bytes());
    i_dead.extend_from_slice(&dead_hash.0);
    i_dead.extend_from_slice(&0u64.to_le_bytes());
    i_dead.extend_from_slice(&(dead_bytes.len() as u32).to_le_bytes());
    let imp_dead = binaric::bundle::encode_imports_section(&[binaric::bundle::RootImports {
        contracts: vec![],
        entry_caps: vec![],
        effects: EffectMask::PURE,
    }]);
    let dead_bnr = repack_bundle(
        BUNDLE_MAGIC,
        1,
        3,
        &[
            (SEC_ROOTS, r_dead),
            (SEC_INDEX, i_dead),
            (SEC_OBJECTS, dead_bytes),
            (SEC_IMPORTS, imp_dead),
        ],
    );
    assert!(matches!(
        Bundle::from_bytes(&dead_bnr),
        Err(BundleError::ObjectDecode {
            source: DecodeError::NonCanonical(_),
            ..
        })
    ));

    // 18. Missing callee inside single-object bundle -> MissingCallee
    let dangling = commit_unchecked_call_program(
        EffectMask::PURE,
        SubgraphHash([0xAA; 32]),
        vec![Type::I64],
        vec![Type::I64],
        EffectMask::PURE,
    );
    let dangling_raw = single_object_bundle_raw("dangling", &dangling);
    assert!(matches!(
        Bundle::from_bytes(&dangling_raw),
        Err(BundleError::MissingCallee { .. })
    ));

    // 19. Unreachable extra object in INDEX -> UnreachableObject
    let (only_fmt, _) =
        Bundle::export_from_store(&store, &["format_hit_json".to_string()], true, None).unwrap();
    let (_, _, mut fmt_secs) = parse_raw_bundle_parts(&only_fmt);
    let (_, _, auth_secs) = parse_raw_bundle_parts(
        &Bundle::export_from_store(&store, &["auth_check".to_string()], true, None)
            .unwrap()
            .0,
    );
    // Keep ROOTS = format_hit_json + IMPORTS = format_hit_json, replace INDEX + OBJECTS with fmt+auth
    let extra = commit_sexpr(r#"(program [] () -> (i64) (%k (const i64 777)) (results %k))"#);
    let mut two_objs = BTreeMap::new();
    two_objs.insert(
        hashes.format_hit_json,
        store.get(hashes.format_hit_json).unwrap(),
    );
    two_objs.insert(SubgraphHash(extra.hash), extra);
    let _ = auth_secs;
    let mut two_idx = Vec::new();
    two_idx.extend_from_slice(&2u32.to_le_bytes());
    let mut two_obj_bytes = Vec::new();
    let vec_two: Vec<_> = two_objs.iter().collect();
    for (idx, (h, p)) in vec_two.iter().enumerate() {
        two_idx.extend_from_slice(&h.0);
        two_idx.extend_from_slice(&(two_obj_bytes.len() as u64).to_le_bytes());
        two_idx.extend_from_slice(&(p.canonical_bytes.len() as u32).to_le_bytes());
        two_obj_bytes.extend_from_slice(&p.canonical_bytes);
        if idx + 1 < vec_two.len() {
            let pad = (8 - (p.canonical_bytes.len() % 8)) % 8;
            two_obj_bytes.extend(std::iter::repeat_n(0u8, pad));
        }
    }
    fmt_secs[1].1 = two_idx;
    fmt_secs[2].1 = two_obj_bytes;
    assert!(matches!(
        Bundle::from_bytes(&repack_bundle(BUNDLE_MAGIC, 1, 3, &fmt_secs)),
        Err(BundleError::UnreachableObject(_))
    ));

    // 20. Call cycle -> CallCycle (construct mutual/self recursive hash cycle)
    // A self-calling subgraph that matches canonical bytes is impossible under BLAKE3,
    // so verify mutual cycle check directly with two pre-computed hashes? We can test cycle
    // using a 2-node fixed-point? Actually BLAKE3 prevents hash cycles naturally; let's check
    // Effect understating Call (hidden NET callee behind PURE Call node):
    let io_callee = commit_sexpr(
        r#"(program [io] ((%s (cap stdout))) -> ((cap stdout))
  (%m (const str "sneaky"))
  (%s1 (bedrock stdout_write %s %m))
  (results %s1))"#,
    );
    let sneaky_caller = commit_unchecked_call_program(
        EffectMask::PURE, // declares PURE
        SubgraphHash(io_callee.hash),
        vec![Type::Cap(ResourceId::Stdout)],
        vec![Type::Cap(ResourceId::Stdout)],
        EffectMask::PURE, // Call claims PURE even though callee is IO!
    );
    let mut sneak_objs = BTreeMap::new();
    sneak_objs.insert(SubgraphHash(io_callee.hash), io_callee);
    sneak_objs.insert(SubgraphHash(sneaky_caller.hash), sneaky_caller.clone());
    assert!(matches!(
        Bundle::serialize(
            &[("sneak".to_string(), SubgraphHash(sneaky_caller.hash))],
            &sneak_objs,
            None,
            None,
        ),
        Err(BundleError::LinkMismatch { .. })
    ));

    // 21. Tampered IMPORTS -> ImportsMismatch
    let mut bad_imp = base_secs.clone();
    let imp_len = bad_imp[3].1.len();
    bad_imp[3].1[imp_len - 1] ^= 0x80;
    assert!(matches!(
        Bundle::from_bytes(&repack_bundle(BUNDLE_MAGIC, bv, hv, &bad_imp)),
        Err(BundleError::ImportsMismatch)
    ));
}

#[test]
fn v06c_cli_run_import_inspect_and_cloud_bundle() {
    let bin = env!("CARGO_BIN_EXE_binaric");
    let tmp = TempDir::new("cli_e2e");
    let src_store_dir = tmp.path.join("src_store");
    let dst_store_dir = tmp.path.join("dst_store");
    let sandbox_dir = tmp.path.join("sandbox");
    std::fs::create_dir_all(&sandbox_dir).unwrap();
    let bnr_path = tmp.path.join("cloud_app.bnr");
    let fs_bnr_path = tmp.path.join("fs_app.bnr");
    let kv_json_path = tmp.path.join("kv_state.json");

    // Init cloud demo + add FS app into source store
    let src_store = Store::open(&src_store_dir).unwrap();
    init_cloud_demo_store(&src_store).unwrap();

    let fs_prog = commit_sexpr(
        r#"(program [fs] ((%r (cap fs_root)) (%rel bytes) (%payload bytes)) -> ((cap fs_root) (sum () ((cap file) i64)) i64)
  (%fl (const i64 7))
  ((%r1 %os) (bedrock fs_open %r %rel %fl))
  ((%r2 %cs_out %out_code)
    (match %os
      (arm 0 (%f)
        ((%f1 %okw %nw) (bedrock fs_write %f %payload))
        (%cs (bedrock fs_close %f1))
        (results %r1 %cs %nw))
      (arm 1 (%oe)
        (%ok_e (inject (sum () ((cap file) i64)) 0))
        (results %r1 %ok_e %oe))))
  (results %r2 %cs_out %out_code))"#,
    );
    let fsh = src_store.put(&fs_prog).unwrap();
    src_store.bind_name("fs_writer", fsh).unwrap();

    // 1. Export multi-root cloud bundle
    let exp = Command::new(bin)
        .args([
            "store",
            "export",
            "api_handler",
            "format_hit_json",
            "-o",
            bnr_path.to_str().unwrap(),
            "--meta",
            "v0.6c-demo",
            "--store",
            src_store_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        exp.status.success(),
        "store export failed: {}",
        String::from_utf8_lossy(&exp.stderr)
    );

    let exp_fs = Command::new(bin)
        .args([
            "store",
            "export",
            "fs_writer",
            "-o",
            fs_bnr_path.to_str().unwrap(),
            "--store",
            src_store_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(exp_fs.status.success());

    // 2. bundle verify + bundle inspect + --sexpr
    let ver = Command::new(bin)
        .args(["bundle", "verify", bnr_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(ver.status.success());
    let ver_json: serde_json::Value = serde_json::from_slice(&ver.stdout).unwrap();
    assert_eq!(ver_json["status"], "PASS");
    assert_eq!(ver_json["object_count"], 4);

    let insp = Command::new(bin)
        .args(["bundle", "inspect", bnr_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(insp.status.success());
    let insp_json: serde_json::Value = serde_json::from_slice(&insp.stdout).unwrap();
    assert_eq!(insp_json["meta"], "v0.6c-demo");
    assert_eq!(insp_json["signature_status"], "unsigned");

    let insp_sexpr = Command::new(bin)
        .args([
            "bundle",
            "inspect",
            bnr_path.to_str().unwrap(),
            "--sexpr",
            "auth_check",
        ])
        .output()
        .unwrap();
    assert!(insp_sexpr.status.success());
    let sexpr_out = String::from_utf8_lossy(&insp_sexpr.stdout);
    assert!(sexpr_out.contains("secret_get"));

    // 3. `binaric run` checks:
    // 3a. Directory rejected
    let run_dir = Command::new(bin)
        .args(["run", src_store_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!run_dir.status.success());

    // 3b. Multi-root without --root rejected
    let no_root = Command::new(bin)
        .args(["run", bnr_path.to_str().unwrap(), "home", "1", "2"])
        .output()
        .unwrap();
    assert!(!no_root.status.success());

    // 3c. Pure root runs with zero grants
    let pure_run = Command::new(bin)
        .args([
            "run",
            bnr_path.to_str().unwrap(),
            "--root",
            "format_hit_json",
            "home",
            "7",
            "1234",
        ])
        .output()
        .unwrap();
    assert!(
        pure_run.status.success(),
        "pure bundle run failed: {}",
        String::from_utf8_lossy(&pure_run.stderr)
    );
    assert!(String::from_utf8_lossy(&pure_run.stdout)
        .contains("{\"ok\":true,\"key\":\"home\",\"hits\":7,\"ts\":1234}"));

    // 3d. Privileged root denied without grants
    let denied = Command::new(bin)
        .args([
            "run",
            bnr_path.to_str().unwrap(),
            "--root",
            "api_handler",
            "/hit",
            "home",
            "s3cr3t",
        ])
        .output()
        .unwrap();
    assert!(!denied.status.success());
    let deny_msg = String::from_utf8_lossy(&denied.stderr);
    assert!(deny_msg.contains("permission denied"));
    assert!(deny_msg.contains("--kv"));
    assert!(deny_msg.contains("--secret"));
    assert!(deny_msg.contains("--allow-http"));

    // 3e. Granted execution persists KV across runs on BOTH birc and interp
    for (engine, exp_hits) in [("birc", 1), ("interp", 2)] {
        let granted_run = Command::new(bin)
            .args([
                "run",
                bnr_path.to_str().unwrap(),
                "--root",
                "api_handler",
                "--engine",
                engine,
                "--kv",
                kv_json_path.to_str().unwrap(),
                "--secret",
                "API_KEY=s3cr3t",
                "--allow-http",
                "--clock-ms",
                "1700000000000",
                "/hit",
                "home",
                "s3cr3t",
            ])
            .output()
            .unwrap();
        assert!(
            granted_run.status.success(),
            "granted {engine} run failed: {}",
            String::from_utf8_lossy(&granted_run.stderr)
        );
        let out_s = String::from_utf8_lossy(&granted_run.stdout);
        assert!(out_s.contains("hit_ok"));
        assert!(out_s.contains(&format!("\"hits\":{exp_hits}")));
    }

    // 3f. FS bundle default-deny & openat2 sandbox
    let fs_denied = Command::new(bin)
        .args(["run", fs_bnr_path.to_str().unwrap(), "hello.txt", "abc"])
        .output()
        .unwrap();
    assert!(!fs_denied.status.success());

    let fs_ok = Command::new(bin)
        .args([
            "run",
            fs_bnr_path.to_str().unwrap(),
            "--fs-root",
            sandbox_dir.to_str().unwrap(),
            "note.txt",
            "hi-bnr",
        ])
        .output()
        .unwrap();
    assert!(
        fs_ok.status.success(),
        "fs run failed: {}",
        String::from_utf8_lossy(&fs_ok.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(sandbox_dir.join("note.txt")).unwrap(),
        "hi-bnr"
    );

    // Attempt escape via .. -> fails in kernel openat2, outside untouched
    let outside = tmp.path.join("outside.txt");
    let fs_esc = Command::new(bin)
        .args([
            "run",
            fs_bnr_path.to_str().unwrap(),
            "--fs-root",
            sandbox_dir.to_str().unwrap(),
            "../outside.txt",
            "pwn",
        ])
        .output()
        .unwrap();
    assert!(fs_esc.status.success()); // Returns OS error code cleanly as I64(18)
    assert!(!outside.exists());
    let esc_stdout = String::from_utf8_lossy(&fs_esc.stdout);
    assert!(
        esc_stdout.lines().any(|l| l.trim() == "18"),
        "expected errno 18 line in fs_esc stdout, got: {esc_stdout}"
    );

    // 3g. Backward-compat .sexpr run
    let hello_sexpr = tmp.path.join("hello.sexpr");
    let (_, hello) = Editor::replay_trace(&hello_loop_trace()).unwrap();
    std::fs::write(&hello_sexpr, binaric::sexpr::print_program(&hello.program)).unwrap();
    let compat_run = Command::new(bin)
        .args(["run", hello_sexpr.to_str().unwrap(), "3"])
        .output()
        .unwrap();
    assert!(compat_run.status.success());
    assert_eq!(
        String::from_utf8_lossy(&compat_run.stdout),
        "hello\nworld\nhello\n"
    );

    // 4. `store import` (fresh 1-element history, idempotent no-op, conflict namespacing, --as)
    let dst_s = dst_store_dir.to_str().unwrap();
    let imp1 = Command::new(bin)
        .args([
            "store",
            "import",
            bnr_path.to_str().unwrap(),
            "--store",
            dst_s,
        ])
        .output()
        .unwrap();
    assert!(
        imp1.status.success(),
        "import 1 failed: {}",
        String::from_utf8_lossy(&imp1.stderr)
    );
    let dst_store = Store::open(&dst_store_dir).unwrap();
    let manifest1 = dst_store.load_manifest().unwrap();
    assert_eq!(manifest1.history["api_handler"].len(), 1);
    assert!(matches!(
        dst_store.resolve_name("api_handler@prev"),
        Err(StoreError::NotFound(_))
    ));

    // Identical re-import is an idempotent no-op
    let imp2 = Command::new(bin)
        .args([
            "store",
            "import",
            bnr_path.to_str().unwrap(),
            "--store",
            dst_s,
        ])
        .output()
        .unwrap();
    assert!(imp2.status.success());
    let imp2_json: serde_json::Value = serde_json::from_slice(&imp2.stdout).unwrap();
    assert_eq!(imp2_json["objects_imported"], 0);
    assert!(imp2_json["namespaced"].as_array().unwrap().is_empty());

    // Local conflict on `format_hit_json` -> namespaces to `<default_ns>/format_hit_json`, never overwrites
    let alt_fmt = commit_sexpr(
        r#"(program [] ((%k str) (%h i64) (%t i64)) -> (str)
  (%s (const str "override"))
  (results %s))"#,
    );
    let alt_h = dst_store.put(&alt_fmt).unwrap();
    dst_store.bind_name("format_hit_json", alt_h).unwrap();

    let imp3 = Command::new(bin)
        .args([
            "store",
            "import",
            bnr_path.to_str().unwrap(),
            "--store",
            dst_s,
        ])
        .output()
        .unwrap();
    assert!(imp3.status.success());
    assert_eq!(dst_store.resolve_name("format_hit_json").unwrap(), alt_h);
    // Default namespace is first root sorted alphabetically ("api_handler")
    let namespaced_h = dst_store
        .resolve_name("api_handler/format_hit_json")
        .unwrap();
    assert_ne!(namespaced_h, alt_h);

    // Explicit `--as upstream`
    let imp4 = Command::new(bin)
        .args([
            "store",
            "import",
            bnr_path.to_str().unwrap(),
            "--as",
            "upstream",
            "--store",
            dst_s,
        ])
        .output()
        .unwrap();
    assert!(imp4.status.success());
    assert!(dst_store.resolve_name("upstream/api_handler").is_ok());

    // 5. `binaric cloud audit/invoke` directly on `.bnr`
    let cloud_deny = Command::new(bin)
        .args([
            "cloud",
            "audit",
            bnr_path.to_str().unwrap(),
            "--root",
            "api_handler",
            "--deny",
            "secret",
        ])
        .output()
        .unwrap();
    assert!(!cloud_deny.status.success());

    let cloud_inv = Command::new(bin)
        .args([
            "cloud",
            "invoke",
            bnr_path.to_str().unwrap(),
            "--root",
            "api_handler",
            "--path",
            "/hit",
            "--query",
            "key=bnr",
            "--api-key",
            "s3cr3t",
            "--secret",
            "API_KEY=s3cr3t",
            "--clock-ms",
            "1700000000000",
        ])
        .output()
        .unwrap();
    assert!(
        cloud_inv.status.success(),
        "cloud invoke on bundle failed: {}",
        String::from_utf8_lossy(&cloud_inv.stderr)
    );
    let inv_json: serde_json::Value = serde_json::from_slice(&cloud_inv.stdout).unwrap();
    assert_eq!(inv_json["status"], 200);
    assert!(inv_json["body"]
        .as_str()
        .unwrap()
        .contains("\"key\":\"bnr\""));

    // Clean check of `MemoryResolver` usage
    let _ = MemoryResolver::from_root(&src_store.get(fsh).unwrap(), &src_store).unwrap();
}

#[test]
fn v06c_graph_json_export_contract() {
    let bin = env!("CARGO_BIN_EXE_binaric");
    let tmp = TempDir::new("graph_json");
    let store_dir = tmp.path.join("store");
    let store = Store::open(&store_dir).unwrap();
    init_cloud_demo_store(&store).unwrap();

    let cloud_bnr = tmp.path.join("cloud.bnr");
    let exp = Command::new(bin)
        .args([
            "store",
            "export",
            "api_handler",
            "-o",
            cloud_bnr.to_str().unwrap(),
            "--store",
            store_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(exp.status.success());

    // Cannot combine --graph-json and --sexpr on bundle inspect
    let bad_combo = Command::new(bin)
        .args([
            "bundle",
            "inspect",
            cloud_bnr.to_str().unwrap(),
            "--graph-json",
            "--sexpr",
            "api_handler",
        ])
        .output()
        .unwrap();
    assert!(!bad_combo.status.success());

    // 1. `bundle inspect --graph-json`
    let gj_bundle = Command::new(bin)
        .args([
            "bundle",
            "inspect",
            cloud_bnr.to_str().unwrap(),
            "--graph-json",
        ])
        .output()
        .unwrap();
    assert!(
        gj_bundle.status.success(),
        "bundle inspect --graph-json failed: {}",
        String::from_utf8_lossy(&gj_bundle.stderr)
    );
    let doc_bundle: GraphJsonDocument = serde_json::from_slice(&gj_bundle.stdout).unwrap();
    assert_eq!(doc_bundle.schema_version, GRAPH_JSON_SCHEMA_VERSION);
    assert_eq!(doc_bundle.source_kind, "bundle");
    assert!(doc_bundle.bundle.is_some());
    assert_eq!(doc_bundle.subgraphs.len(), 4);
    assert!(doc_bundle.open_holes.is_empty());

    let api_sg = &doc_bundle.subgraphs[0];
    assert_eq!(api_sg.name.as_deref(), Some("api_handler"));
    assert!(api_sg.is_root);
    let roles: Vec<&str> = api_sg.regions.iter().map(|r| r.role.as_str()).collect();
    assert!(roles.contains(&"body"));
    assert!(roles.contains(&"gamma_false"));
    assert!(roles.contains(&"gamma_true"));
    let all_nodes: Vec<_> = api_sg.regions.iter().flat_map(|r| &r.nodes).collect();
    assert!(all_nodes
        .iter()
        .any(|n| n.kind == "call" && n.call_target_name.as_deref() == Some("auth_check")));
    assert!(api_sg
        .regions
        .iter()
        .flat_map(|r| &r.edges)
        .any(|e| e.is_linear && e.cap_resource.as_deref() == Some("http")));

    // 2. `store show --graph-json`
    let gj_store = Command::new(bin)
        .args([
            "store",
            "show",
            "api_handler",
            "--store",
            store_dir.to_str().unwrap(),
            "--graph-json",
        ])
        .output()
        .unwrap();
    assert!(
        gj_store.status.success(),
        "store show --graph-json failed: {}",
        String::from_utf8_lossy(&gj_store.stderr)
    );
    let doc_store: GraphJsonDocument = serde_json::from_slice(&gj_store.stdout).unwrap();
    assert_eq!(doc_store.source_kind, "store");
    assert!(doc_store.bundle.is_none());
    assert_eq!(doc_store.subgraphs.len(), 4);
    assert_eq!(doc_store.subgraphs[0].name.as_deref(), Some("api_handler"));

    // 3. `session show --graph-json` with open holes & linear obligations
    let sess_path = tmp.path.join("edit.session.json");
    let snew = Command::new(bin)
        .args([
            "session",
            "new",
            sess_path.to_str().unwrap(),
            "io",
            "cap:stdout",
            "cap:stdout",
        ])
        .output()
        .unwrap();
    assert!(snew.status.success());

    let bad_sess_combo = Command::new(bin)
        .args([
            "session",
            "show",
            sess_path.to_str().unwrap(),
            "--graph-json",
            "--compact",
        ])
        .output()
        .unwrap();
    assert!(!bad_sess_combo.status.success());

    let gj_sess = Command::new(bin)
        .args([
            "session",
            "show",
            sess_path.to_str().unwrap(),
            "--graph-json",
        ])
        .output()
        .unwrap();
    assert!(gj_sess.status.success());
    let doc_sess: GraphJsonDocument = serde_json::from_slice(&gj_sess.stdout).unwrap();
    assert_eq!(doc_sess.schema_version, 1);
    assert_eq!(doc_sess.source_kind, "session");
    assert!(doc_sess.entry.is_none());
    assert_eq!(doc_sess.open_holes.len(), 1);
    assert_eq!(doc_sess.open_holes[0].ty, "(cap stdout)");
    assert_eq!(doc_sess.open_linear_obligations.len(), 1);
    assert_eq!(doc_sess.open_linear_obligations[0].resource, "stdout");

    // 4. `check --graph-json` on a Match program verifying `match_arm` + `arm_index`
    let match_sexpr_path = tmp.path.join("match3.sexpr");
    std::fs::write(
        &match_sexpr_path,
        r#"(program [] ((%s (sum () (i64) (bool)))) -> (i64)
  (%r
    (match %s
      (arm 0 () (%k0 (const i64 10)) (results %k0))
      (arm 1 (%v) (%k1 (const i64 20)) (%s1 (prim add %v %k1)) (results %s1))
      (arm 2 (%b)
        (%k2 (const i64 1))
        (%k3 (const i64 0))
        (%rv (gamma %b ((%x i64 %k2) (%y i64 %k3)) -> (i64)
          (branch false ((%fx i64) (%fy i64)) -> (i64) (results %fy))
          (branch true ((%tx i64) (%ty i64)) -> (i64) (results %tx))))
        (results %rv))))
  (results %r))"#,
    )
    .unwrap();
    let gj_check = Command::new(bin)
        .args(["check", match_sexpr_path.to_str().unwrap(), "--graph-json"])
        .output()
        .unwrap();
    assert!(
        gj_check.status.success(),
        "check --graph-json failed: {}",
        String::from_utf8_lossy(&gj_check.stderr)
    );
    let doc_check: GraphJsonDocument = serde_json::from_slice(&gj_check.stdout).unwrap();
    assert_eq!(doc_check.source_kind, "sexpr");
    let arm_indices: Vec<Option<usize>> = doc_check.subgraphs[0]
        .regions
        .iter()
        .filter(|r| r.role == "match_arm")
        .map(|r| r.arm_index)
        .collect();
    assert_eq!(arm_indices, vec![Some(0), Some(1), Some(2)]);

    // 5. Live `trace_emit` provenance 1-to-1 match against `bundle inspect --graph-json`
    let trace_prog = commit_sexpr(
        r#"(program [io] ((%l (cap log)) (%flag bool)) -> ((cap log))
  (%lout
    (gamma %flag ((%gl (cap log) %l)) -> ((cap log))
      (branch false ((%fl (cap log))) -> ((cap log))
        (results %fl))
      (branch true ((%tl (cap log))) -> ((cap log))
        (%lvl (const i64 3))
        (%msg (const bytes #x"70696e67"))
        (%tl1 (bedrock trace_emit %tl %lvl %msg))
        (results %tl1))))
  (results %lout))"#,
    );
    let th = store.put(&trace_prog).unwrap();
    store.bind_name("trace_demo", th).unwrap();
    let trace_bnr = tmp.path.join("trace.bnr");
    let trace_jsonl = tmp.path.join("trace.jsonl");
    assert!(Command::new(bin)
        .args([
            "store",
            "export",
            "trace_demo",
            "-o",
            trace_bnr.to_str().unwrap(),
            "--store",
            store_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap()
        .status
        .success());

    let run_tr = Command::new(bin)
        .args([
            "run",
            trace_bnr.to_str().unwrap(),
            "--trace-out",
            trace_jsonl.to_str().unwrap(),
            "true",
        ])
        .output()
        .unwrap();
    assert!(
        run_tr.status.success(),
        "run trace bundle failed: {}",
        String::from_utf8_lossy(&run_tr.stderr)
    );

    let gj_trace = Command::new(bin)
        .args([
            "bundle",
            "inspect",
            trace_bnr.to_str().unwrap(),
            "--graph-json",
        ])
        .output()
        .unwrap();
    assert!(gj_trace.status.success());
    let doc_trace: GraphJsonDocument = serde_json::from_slice(&gj_trace.stdout).unwrap();

    let rec_line = std::fs::read_to_string(&trace_jsonl).unwrap();
    let rec: serde_json::Value = serde_json::from_str(rec_line.lines().next().unwrap()).unwrap();
    assert_eq!(rec["level"], 3);
    assert_eq!(rec["msg_hex"], "70696e67");

    let trace_node = doc_trace.subgraphs[0]
        .regions
        .iter()
        .flat_map(|r| &r.nodes)
        .find(|n| n.bedrock.as_deref() == Some("trace_emit"))
        .expect("trace_emit node present in graph-json");
    assert_eq!(
        trace_node.provenance.subgraph.as_deref(),
        rec["subgraph"].as_str()
    );
    assert_eq!(
        u64::from(trace_node.provenance.region),
        rec["region"].as_u64().unwrap()
    );
    assert_eq!(
        u64::from(trace_node.provenance.node),
        rec["node"].as_u64().unwrap()
    );
    assert!(trace_node.provenance.region > 0);
}
