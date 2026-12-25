//! Bootstrap Stage 1: the pure-Binaric canonical RVSDG verifier against the Stage 0 corpus.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::PathBuf;

use binaric::blake3_ref::{blake3_ref_graph, BLAKE3_SUBGRAPH_NAMES};
use binaric::bytecode::{compile_to_bytecode, vm_exec_with_options, BytecodeImage, ImageCache};
use binaric::hash::{
    canonicalize_and_hash, decode_canonical_bytes, CommittedProgram, DecodeError,
    HASH_FORMAT_VERSION,
};
use binaric::interp::{
    exec_with_resolver, ExecLimits, HostArg, HostResult, InterpError, RecordingHost,
    SubgraphResolver,
};
use binaric::ir::{EffectMask, SubgraphHash};
use binaric::sexpr::{parse_program_with_resolver, CallTargetResolver, ResolvedCallTarget};

const FUEL: u64 = 500_000_000;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn stage1_dir() -> PathBuf {
    repo_root().join("tools/bootstrap/stage1")
}

fn corpus_dir() -> PathBuf {
    repo_root().join("tools/bootstrap/corpus")
}

const STAGE1_ORDER: &[&str] = &[
    "s1_u8",
    "s1_u16",
    "s1_u32",
    "s1_u64",
    "s1_slice",
    "s1_append",
    "s1_put8",
    "s1_put16",
    "s1_put32",
    "s1_put64",
    "s1_finish",
    "s1_utf8",
    "s1_bits_ok",
    "s1_bput",
    "s1_bget",
    "s1_btype",
    "s1_bstr",
    "s1_btypes",
    "s1_blaw",
    "s1_mask",
    "s1_has_prim",
    "s1_has_id",
    "s1_step",
    "s1_type",
    "s1_types",
    "s1_bytes",
    "s1_text",
    "s1_edge",
    "s1_node",
    "s1_fget",
    "s1_fput",
    "s1_ins",
    "s1_res",
    "s1_rstep",
    "s1_region",
    "s1_verify",
];

struct Named {
    by_name: BTreeMap<String, CommittedProgram>,
    by_hash: HashMap<[u8; 32], CommittedProgram>,
    images: BTreeMap<String, BytecodeImage>,
    cache: ImageCache,
}

impl CallTargetResolver for Named {
    fn resolve_call_target(&self, spec: &str) -> Result<ResolvedCallTarget, String> {
        let c = self
            .by_name
            .get(spec)
            .ok_or_else(|| format!("unknown callee @{spec}"))?;
        let body = &c.program.regions[&c.program.body];
        Ok(ResolvedCallTarget {
            hash: SubgraphHash(c.hash),
            effects: c.program.declared_effects,
            arg_types: body.args.clone(),
            result_types: body.results.clone(),
        })
    }
}

impl SubgraphResolver for Named {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
        self.by_hash
            .get(&hash.0)
            .cloned()
            .ok_or_else(|| InterpError::RuntimeError(format!("unresolved #{}", hash.to_hex())))
    }
}

fn load_named() -> Named {
    let mut named = Named {
        by_name: BTreeMap::new(),
        by_hash: HashMap::new(),
        images: BTreeMap::new(),
        cache: ImageCache::default(),
    };
    let graph = blake3_ref_graph();
    for name in BLAKE3_SUBGRAPH_NAMES {
        named
            .by_name
            .insert(name.to_string(), graph.closure[&graph.named[name]].clone());
    }
    for name in STAGE1_ORDER {
        let path = stage1_dir().join(format!("{name}.sexpr"));
        let src = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let prog = parse_program_with_resolver(&src, Some(&named))
            .unwrap_or_else(|e| panic!("{name}: parse failed: {e}"));
        let committed = canonicalize_and_hash(&prog)
            .unwrap_or_else(|e| panic!("{name}: commit failed: {e:?}\n{src}"));
        assert!(
            committed.program.declared_effects.is_pure(),
            "{name} must be pure"
        );
        named.by_name.insert(name.to_string(), committed);
    }
    for (name, committed) in &named.by_name {
        named.by_hash.insert(committed.hash, committed.clone());
        named
            .images
            .insert(name.clone(), compile_to_bytecode(committed));
    }
    named
}

fn run_birc(named: &Named, root: &str, args: Vec<HostArg>) -> Vec<HostResult> {
    let image = &named.images[root];
    let mut h = RecordingHost::default();
    vm_exec_with_options(
        image,
        args,
        &mut h,
        named,
        ExecLimits::fuel_only(FUEL),
        true,
        Some(&named.cache),
    )
    .unwrap_or_else(|e| panic!("{root} birc: {e}"))
}

fn run_both(named: &Named, root: &str, args: Vec<HostArg>) -> Vec<HostResult> {
    let prog = &named.by_name[root];
    let mut h1 = RecordingHost::default();
    let interp = exec_with_resolver(prog, args.clone(), &mut h1, named, FUEL)
        .unwrap_or_else(|e| panic!("{root} interp: {e}"));
    let birc = run_birc(named, root, args);
    assert_eq!(interp, birc, "{root}: interp != BIRC");
    interp
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("hex"))
        .collect()
}

fn kv(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once(" = ") {
            out.insert(k.to_string(), v.to_string());
        }
    }
    out
}

fn apply_mutation(bytes: &[u8], recipe: &str) -> Vec<u8> {
    let mut v = bytes.to_vec();
    let parts: Vec<&str> = recipe.split(':').collect();
    match parts.as_slice() {
        ["truncate", n] => {
            let n: usize = n.parse().unwrap();
            v.truncate(v.len() - n);
        }
        ["truncate_to", n] => v.truncate(n.parse().unwrap()),
        ["append", h] => v.extend_from_slice(&unhex(h)),
        ["xor", off, h] => {
            let off: usize = off.parse().unwrap();
            v[off] ^= unhex(h)[0];
        }
        other => panic!("unknown mutate recipe {other:?}"),
    }
    v
}

fn canonical_of(path: &PathBuf) -> Vec<u8> {
    let src = fs::read_to_string(path).unwrap();
    let prog = parse_program_with_resolver(&src, None).unwrap();
    canonicalize_and_hash(&prog).unwrap().canonical_bytes
}

fn table() -> Vec<u8> {
    fs::read(corpus_dir().join("contract_table.bin")).unwrap()
}

fn decode_code(err: &DecodeError) -> i64 {
    match err {
        DecodeError::InvalidDomainTag => 1,
        DecodeError::InvalidEffectBits(_) => 2,
        DecodeError::UnexpectedEof => 3,
        DecodeError::TrailingBytes { .. } => 4,
        DecodeError::ForbiddenHole => 5,
        DecodeError::NestingLimitExceeded { .. } => 6,
        DecodeError::ResourceLimitExceeded { .. } => 7,
        DecodeError::InvalidUtf8 => 8,
        DecodeError::UnknownTypeTag(_) => 9,
        DecodeError::UnknownResourceCode(_) => 10,
        DecodeError::UnknownParamResource { .. } => 11,
        DecodeError::UnknownNodeKind(_) => 12,
        DecodeError::UnknownLitTag(_) => 13,
        DecodeError::UnknownPrimOp(_) => 14,
        DecodeError::UnknownContractId(_) => 15,
        DecodeError::InvalidBool(_) => 16,
        DecodeError::InvalidEdge(_) => 17,
        DecodeError::NonCanonical(_) => 18,
        other => panic!("unmapped decode error {other:?}"),
    }
}

struct Verdict {
    ok: bool,
    err: i64,
    effects: i64,
    hash: Vec<u8>,
}

fn decode_verdict(got: Vec<HostResult>) -> Verdict {
    match got.as_slice() {
        [HostResult::Bool(ok), HostResult::I64(err), HostResult::I64(effects), HostResult::Bytes(hash)] => {
            Verdict {
                ok: *ok,
                err: *err,
                effects: *effects,
                hash: hash.clone(),
            }
        }
        other => panic!("s1_verify returned {other:?}"),
    }
}

fn verify(named: &Named, blob: &[u8], contracts: &[u8]) -> Verdict {
    decode_verdict(run_both(
        named,
        "s1_verify",
        vec![
            HostArg::Bytes(blob.to_vec()),
            HostArg::Bytes(contracts.to_vec()),
        ],
    ))
}

fn verify_birc(named: &Named, blob: &[u8], contracts: &[u8]) -> Verdict {
    decode_verdict(run_birc(
        named,
        "s1_verify",
        vec![
            HostArg::Bytes(blob.to_vec()),
            HostArg::Bytes(contracts.to_vec()),
        ],
    ))
}

fn check_verdict_against_rust(label: &str, blob: &[u8], got: Verdict) {
    match decode_canonical_bytes(HASH_FORMAT_VERSION, blob) {
        Ok(prog) => {
            assert!(got.ok, "{label}: Stage 1 rejected a blob Rust decoded");
            assert_eq!(got.err, 0, "{label}: err");
            assert_eq!(
                got.effects,
                prog.declared_effects.bits() as i64,
                "{label}: effects"
            );
            assert_eq!(got.hash, blake3::hash(blob).as_bytes(), "{label}: blake3");
        }
        Err(err) => {
            assert!(
                !got.ok,
                "{label}: Stage 1 accepted a blob Rust rejected as {err:?}"
            );
            assert_eq!(got.err, decode_code(&err), "{label}: {err:?}");
            assert_eq!(got.effects, 0, "{label}: effects on reject");
            assert!(got.hash.is_empty(), "{label}: hash on reject");
        }
    }
}

fn assert_matches_rust(named: &Named, label: &str, blob: &[u8], contracts: &[u8]) {
    let got = verify(named, blob, contracts);
    check_verdict_against_rust(label, blob, got);
}

fn assert_matches_rust_birc(named: &Named, label: &str, blob: &[u8], contracts: &[u8]) {
    let got = verify_birc(named, blob, contracts);
    check_verdict_against_rust(label, blob, got);
}

fn u32le(n: u32) -> [u8; 4] {
    n.to_le_bytes()
}

fn header() -> Vec<u8> {
    let mut b = b"binaric-rvsdg-v0.13".to_vec();
    b.extend_from_slice(&0u64.to_le_bytes());
    b
}

fn empty_region(nodes: &[u8], node_count: u32) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&u32le(0));
    b.extend_from_slice(&u32le(0));
    b.extend_from_slice(&u32le(node_count));
    b.extend_from_slice(nodes);
    b.extend_from_slice(&u32le(0));
    b
}

fn blob_with_nodes(nodes: &[u8], node_count: u32) -> Vec<u8> {
    let mut b = header();
    b.extend(empty_region(nodes, node_count));
    b
}

fn nested_theta(depth: u32) -> Vec<u8> {
    // Innermost region is empty. Each wrapper is one theta whose body is the previous region.
    let mut region = empty_region(&[], 0);
    for _ in 0..depth {
        let mut node = vec![4];
        node.extend_from_slice(&u32le(0)); // loop types
        node.extend_from_slice(&region);
        node.extend_from_slice(&u32le(0)); // inputs
        region = empty_region(&node, 1);
    }
    let mut b = header();
    b.extend(region);
    b
}

fn nested_sum_arg(depth: u32) -> Vec<u8> {
    let mut ty = vec![0]; // i64
    for _ in 0..depth {
        let mut next = vec![5];
        next.extend_from_slice(&u32le(1));
        next.extend_from_slice(&u32le(1));
        next.extend(ty);
        ty = next;
    }
    let mut region = Vec::new();
    region.extend_from_slice(&u32le(1));
    region.extend(ty);
    region.extend_from_slice(&u32le(0));
    region.extend_from_slice(&u32le(0));
    region.extend_from_slice(&u32le(0));
    let mut b = header();
    b.extend(region);
    b
}

#[test]
fn stage1_contract_mask_matches_rust() {
    let named = load_named();
    let got = run_both(&named, "s1_mask", vec![HostArg::Bytes(table())]);
    assert_eq!(
        got,
        vec![HostResult::I64(EffectMask::ALL_KNOWN_BITS as i64)]
    );
}

#[test]
fn stage1_accept_corpus() {
    let named = load_named();
    let contracts = table();
    let mut rows: Vec<_> = fs::read_dir(corpus_dir().join("accept"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("row"))
        .collect();
    rows.sort();
    assert!(!rows.is_empty());
    for path in rows {
        let fields = kv(&fs::read_to_string(&path).unwrap());
        let blob = unhex(&fields["canonical_hex"]);
        let effects =
            i64::from_str_radix(fields["declared_effects"].trim_start_matches("0x"), 16).unwrap();
        let hash = unhex(&fields["hash"]);
        let got = verify(&named, &blob, &contracts);
        assert!(got.ok, "{} rejected with {}", path.display(), got.err);
        assert_eq!(got.err, 0);
        assert_eq!(got.effects, effects, "{}", path.display());
        assert_eq!(got.hash, hash, "{}", path.display());
    }
}

#[test]
fn stage1_blake3_ref_blobs() {
    let named = load_named();
    let contracts = table();
    let fields = kv(&fs::read_to_string(corpus_dir().join("blake3_ref.row")).unwrap());
    let mut n = 0;
    for name in BLAKE3_SUBGRAPH_NAMES {
        let blob = unhex(&fields[&format!("{name}.canonical_hex")]);
        let hash = unhex(&fields[&format!("{name}.hash")]);
        let got = verify(&named, &blob, &contracts);
        assert!(got.ok, "{name} rejected with {}", got.err);
        assert_eq!(got.effects, 0, "{name}");
        assert_eq!(got.hash, hash, "{name}");
        n += 1;
    }
    assert_eq!(n, 10);
}

#[test]
fn stage1_decode_reject_corpus() {
    let named = load_named();
    let contracts = table();
    let mut rows: Vec<_> = fs::read_dir(corpus_dir().join("reject"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("row"))
        .collect();
    rows.sort();
    let mut seen = 0;
    for path in rows {
        let fields = kv(&fs::read_to_string(&path).unwrap());
        if fields.get("stage").map(String::as_str) != Some("decode") {
            continue;
        }
        let name = path.file_stem().unwrap().to_str().unwrap();
        let source = if let Some(base) = fields.get("base") {
            corpus_dir().join("accept").join(format!("{base}.sexpr"))
        } else {
            corpus_dir().join("reject").join(format!("{name}.sexpr"))
        };
        let mut blob = canonical_of(&source);
        if let Some(recipe) = fields.get("mutate") {
            blob = apply_mutation(&blob, recipe);
        }
        assert_matches_rust(&named, name, &blob, &contracts);
        seen += 1;
    }
    assert!(seen >= 6, "expected the decode reject rows, saw {seen}");
}

#[test]
fn stage1_synthesized_rejects() {
    let named = load_named();
    let contracts = table();
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();

    cases.push(("hole", blob_with_nodes(&[5], 1)));

    let mut unknown_ty = header();
    unknown_ty.extend_from_slice(&u32le(1));
    unknown_ty.push(99);
    unknown_ty.extend_from_slice(&u32le(0));
    unknown_ty.extend_from_slice(&u32le(0));
    unknown_ty.extend_from_slice(&u32le(0));
    cases.push(("unknown_type", unknown_ty));

    let mut bad_res = header();
    bad_res.extend_from_slice(&u32le(1));
    bad_res.extend_from_slice(&[3, 99]);
    bad_res.extend_from_slice(&u32le(0));
    bad_res.extend_from_slice(&u32le(0));
    bad_res.extend_from_slice(&u32le(0));
    cases.push(("unknown_resource", bad_res));

    let mut bad_param = header();
    bad_param.extend_from_slice(&u32le(1));
    bad_param.extend_from_slice(&[6, 1, 99, 0]);
    bad_param.extend_from_slice(&u32le(0));
    bad_param.extend_from_slice(&u32le(0));
    bad_param.extend_from_slice(&u32le(0));
    cases.push(("unknown_param", bad_param));

    cases.push(("unknown_node", blob_with_nodes(&[99], 1)));
    cases.push(("unknown_lit", blob_with_nodes(&[0, 99, 0, 0, 0, 0], 1)));
    cases.push(("unknown_prim", blob_with_nodes(&[1, 255, 0, 0, 0, 0], 1)));

    let mut bad_id = vec![2];
    bad_id.extend_from_slice(&u32le(4));
    bad_id.extend_from_slice(b"nope");
    bad_id.extend_from_slice(&u32le(0));
    cases.push(("unknown_contract", blob_with_nodes(&bad_id, 1)));

    cases.push(("invalid_bool", blob_with_nodes(&[0, 1, 2, 0, 0, 0, 0], 1)));

    let mut bad_utf8 = vec![0, 2];
    bad_utf8.extend_from_slice(&u32le(1));
    bad_utf8.push(0xff);
    bad_utf8.extend_from_slice(&u32le(0));
    cases.push(("invalid_utf8", blob_with_nodes(&bad_utf8, 1)));

    let mut bad_edge = header();
    bad_edge.extend_from_slice(&u32le(0));
    bad_edge.extend_from_slice(&u32le(0));
    bad_edge.extend_from_slice(&u32le(0));
    bad_edge.extend_from_slice(&u32le(1));
    cases.push(("invalid_edge", bad_edge));

    cases.push(("type_depth", nested_sum_arg(66)));
    cases.push(("region_depth", nested_theta(66)));

    let mut par0 = vec![11];
    par0.extend_from_slice(&u32le(0));
    par0.extend_from_slice(&u32le(0));
    cases.push(("par0", blob_with_nodes(&par0, 1)));

    cases.push(("chan", blob_with_nodes(&[13, 99, 0, 0, 0, 0, 0], 1)));

    for (label, blob) in cases {
        let err = decode_canonical_bytes(HASH_FORMAT_VERSION, &blob)
            .expect_err(&format!("{label} must be rejected by Rust"));
        let got = verify(&named, &blob, &contracts);
        assert!(!got.ok, "{label}: Stage 1 accepted");
        assert_eq!(got.err, decode_code(&err), "{label}: rust {err:?}");
    }
}

#[test]
fn stage1_one_byte_mutation_matches_decode() {
    let named = load_named();
    let contracts = table();
    let mut mutations: Vec<(String, Vec<u8>)> = Vec::new();
    for name in ["write_hi", "par_pure"] {
        let blob = canonical_of(&corpus_dir().join("accept").join(format!("{name}.sexpr")));
        for pos in 0..blob.len() {
            for mask in [0x01u8, 0xff] {
                let mut m = blob.clone();
                m[pos] ^= mask;
                let label = format!("{name}@{pos}^{mask:#x}");
                if mask == 0x01 && (pos == 0 || pos == 19 || pos == 26 || pos % 64 == 0) {
                    assert_matches_rust(&named, &label, &m, &contracts);
                }
                mutations.push((label, m));
            }
        }
    }

    // Warm the shared ImageCache once before fanning out across workers.
    let _ = verify_birc(&named, &mutations[0].1, &contracts);
    let n_threads = 4.min(mutations.len());
    let chunk_size = mutations.len().div_ceil(n_threads);
    std::thread::scope(|s| {
        for chunk in mutations.chunks(chunk_size) {
            let named = &named;
            let contracts = &contracts;
            s.spawn(move || {
                for (label, blob) in chunk {
                    assert_matches_rust_birc(named, label, blob, contracts);
                }
            });
        }
    });
}

#[test]
fn stage1_verifies_itself() {
    let named = load_named();
    let contracts = table();
    let both = ["s1_verify", "s1_region", "s1_type", "s1_edge", "s1_mask"];
    for name in STAGE1_ORDER {
        let committed = &named.by_name[*name];
        let got = if both.contains(name) {
            verify(&named, &committed.canonical_bytes, &contracts)
        } else {
            verify_birc(&named, &committed.canonical_bytes, &contracts)
        };
        assert!(got.ok, "{name} rejected with {}", got.err);
        assert_eq!(got.err, 0);
        assert_eq!(got.effects, 0, "{name}");
        assert_eq!(got.hash, committed.hash, "{name}");
    }
}
