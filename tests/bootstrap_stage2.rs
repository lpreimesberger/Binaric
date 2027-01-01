//! Bootstrap Stage 2: check-encoding plus the pure-Binaric semantic checker.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, OnceLock};

type CheckJob = (String, Vec<u8>, bool);

thread_local! {
    static CHECK_JOBS: RefCell<Option<Vec<CheckJob>>> = const { RefCell::new(None) };
}

use binaric::blake3_ref::{blake3_ref_graph, BLAKE3_SUBGRAPH_NAMES};
use binaric::bytecode::{compile_to_bytecode, vm_exec_with_options, BytecodeImage, ImageCache};
use binaric::check::CheckError;
use binaric::hash::{
    canonicalize_and_hash, check_encoded_bytes, decode_canonical_bytes, decode_check_bytes,
    encode_check_bytes, CommittedProgram, DecodeError, CHECK_FORMAT_VERSION, HASH_FORMAT_VERSION,
};
use binaric::interp::{
    exec_with_resolver, ExecLimits, HostArg, HostResult, InterpError, RecordingHost,
    SubgraphResolver,
};
use binaric::ir::{
    ChanTypedOp, EffectMask, KeyAlg, Lit, Node, NodeId, NodeKind, PrimOp, Program, RegionId,
    ResourceId, SrcPort, SubgraphHash, Type,
};
use binaric::sexpr::{parse_program_with_resolver, CallTargetResolver, ResolvedCallTarget};

const FUEL: u64 = 500_000_000;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn stage1_dir() -> PathBuf {
    repo_root().join("tools/bootstrap/stage1")
}

fn stage2_dir() -> PathBuf {
    repo_root().join("tools/bootstrap/stage2")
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

const STAGE2_ORDER: &[&str] = &[
    "s2_param",
    "s2_at",
    "s2_bty",
    "s2_bvar",
    "s2_bslow",
    "s2_bskip",
    "s2_tys",
    "s2_law",
    "s2_mask",
    "s2_tone",
    "s2_tstep",
    "s2_type",
    "s2_tyslow",
    "s2_types",
    "s2_raw",
    "s2_at1",
    "s2_pslice",
    "s2_find",
    "s2_str",
    "s2_npay10",
    "s2_npay9",
    "s2_npay8",
    "s2_npay7",
    "s2_npay6",
    "s2_npay5",
    "s2_npay4",
    "s2_npay3",
    "s2_npay2",
    "s2_npay",
    "s2_pskip",
    "s2_edge",
    "s2_eloop",
    "s2_rstep",
    "s2_walk",
    "s2_span",
    "s2_skip",
    "s2_cap",
    "s2_b2c",
    "s2_tlist",
    "s2_cat",
    "s2_one",
    "s2_bslice",
    "s2_tend",
    "s2_offs",
    "s2_nth",
    "s2_wfslow",
    "s2_wf",
    "s2_wfs",
    "s2_linslow",
    "s2_lin",
    "s2_lsum",
    "s2_lsums",
    "s2_caps",
    "s2_rcmp",
    "s2_sort",
    "s2_ceq",
    "s2_pack",
    "s2_chan",
    "s2_var",
    "s2_spawn",
    "s2_sigb",
    "s2_sig",
    "s2_rh",
    "s2_rlook",
    "s2_e2",
    "s2_nsort",
    "s2_index",
    "s2_nloc",
    "s2_nget",
    "s2_sigs",
    "s2_sget",
    "s2_nodes",
    "s2_arm",
    "s2_kids",
    "s2_stn",
    "s2_st1",
    "s2_src",
    "s2_kahn",
    "s2_uses",
    "s2_flow",
    "s2_fl1",
    "s2_sem",
    "s2_check",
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

fn load_cell(named: &mut Named, dir: &Path, name: &str) {
    let path = dir.join(format!("{name}.sexpr"));
    let src = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let prog = parse_program_with_resolver(&src, Some(named))
        .unwrap_or_else(|e| panic!("{name}: parse failed: {e}\n{src}"));
    let committed = canonicalize_and_hash(&prog)
        .unwrap_or_else(|e| panic!("{name}: commit failed: {e:?}\n{src}"));
    assert!(
        committed.program.declared_effects.is_pure(),
        "{name} must be pure"
    );
    named.by_name.insert(name.to_string(), committed);
}

fn load_named() -> &'static Named {
    static NAMED: OnceLock<Named> = OnceLock::new();
    NAMED.get_or_init(build_named)
}

fn build_named() -> Named {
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
        load_cell(&mut named, &stage1_dir(), name);
    }
    for name in STAGE2_ORDER {
        load_cell(&mut named, &stage2_dir(), name);
    }
    for (name, committed) in &named.by_name {
        named.by_hash.insert(committed.hash, committed.clone());
        named
            .images
            .insert(name.clone(), compile_to_bytecode(committed));
    }
    named
}

fn run_both(named: &Named, root: &str, args: Vec<HostArg>) -> Vec<HostResult> {
    let prog = &named.by_name[root];
    let mut h1 = RecordingHost::default();
    let interp = exec_with_resolver(prog, args.clone(), &mut h1, named, FUEL)
        .unwrap_or_else(|e| panic!("{root} interp: {e}"));
    let image = &named.images[root];
    let mut h = RecordingHost::default();
    let birc = vm_exec_with_options(
        image,
        args,
        &mut h,
        named,
        ExecLimits::fuel_only(FUEL),
        true,
        Some(&named.cache),
    )
    .unwrap_or_else(|e| panic!("{root} birc: {e}"));
    assert_eq!(interp, birc, "{root}: interp != BIRC");
    interp
}

#[test]
fn stage2_type_slice_smoke() {
    let named = load_named();
    let mut blob = Vec::new();
    blob.extend_from_slice(&1u32.to_le_bytes());
    blob.push(0); // i64
    let got = run_both(
        named,
        "s2_types",
        vec![HostArg::Bytes(blob), HostArg::I64(0)],
    );
    assert_eq!(
        got,
        vec![HostResult::I64(0), HostResult::I64(5), HostResult::I64(1)]
    );

    let bad = {
        let mut b = Vec::new();
        b.extend_from_slice(&1u32.to_le_bytes());
        b.push(9);
        b
    };
    let got = run_both(
        named,
        "s2_types",
        vec![HostArg::Bytes(bad), HostArg::I64(0)],
    );
    assert_eq!(got[0], HostResult::I64(9));

    let table = contracts();
    let got = run_both(named, "s2_mask", vec![HostArg::Bytes(table.clone())]);
    assert_eq!(got, vec![HostResult::I64(65535)]);
    let got = run_both(named, "s2_mask", vec![HostArg::Bytes(table[..16].to_vec())]);
    assert_eq!(got, vec![HostResult::I64(-1)]);
}

#[test]
fn stage2_walk_accepts_write_hi() {
    let named = load_named();
    let src = fs::read_to_string(repo_root().join("tools/bootstrap/corpus/accept/write_hi.sexpr"))
        .unwrap();
    let prog = parse_program_with_resolver(&src, None).unwrap();
    let blob = encode_check_bytes(&prog).unwrap();
    let contracts =
        fs::read(repo_root().join("tools/bootstrap/corpus/contract_table.bin")).unwrap();
    let got = run_both(
        named,
        "s2_walk",
        vec![
            HostArg::Bytes(blob.clone()),
            HostArg::I64(27),
            HostArg::Bytes(contracts),
            HostArg::I64(0xffff),
        ],
    );
    assert_eq!(got[0], HostResult::I64(0), "{got:?}");
    assert_eq!(got[1], HostResult::I64(blob.len() as i64), "{got:?}");
    for name in [
        "if_flag",
        "par_pure",
        "hello_loop",
        "buf_all_ops",
        "typed_chan_copy_lifecycle",
    ] {
        let src = fs::read_to_string(
            repo_root().join(format!("tools/bootstrap/corpus/accept/{name}.sexpr")),
        )
        .unwrap();
        let prog = parse_program_with_resolver(&src, None).unwrap();
        let blob = encode_check_bytes(&prog).unwrap();
        let contracts =
            fs::read(repo_root().join("tools/bootstrap/corpus/contract_table.bin")).unwrap();
        let got = run_both(
            named,
            "s2_walk",
            vec![
                HostArg::Bytes(blob.clone()),
                HostArg::I64(27),
                HostArg::Bytes(contracts),
                HostArg::I64(0xffff),
            ],
        );
        assert_eq!(got[0], HostResult::I64(0), "{name} {got:?}");
        assert_eq!(got[1], HostResult::I64(blob.len() as i64), "{name} {got:?}");
    }
}

#[test]
fn stage2_check_decodes_write_hi_and_rejects_canonical_tag() {
    let named = load_named();
    let src = fs::read_to_string(repo_root().join("tools/bootstrap/corpus/accept/write_hi.sexpr"))
        .unwrap();
    let prog = parse_program_with_resolver(&src, None).unwrap();
    let blob = encode_check_bytes(&prog).unwrap();
    let contracts =
        fs::read(repo_root().join("tools/bootstrap/corpus/contract_table.bin")).unwrap();
    let got = run_both(
        named,
        "s2_check",
        vec![HostArg::Bytes(blob), HostArg::Bytes(contracts.clone())],
    );
    assert_eq!(got[0], HostResult::Bool(true), "{got:?}");
    assert_eq!(got[1], HostResult::I64(0), "{got:?}");

    let canonical = canonicalize_and_hash(&prog).unwrap().canonical_bytes;
    let bad = run_both(
        named,
        "s2_check",
        vec![HostArg::Bytes(canonical), HostArg::Bytes(contracts)],
    );
    assert_eq!(bad[0], HostResult::Bool(false));
    assert_eq!(bad[1], HostResult::I64(1));
}

#[test]
fn stage2_cap_translates_stdout_and_rewrites_pin() {
    let named = load_named();
    let stdout = run_both(
        named,
        "s2_cap",
        vec![HostArg::Bytes(b"stdout".to_vec()), HostArg::I64(-1)],
    );
    assert_eq!(stdout[0], HostResult::Bool(true));
    assert_eq!(stdout[1], HostResult::Bytes(vec![3, 0]));
    let pin = run_both(
        named,
        "s2_cap",
        vec![HostArg::Bytes(b"pin:0".to_vec()), HostArg::I64(7)],
    );
    assert_eq!(pin[0], HostResult::Bool(true));
    assert_eq!(pin[1], HostResult::Bytes(vec![6, 2, 7, 0]));
}

#[test]
fn stage2_well_formed_rejects_buf_in_sum() {
    let named = load_named();
    // Sum with one variant containing Buf.
    let bad = vec![
        1, 0, 0, 0, // one type
        5, // sum
        1, 0, 0, 0, // one variant
        1, 0, 0, 0, // one field
        7, // buf
    ];
    let got = run_both(named, "s2_wfs", vec![HostArg::Bytes(bad)]);
    assert_eq!(got, vec![HostResult::I64(20)]);

    let ok = vec![1, 0, 0, 0, 7];
    let got = run_both(named, "s2_wfs", vec![HostArg::Bytes(ok)]);
    assert_eq!(got, vec![HostResult::I64(0)]);

    let linear_sum = vec![1, 0, 0, 0, 5, 1, 0, 0, 0, 1, 0, 0, 0, 3, 0];
    let got = run_both(named, "s2_lsum", vec![HostArg::Bytes(linear_sum)]);
    assert_eq!(got, vec![HostResult::Bool(true)]);
    let copy = vec![1, 0, 0, 0, 0];
    let got = run_both(named, "s2_lsum", vec![HostArg::Bytes(copy)]);
    assert_eq!(got, vec![HostResult::Bool(false)]);

    // stdout cap then stdin cap, versus the reverse order.
    let ab = vec![2, 0, 0, 0, 3, 0, 3, 6];
    let ba = vec![2, 0, 0, 0, 3, 6, 3, 0];
    let got = run_both(
        named,
        "s2_ceq",
        vec![HostArg::Bytes(ab), HostArg::Bytes(ba)],
    );
    assert_eq!(got, vec![HostResult::Bool(true)]);

    let src = fs::read_to_string(repo_root().join("tools/bootstrap/corpus/accept/write_hi.sexpr"))
        .unwrap();
    let prog = parse_program_with_resolver(&src, None).unwrap();
    let blob = encode_check_bytes(&prog).unwrap();
    let contracts =
        fs::read(repo_root().join("tools/bootstrap/corpus/contract_table.bin")).unwrap();
    // header 27, args 6, results 6, node count 4 => first node at 43
    let got = run_both(
        named,
        "s2_sig",
        vec![
            HostArg::Bytes(blob),
            HostArg::Bytes(contracts.clone()),
            HostArg::I64(43),
        ],
    );
    assert_eq!(got[0], HostResult::I64(0), "{got:?}");
    assert_eq!(got[1], HostResult::Bytes(vec![0, 0, 0, 0]), "{got:?}");
    assert_eq!(got[2], HostResult::Bytes(vec![1, 0, 0, 0, 2]), "{got:?}");

    let src = fs::read_to_string(repo_root().join("tools/bootstrap/corpus/accept/write_hi.sexpr"))
        .unwrap();
    let prog = parse_program_with_resolver(&src, None).unwrap();
    let blob = encode_check_bytes(&prog).unwrap();
    let got = run_both(
        named,
        "s2_nodes",
        vec![
            HostArg::Bytes(blob.clone()),
            HostArg::I64(27),
            HostArg::Bytes(vec![]),
        ],
    );
    assert_eq!(got[0], HostResult::I64(2), "{got:?}");

    let src = fs::read_to_string(repo_root().join("tools/bootstrap/corpus/accept/write_hi.sexpr"))
        .unwrap();
    let prog = parse_program_with_resolver(&src, None).unwrap();
    let blob = encode_check_bytes(&prog).unwrap();
    let table = contracts.clone();
    let (starts, ends, nodes, cache) = check_tables(named, &blob, &table);
    let got = run_both(
        named,
        "s2_st1",
        vec![
            HostArg::Bytes(blob.clone()),
            HostArg::Bytes(table.clone()),
            HostArg::I64(0xffff),
            HostArg::Bytes(starts),
            HostArg::Bytes(ends),
            HostArg::Bytes(nodes.clone()),
            HostArg::Bytes(cache),
        ],
    );
    assert_eq!(got, vec![HostResult::I64(0)], "{got:?}");

    let src = fs::read_to_string(
        repo_root().join("tools/bootstrap/corpus/reject/buf_in_sum_field.sexpr"),
    )
    .unwrap();
    let prog = parse_program_with_resolver(&src, None).unwrap();
    let blob = encode_check_bytes(&prog).unwrap();
    let (starts, ends, nodes_bad, cache) = check_tables(named, &blob, &table);
    let got = run_both(
        named,
        "s2_st1",
        vec![
            HostArg::Bytes(blob),
            HostArg::Bytes(table),
            HostArg::I64(0xffff),
            HostArg::Bytes(starts),
            HostArg::Bytes(ends),
            HostArg::Bytes(nodes_bad),
            HostArg::Bytes(cache),
        ],
    );
    assert_eq!(got, vec![HostResult::I64(20)], "{got:?}");

    let src = fs::read_to_string(repo_root().join("tools/bootstrap/corpus/accept/write_hi.sexpr"))
        .unwrap();
    let prog = parse_program_with_resolver(&src, None).unwrap();
    let blob = encode_check_bytes(&prog).unwrap();
    let nodes_only = run_both(
        named,
        "s2_nodes",
        vec![
            HostArg::Bytes(blob.clone()),
            HostArg::I64(27),
            HostArg::Bytes(nodes.clone()),
        ],
    );
    let HostResult::Bytes(offs) = nodes_only[1].clone() else {
        panic!("offs");
    };
    let got = run_both(
        named,
        "s2_kahn",
        vec![
            HostArg::Bytes(blob),
            HostArg::Bytes(offs),
            HostArg::I64(2),
            HostArg::Bytes(nodes),
        ],
    );
    assert_eq!(got, vec![HostResult::I64(0)], "{got:?}");
}

fn check_tables(
    named: &Named,
    blob: &[u8],
    contracts: &[u8],
) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let walk = run_both(
        named,
        "s2_walk",
        vec![
            HostArg::Bytes(blob.to_vec()),
            HostArg::I64(27),
            HostArg::Bytes(contracts.to_vec()),
            HostArg::I64(0xffff),
        ],
    );
    let HostResult::Bytes(starts) = walk[2].clone() else {
        panic!("starts");
    };
    let ends = run_both(
        named,
        "s2_e2",
        vec![
            HostArg::Bytes(blob.to_vec()),
            HostArg::Bytes(contracts.to_vec()),
            HostArg::I64(0xffff),
            HostArg::Bytes(starts.clone()),
        ],
    );
    let HostResult::Bytes(ends) = ends[0].clone() else {
        panic!("ends");
    };
    let indexed = run_both(
        named,
        "s2_index",
        vec![
            HostArg::Bytes(blob.to_vec()),
            HostArg::Bytes(contracts.to_vec()),
            HostArg::I64(0xffff),
            HostArg::Bytes(starts.clone()),
            HostArg::Bytes(ends.clone()),
        ],
    );
    let HostResult::Bytes(nodes) = indexed[0].clone() else {
        panic!("nodes");
    };
    let cached = run_both(
        named,
        "s2_sigs",
        vec![
            HostArg::Bytes(blob.to_vec()),
            HostArg::Bytes(contracts.to_vec()),
            HostArg::Bytes(nodes.clone()),
        ],
    );
    let HostResult::Bytes(cache) = cached[0].clone() else {
        panic!("cache");
    };
    (starts, ends, nodes, cache)
}

fn contracts() -> Vec<u8> {
    fs::read(repo_root().join("tools/bootstrap/corpus/contract_table.bin")).unwrap()
}

fn verdict_code(err: &DecodeError) -> i64 {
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
        DecodeError::Check(CheckError::Structural(_)) => 20,
        DecodeError::Check(CheckError::TypeMismatch { .. }) => 21,
        DecodeError::Check(CheckError::CycleDetected(_)) => 22,
        DecodeError::Check(CheckError::InvalidHoleOutDegree(_, _)) => 23,
        DecodeError::Check(CheckError::UseAfterMove { .. }) => 24,
        DecodeError::Check(CheckError::HoleForbidden(_)) => 25,
        DecodeError::Check(CheckError::UnconsumedLinear { .. }) => 26,
        DecodeError::Check(CheckError::EffectViolation { .. }) => 27,
        other => panic!("unmapped {other:?}"),
    }
}

struct CorpusNamed {
    by_name: BTreeMap<String, CommittedProgram>,
}

impl CallTargetResolver for CorpusNamed {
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

fn parse_corpus(src: &str, named: &CorpusNamed) -> binaric::ir::Program {
    parse_program_with_resolver(src, Some(named)).unwrap()
}

fn expect_check(named: &Named, label: &str, blob: &[u8], both: bool) {
    let collected = CHECK_JOBS.with(|jobs| {
        if let Some(jobs) = jobs.borrow_mut().as_mut() {
            jobs.push((label.to_string(), blob.to_vec(), both));
            true
        } else {
            false
        }
    });
    if collected {
        return;
    }
    expect_check_now(named, label, blob, both);
}

fn with_collected_checks(named: &Named, body: impl FnOnce()) {
    CHECK_JOBS.with(|jobs| *jobs.borrow_mut() = Some(Vec::new()));
    body();
    let jobs = CHECK_JOBS.with(|jobs| jobs.borrow_mut().take().unwrap());
    run_checks(named, jobs);
}

fn run_checks(named: &Named, jobs: Vec<CheckJob>) {
    if jobs.is_empty() {
        return;
    }
    if let Some((label, blob, both)) = jobs.iter().find(|job| job.2).or_else(|| jobs.first()) {
        expect_check_now(named, label, blob, *both);
    }
    let n_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(jobs.len())
        .max(1);
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..n_threads {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if i >= jobs.len() {
                    break;
                }
                let (label, blob, both) = &jobs[i];
                expect_check_now(named, label, blob, *both);
            });
        }
    });
}

struct CheckSlots {
    free: Mutex<usize>,
    ready: Condvar,
}

fn with_check_slot<R>(f: impl FnOnce() -> R) -> R {
    static SLOTS: OnceLock<CheckSlots> = OnceLock::new();
    let slots = SLOTS.get_or_init(|| CheckSlots {
        free: Mutex::new(
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4),
        ),
        ready: Condvar::new(),
    });
    {
        let mut free = slots.free.lock().unwrap();
        while *free == 0 {
            free = slots.ready.wait(free).unwrap();
        }
        *free -= 1;
    }
    struct Release<'a>(&'a CheckSlots);
    impl Drop for Release<'_> {
        fn drop(&mut self) {
            let mut free = self.0.free.lock().unwrap();
            *free += 1;
            self.0.ready.notify_one();
        }
    }
    let _release = Release(slots);
    f()
}

fn expect_check_now(named: &Named, label: &str, blob: &[u8], both: bool) {
    with_check_slot(|| expect_check_now_inner(named, label, blob, both));
}

fn expect_check_now_inner(named: &Named, label: &str, blob: &[u8], both: bool) {
    let contracts = contracts();
    let rust = check_encoded_bytes(CHECK_FORMAT_VERSION, blob);
    let args = vec![HostArg::Bytes(blob.to_vec()), HostArg::Bytes(contracts)];
    let got = if both {
        run_both(named, "s2_check", args)
    } else {
        let image = &named.images["s2_check"];
        let mut host = RecordingHost::default();
        vm_exec_with_options(
            image,
            args,
            &mut host,
            named,
            ExecLimits::fuel_only(FUEL),
            true,
            Some(&named.cache),
        )
        .unwrap_or_else(|e| panic!("{label} birc: {e}"))
    };
    match rust {
        Ok(mask) => {
            assert_eq!(got[0], HostResult::Bool(true), "{label} {got:?}");
            assert_eq!(got[1], HostResult::I64(0), "{label} {got:?}");
            assert_eq!(
                got[2],
                HostResult::I64(mask.bits() as i64),
                "{label} effects {got:?}"
            );
        }
        Err(err) => {
            assert_eq!(
                got[0],
                HostResult::Bool(false),
                "{label} rust {err:?} {got:?}"
            );
            assert_eq!(
                got[1],
                HostResult::I64(verdict_code(&err)),
                "{label} rust {err:?} {got:?}"
            );
            assert_eq!(got[2], HostResult::I64(0), "{label} {got:?}");
        }
    }
}

#[test]
fn stage2_corpus_matches_rust() {
    let named = load_named();
    with_collected_checks(named, || stage2_corpus_matches_rust_body(named));
}

fn stage2_corpus_matches_rust_body(named: &Named) {
    let accept = repo_root().join("tools/bootstrap/corpus/accept");
    let mut names: Vec<_> = fs::read_dir(&accept)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("sexpr"))
        .collect();
    names.sort();
    assert_eq!(names.len(), 16);
    let mut corpus = CorpusNamed {
        by_name: BTreeMap::new(),
    };
    let write_src =
        fs::read_to_string(repo_root().join("tools/bootstrap/corpus/accept/write_hi.sexpr"))
            .unwrap();
    let write_prog = parse_program_with_resolver(&write_src, None).unwrap();
    corpus.by_name.insert(
        "write_hi".into(),
        canonicalize_and_hash(&write_prog).unwrap(),
    );
    for path in names {
        let name = path.file_stem().unwrap().to_string_lossy().to_string();
        let src = fs::read_to_string(&path).unwrap();
        let parsed = parse_corpus(&src, &corpus);
        let committed = canonicalize_and_hash(&parsed).unwrap();
        let raw = encode_check_bytes(&parsed).unwrap();
        expect_check(named, &format!("{name} raw"), &raw, true);
        let canon_check = encode_check_bytes(&committed.program).unwrap();
        expect_check(named, &format!("{name} committed"), &canon_check, true);
        let decoded = decode_check_bytes(CHECK_FORMAT_VERSION, &canon_check).unwrap();
        let again = canonicalize_and_hash(&decoded).unwrap();
        assert_eq!(again.canonical_bytes, committed.canonical_bytes, "{name}");
        assert_eq!(again.hash, committed.hash, "{name}");

        let mut messy = committed.program.clone();
        let body = messy.body;
        let dead = messy.alloc_node_id();
        messy.nodes.insert(
            dead,
            binaric::ir::Node {
                id: dead,
                region: body,
                kind: binaric::ir::NodeKind::Const(binaric::ir::Lit::I64(0)),
                inputs: vec![],
            },
        );
        let nodes = &mut messy.regions.get_mut(&body).unwrap().nodes;
        nodes.reverse();
        nodes.push(dead);
        let messy_bytes = encode_check_bytes(&messy).unwrap();
        expect_check(named, &format!("{name} messy"), &messy_bytes, true);
    }

    for name in [
        "buf_in_sum_field",
        "buf_in_typed_chan",
        "effect_violation",
        "hole_forbidden",
        "unconsumed_linear",
        "use_after_move",
    ] {
        let src = fs::read_to_string(
            repo_root().join(format!("tools/bootstrap/corpus/reject/{name}.sexpr")),
        )
        .unwrap();
        let parsed = parse_program_with_resolver(&src, None).unwrap();
        let blob = encode_check_bytes(&parsed).unwrap();
        expect_check(named, name, &blob, true);
    }
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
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

fn parse_src(src: &str) -> Program {
    parse_program_with_resolver(src, None).unwrap()
}

fn check_blob(prog: &Program) -> Vec<u8> {
    encode_check_bytes(prog).unwrap_or_else(|e| panic!("encode_check_bytes: {e:?}"))
}

fn push_node(prog: &mut Program, region: RegionId, kind: NodeKind, inputs: Vec<SrcPort>) -> NodeId {
    let id = prog.alloc_node_id();
    prog.nodes.insert(
        id,
        Node {
            id,
            region,
            kind,
            inputs,
        },
    );
    prog.regions.get_mut(&region).unwrap().nodes.push(id);
    id
}

fn blank(args: Vec<Type>, results: Vec<Type>, effects: EffectMask) -> Program {
    let mut prog = Program::new_with_holes(effects, args, results);
    let body = prog.body;
    let holes = prog.regions[&body].nodes.clone();
    for h in holes {
        prog.nodes.remove(&h);
    }
    let reg = prog.regions.get_mut(&body).unwrap();
    reg.nodes.clear();
    reg.result_srcs.clear();
    prog
}

fn node_of(prog: &Program, pred: impl Fn(&Node) -> bool) -> NodeId {
    prog.nodes
        .values()
        .find(|n| pred(n))
        .map(|n| n.id)
        .expect("node")
}

#[test]
fn stage2_blake3_ref_check_blobs() {
    let named = load_named();
    with_collected_checks(named, || stage2_blake3_ref_check_blobs_body(named));
}

fn stage2_blake3_ref_check_blobs_body(named: &Named) {
    let fields =
        kv(&fs::read_to_string(repo_root().join("tools/bootstrap/corpus/blake3_ref.row")).unwrap());
    for (i, name) in BLAKE3_SUBGRAPH_NAMES.iter().enumerate() {
        let canon = unhex(&fields[&format!("{name}.canonical_hex")]);
        let prog = decode_canonical_bytes(HASH_FORMAT_VERSION, &canon).unwrap();
        let blob = check_blob(&prog);
        expect_check(named, name, &blob, i == 0);
    }
}

#[test]
fn stage2_synthesized_semantics() {
    let named = load_named();
    with_collected_checks(named, || stage2_synthesized_semantics_body(named));
}

fn stage2_synthesized_semantics_body(named: &Named) {
    let both = true;

    // TypeMismatch on a node input.
    let mut prog = parse_src(
        "(program [] () -> (i64)\n  (%a (const i64 1))\n  (%b (const bool true))\n  (%c (prim add %a %a))\n  (results %c))",
    );
    let add = node_of(&prog, |n| matches!(n.kind, NodeKind::PrimOp(PrimOp::Add)));
    let b = node_of(&prog, |n| {
        matches!(n.kind, NodeKind::Const(Lit::Bool(true)))
    });
    prog.nodes.get_mut(&add).unwrap().inputs[0] = SrcPort::NodeOut(b, 0);
    expect_check(named, "mismatch node", &check_blob(&prog), both);

    // TypeMismatch on a region result.
    let mut prog = parse_src("(program [] () -> (i64)\n  (%a (const i64 1))\n  (results %a))");
    let body = prog.body;
    let bad = push_node(&mut prog, body, NodeKind::Const(Lit::Bool(false)), vec![]);
    prog.regions.get_mut(&body).unwrap().result_srcs[0] = SrcPort::NodeOut(bad, 0);
    expect_check(named, "mismatch result", &check_blob(&prog), both);

    // TypeMismatch inside gamma and theta.
    let mut prog = parse_src(
        &fs::read_to_string(repo_root().join("tools/bootstrap/corpus/accept/if_flag.sexpr"))
            .unwrap(),
    );
    let write = node_of(&prog, |n| {
        n.region != prog.body && matches!(n.kind, NodeKind::BedrockCall(_))
    });
    let flag = prog.body;
    let _ = flag;
    // Feed the branch's stdout write a bool where the message must be a string: use region arg if present,
    // otherwise a local bool.
    let region = prog.nodes[&write].region;
    let flag_node = push_node(&mut prog, region, NodeKind::Const(Lit::Bool(true)), vec![]);
    prog.nodes.get_mut(&write).unwrap().inputs[1] = SrcPort::NodeOut(flag_node, 0);
    expect_check(named, "mismatch gamma", &check_blob(&prog), both);

    let mut prog = parse_src(
        &fs::read_to_string(repo_root().join("tools/bootstrap/corpus/accept/hello_loop.sexpr"))
            .unwrap(),
    );
    let write = node_of(&prog, |n| {
        matches!(&n.kind, NodeKind::BedrockCall(_)) && n.region != prog.body
    });
    let region = prog.nodes[&write].region;
    let flag_node = push_node(&mut prog, region, NodeKind::Const(Lit::Bool(true)), vec![]);
    prog.nodes.get_mut(&write).unwrap().inputs[1] = SrcPort::NodeOut(flag_node, 0);
    expect_check(named, "mismatch theta", &check_blob(&prog), both);

    // PeriphCall pin instance disagrees with the argument cap.
    let mut prog = parse_src(
        "(program [hw] ((%p (cap pin:7)) (%lvl bool)) -> ((cap pin:7))\n  (%p1 (periph gpio_set 7 %p %lvl))\n  (results %p1))",
    );
    let gpio = node_of(&prog, |n| matches!(n.kind, NodeKind::PeriphCall { .. }));
    if let NodeKind::PeriphCall { param, .. } = &mut prog.nodes.get_mut(&gpio).unwrap().kind {
        *param = 0;
    }
    expect_check(named, "periph pin", &check_blob(&prog), both);

    // Cycles.
    let mut prog = blank(vec![], vec![Type::I64], EffectMask::PURE);
    let body = prog.body;
    let id = prog.alloc_node_id();
    prog.nodes.insert(
        id,
        Node {
            id,
            region: body,
            kind: NodeKind::PrimOp(PrimOp::Add),
            inputs: vec![SrcPort::NodeOut(id, 0), SrcPort::NodeOut(id, 0)],
        },
    );
    prog.regions.get_mut(&body).unwrap().nodes.push(id);
    prog.regions.get_mut(&body).unwrap().result_srcs = vec![SrcPort::NodeOut(id, 0)];
    expect_check(named, "self loop", &check_blob(&prog), both);

    let mut prog = blank(vec![], vec![Type::I64], EffectMask::PURE);
    let body = prog.body;
    let a = prog.alloc_node_id();
    let b = prog.alloc_node_id();
    prog.nodes.insert(
        a,
        Node {
            id: a,
            region: body,
            kind: NodeKind::PrimOp(PrimOp::Add),
            inputs: vec![SrcPort::NodeOut(b, 0), SrcPort::NodeOut(b, 0)],
        },
    );
    prog.nodes.insert(
        b,
        Node {
            id: b,
            region: body,
            kind: NodeKind::PrimOp(PrimOp::Add),
            inputs: vec![SrcPort::NodeOut(a, 0), SrcPort::NodeOut(a, 0)],
        },
    );
    prog.regions.get_mut(&body).unwrap().nodes.extend([a, b]);
    prog.regions.get_mut(&body).unwrap().result_srcs = vec![SrcPort::NodeOut(a, 0)];
    expect_check(named, "two cycle", &check_blob(&prog), both);

    // Hole out-degree.
    let mut prog = blank(vec![], vec![Type::I64], EffectMask::PURE);
    let body = prog.body;
    let hole = push_node(&mut prog, body, NodeKind::Hole(Type::I64), vec![]);
    let k = push_node(&mut prog, body, NodeKind::Const(Lit::I64(1)), vec![]);
    prog.regions.get_mut(&body).unwrap().result_srcs = vec![SrcPort::NodeOut(k, 0)];
    let _ = hole;
    expect_check(named, "unused hole", &check_blob(&prog), both);

    let mut prog = blank(
        vec![Type::I64],
        vec![Type::I64, Type::I64],
        EffectMask::PURE,
    );
    let body = prog.body;
    let hole = push_node(&mut prog, body, NodeKind::Hole(Type::I64), vec![]);
    prog.regions.get_mut(&body).unwrap().result_srcs =
        vec![SrcPort::NodeOut(hole, 0), SrcPort::NodeOut(hole, 0)];
    expect_check(named, "dup hole", &check_blob(&prog), both);

    // Use after move.
    let prog = parse_src("(program [] ((%b buf)) -> (buf buf)\n  (results %b %b))");
    expect_check(named, "uam buf arg", &check_blob(&prog), false);

    let mut prog = blank(vec![], vec![Type::Buf, Type::Buf], EffectMask::PURE);
    let body = prog.body;
    let n = push_node(&mut prog, body, NodeKind::Const(Lit::I64(4)), vec![]);
    let made = push_node(
        &mut prog,
        body,
        NodeKind::PrimOp(PrimOp::BufNew),
        vec![SrcPort::NodeOut(n, 0)],
    );
    // buf_new returns (ok, buf); consume ok and duplicate the buf.
    let ok_sink = prog.regions[&body].nodes.clone();
    let _ = ok_sink;
    prog.regions.get_mut(&body).unwrap().results = vec![Type::Bool, Type::Buf, Type::Buf];
    prog.regions.get_mut(&body).unwrap().result_srcs = vec![
        SrcPort::NodeOut(made, 0),
        SrcPort::NodeOut(made, 1),
        SrcPort::NodeOut(made, 1),
    ];
    expect_check(named, "uam buf out", &check_blob(&prog), both);

    let sum = Type::Sum(vec![vec![Type::Cap(ResourceId::Stdout)], vec![Type::I64]]);
    let mut prog = blank(
        vec![sum.clone()],
        vec![sum.clone(), sum.clone()],
        EffectMask::PURE,
    );
    let body = prog.body;
    prog.regions.get_mut(&body).unwrap().result_srcs =
        vec![SrcPort::RegionArg(body, 0), SrcPort::RegionArg(body, 0)];
    expect_check(named, "uam sum", &check_blob(&prog), both);

    // Hole forbidden, including nested gamma.
    let prog = parse_src("(program [] () -> (i64)\n  (?h (hole i64))\n  (results ?h))");
    expect_check(named, "root hole", &check_blob(&prog), both);
    let mut prog = parse_src(
        &fs::read_to_string(repo_root().join("tools/bootstrap/corpus/accept/if_flag.sexpr"))
            .unwrap(),
    );
    let branch = prog
        .regions
        .values()
        .find(|r| r.id != prog.body)
        .unwrap()
        .id;
    let hole = push_node(&mut prog, branch, NodeKind::Hole(Type::I64), vec![]);
    let _ = hole;
    // Hole must be used once so the verdict is HoleForbidden rather than InvalidHoleOutDegree.
    let one = push_node(&mut prog, branch, NodeKind::Const(Lit::I64(1)), vec![]);
    let sink = push_node(
        &mut prog,
        branch,
        NodeKind::PrimOp(PrimOp::Add),
        vec![SrcPort::NodeOut(hole, 0), SrcPort::NodeOut(one, 0)],
    );
    let _ = sink;
    expect_check(named, "gamma hole", &check_blob(&prog), both);

    // Unconsumed linear values.
    let prog = parse_src(
        "(program [] ((%out (cap stdout))) -> (i64)\n  (%k (const i64 0))\n  (results %k))",
    );
    expect_check(named, "unc arg", &check_blob(&prog), both);

    let mut prog = blank(vec![], vec![Type::I64], EffectMask::PURE);
    let body = prog.body;
    let n = push_node(&mut prog, body, NodeKind::Const(Lit::I64(1)), vec![]);
    let made = push_node(
        &mut prog,
        body,
        NodeKind::PrimOp(PrimOp::BufNew),
        vec![SrcPort::NodeOut(n, 0)],
    );
    prog.regions.get_mut(&body).unwrap().result_srcs = vec![SrcPort::NodeOut(n, 0)];
    let _ = made;
    expect_check(named, "unc buf", &check_blob(&prog), both);

    let sum = Type::Sum(vec![vec![Type::Cap(ResourceId::Stdout)], vec![]]);
    let mut prog = blank(vec![sum], vec![Type::I64], EffectMask::PURE);
    let body = prog.body;
    let k = push_node(&mut prog, body, NodeKind::Const(Lit::I64(0)), vec![]);
    prog.regions.get_mut(&body).unwrap().result_srcs = vec![SrcPort::NodeOut(k, 0)];
    expect_check(named, "unc sum", &check_blob(&prog), both);

    for name in ["if_flag", "hello_loop", "pipeline", "par_pure"] {
        let mut prog = parse_src(
            &fs::read_to_string(
                repo_root().join(format!("tools/bootstrap/corpus/accept/{name}.sexpr")),
            )
            .unwrap(),
        );
        let child = prog
            .regions
            .values()
            .find(|r| r.id != prog.body)
            .unwrap()
            .id;
        // Drop a linear value by adding an unused stdout-like hole? Use an unused buf node instead.
        let n = push_node(&mut prog, child, NodeKind::Const(Lit::I64(1)), vec![]);
        let _made = push_node(
            &mut prog,
            child,
            NodeKind::PrimOp(PrimOp::BufNew),
            vec![SrcPort::NodeOut(n, 0)],
        );
        expect_check(named, &format!("unc {name}"), &check_blob(&prog), false);
    }

    // Effect violations.
    let mut prog = parse_src(
        &fs::read_to_string(repo_root().join("tools/bootstrap/corpus/accept/write_hi.sexpr"))
            .unwrap(),
    );
    prog.declared_effects = EffectMask::PURE;
    expect_check(named, "effect bedrock", &check_blob(&prog), both);

    let mut prog = parse_src(
        "(program [hw] ((%p (cap pin:7)) (%lvl bool)) -> ((cap pin:7))\n  (%p1 (periph gpio_set 7 %p %lvl))\n  (results %p1))",
    );
    prog.declared_effects = EffectMask::PURE;
    expect_check(named, "effect periph", &check_blob(&prog), both);

    let mut prog = parse_src(
        &fs::read_to_string(
            repo_root().join("tools/bootstrap/corpus/accept/typed_chan_copy_lifecycle.sexpr"),
        )
        .unwrap(),
    );
    prog.declared_effects = EffectMask::PURE;
    expect_check(named, "effect chan", &check_blob(&prog), both);

    event_cases(named);

    let target = SubgraphHash([7u8; 32]);
    let mut prog = blank(vec![Type::I64], vec![Type::I64], EffectMask::PURE);
    let body = prog.body;
    let call = push_node(
        &mut prog,
        body,
        NodeKind::Call {
            target,
            arg_types: vec![Type::I64],
            result_types: vec![Type::I64],
            effects: EffectMask::IO,
        },
        vec![SrcPort::RegionArg(body, 0)],
    );
    prog.regions.get_mut(&body).unwrap().result_srcs = vec![SrcPort::NodeOut(call, 0)];
    expect_check(named, "effect call", &check_blob(&prog), both);

    let mut prog = blank(
        vec![Type::Cap(ResourceId::Sched)],
        vec![
            Type::Cap(ResourceId::Sched),
            Type::Sum(vec![vec![], vec![Type::I64]]),
        ],
        EffectMask::PURE,
    );
    let body = prog.body;
    let sp = push_node(
        &mut prog,
        body,
        NodeKind::Spawn {
            target,
            arg_types: vec![],
            effects: EffectMask::PURE,
        },
        vec![SrcPort::RegionArg(body, 0)],
    );
    prog.regions.get_mut(&body).unwrap().result_srcs =
        vec![SrcPort::NodeOut(sp, 0), SrcPort::NodeOut(sp, 1)];
    expect_check(named, "effect spawn", &check_blob(&prog), both);

    let mut prog = parse_src(
        &fs::read_to_string(repo_root().join("tools/bootstrap/corpus/accept/if_flag.sexpr"))
            .unwrap(),
    );
    prog.declared_effects = EffectMask::PURE;
    expect_check(named, "effect gamma", &check_blob(&prog), false);

    // Structural rejects and positive controls.
    let bad_sum = Type::Sum(vec![vec![Type::Sum(vec![vec![Type::Buf]])]]);
    let mut prog = blank(vec![bad_sum.clone()], vec![bad_sum], EffectMask::PURE);
    let body = prog.body;
    prog.regions.get_mut(&body).unwrap().result_srcs = vec![SrcPort::RegionArg(body, 0)];
    expect_check(named, "deep buf sum", &check_blob(&prog), both);

    let bad_tx = Type::Cap(ResourceId::TxT(Box::new(Type::Sum(vec![vec![Type::Buf]]))));
    let mut prog = blank(vec![bad_tx.clone()], vec![bad_tx], EffectMask::PURE);
    let body = prog.body;
    prog.regions.get_mut(&body).unwrap().result_srcs = vec![SrcPort::RegionArg(body, 0)];
    expect_check(named, "buf in tx", &check_blob(&prog), both);

    let mut prog = parse_src(
        "(program [] () -> (i64)\n  (%a (const i64 1))\n  (%c (prim add %a %a))\n  (results %c))",
    );
    let add = node_of(&prog, |n| matches!(n.kind, NodeKind::PrimOp(PrimOp::Add)));
    prog.nodes.get_mut(&add).unwrap().inputs.pop();
    expect_check(named, "short inputs", &check_blob(&prog), both);

    let mut prog = blank(vec![], vec![Type::I64], EffectMask::PURE);
    let body = prog.body;
    let k = push_node(&mut prog, body, NodeKind::Const(Lit::I64(1)), vec![]);
    let _seq = push_node(&mut prog, body, NodeKind::Seq { types: vec![] }, vec![]);
    prog.regions.get_mut(&body).unwrap().result_srcs = vec![SrcPort::NodeOut(k, 0)];
    expect_check(named, "empty seq", &check_blob(&prog), both);

    signature_mismatches(named);
    call_conservation(named);

    let mut prog = parse_src("(program [] () -> (i64)\n  (%a (const i64 1))\n  (results %a))");
    let body = prog.body;
    let a = node_of(&prog, |n| matches!(n.kind, NodeKind::Const(_)));
    prog.regions.get_mut(&body).unwrap().result_srcs[0] = SrcPort::NodeOut(a, 3);
    expect_check(named, "oob port", &check_blob(&prog), both);

    multi_fault(named);
}

fn event_cases(named: &Named) {
    let msg = Type::Sum(vec![vec![], vec![Type::I64]]);
    let ok = event_prog(
        ChanTypedOp::ChanSendAfterT { arm: 0 },
        msg.clone(),
        msg.clone(),
    );
    expect_check(named, "event ok", &check_blob(&ok), true);

    let not_sum = event_prog(
        ChanTypedOp::ChanSendAfterT { arm: 0 },
        Type::I64,
        Type::Sum(vec![vec![], vec![Type::I64]]),
    );
    expect_check(named, "event not sum", &check_blob(&not_sum), true);

    let oob = event_prog(
        ChanTypedOp::ChanSendAfterT { arm: 3 },
        msg.clone(),
        msg.clone(),
    );
    expect_check(named, "event oob", &check_blob(&oob), true);

    let wrong = Type::Sum(vec![vec![Type::I64], vec![Type::I64]]);
    let bad_payload = event_prog(ChanTypedOp::ChanSendAfterT { arm: 0 }, wrong.clone(), wrong);
    expect_check(named, "event payload", &check_blob(&bad_payload), true);

    for (op, good, bad) in [
        (
            ChanTypedOp::GpioWatchT { arm: 0, pin: 1 },
            Type::Sum(vec![vec![Type::Bool, Type::I64]]),
            Type::Sum(vec![vec![Type::I64]]),
        ),
        (
            ChanTypedOp::TouchWatchT { arm: 0, panel: 2 },
            Type::Sum(vec![vec![Type::I64, Type::I64, Type::I64]]),
            Type::Sum(vec![vec![Type::Bool]]),
        ),
        (
            ChanTypedOp::StdinWatchT { arm: 0 },
            Type::Sum(vec![vec![Type::Bytes]]),
            Type::Sum(vec![vec![Type::I64]]),
        ),
    ] {
        let ok = event_prog(op, good.clone(), good);
        expect_check(named, "event arm ok", &check_blob(&ok), false);
        let badp = event_prog(op, bad.clone(), bad);
        expect_check(named, "event arm bad", &check_blob(&badp), false);
    }
}

fn event_prog(op: ChanTypedOp, msg: Type, wire_msg: Type) -> Program {
    let tx = Type::Cap(ResourceId::TxT(Box::new(wire_msg.clone())));
    let (args, kept) = match op {
        ChanTypedOp::ChanSendAfterT { .. } => (
            vec![Type::Cap(ResourceId::Mono), Type::I64, tx.clone()],
            Type::Cap(ResourceId::Mono),
        ),
        ChanTypedOp::GpioWatchT { pin, .. } => (
            vec![Type::Cap(ResourceId::Pin(pin)), Type::I64, tx.clone()],
            Type::Cap(ResourceId::Pin(pin)),
        ),
        ChanTypedOp::TouchWatchT { panel, .. } => (
            vec![Type::Cap(ResourceId::Touch(panel)), tx.clone()],
            Type::Cap(ResourceId::Touch(panel)),
        ),
        ChanTypedOp::StdinWatchT { .. } => (
            vec![Type::Cap(ResourceId::Stdin), tx.clone()],
            Type::Cap(ResourceId::Stdin),
        ),
        _ => unreachable!(),
    };
    let hand = Type::Sum(vec![vec![], vec![tx, Type::I64]]);
    let mut prog = blank(
        args.clone(),
        vec![kept, hand],
        EffectMask(EffectMask::ALL_KNOWN_BITS),
    );
    let body = prog.body;
    let inputs: Vec<SrcPort> = (0..args.len())
        .map(|i| SrcPort::RegionArg(body, i as u16))
        .collect();
    let node = push_node(
        &mut prog,
        body,
        NodeKind::ChanTyped { op, msg_ty: msg },
        inputs,
    );
    prog.regions.get_mut(&body).unwrap().result_srcs =
        vec![SrcPort::NodeOut(node, 0), SrcPort::NodeOut(node, 1)];
    prog
}

fn signature_mismatches(named: &Named) {
    let mut prog = parse_src(
        &fs::read_to_string(repo_root().join("tools/bootstrap/corpus/accept/if_flag.sexpr"))
            .unwrap(),
    );
    let branch = prog
        .regions
        .values()
        .find(|r| r.id != prog.body)
        .unwrap()
        .id;
    prog.regions.get_mut(&branch).unwrap().results[0] = Type::I64;
    expect_check(named, "gamma sig", &check_blob(&prog), true);

    let mut prog = parse_src(
        &fs::read_to_string(repo_root().join("tools/bootstrap/corpus/accept/hello_loop.sexpr"))
            .unwrap(),
    );
    let theta = node_of(&prog, |n| matches!(n.kind, NodeKind::Theta { .. }));
    let body = match prog.nodes[&theta].kind {
        NodeKind::Theta { body, .. } => body,
        _ => unreachable!(),
    };
    prog.regions.get_mut(&body).unwrap().results[0] = Type::I64;
    expect_check(named, "theta sig", &check_blob(&prog), true);

    let mut prog = parse_src(
        &fs::read_to_string(repo_root().join("tools/bootstrap/corpus/accept/pipeline.sexpr"))
            .unwrap(),
    );
    let m = node_of(&prog, |n| matches!(n.kind, NodeKind::Match { .. }));
    let arm = match &prog.nodes[&m].kind {
        NodeKind::Match { arms, .. } => arms[0],
        _ => unreachable!(),
    };
    prog.regions.get_mut(&arm).unwrap().results[0] = Type::I64;
    expect_check(named, "match sig", &check_blob(&prog), true);

    let mut prog = parse_src(
        &fs::read_to_string(repo_root().join("tools/bootstrap/corpus/accept/par_pure.sexpr"))
            .unwrap(),
    );
    let par = node_of(&prog, |n| matches!(n.kind, NodeKind::Par { .. }));
    let branch = match &prog.nodes[&par].kind {
        NodeKind::Par { branches, .. } => branches[0],
        _ => unreachable!(),
    };
    prog.regions.get_mut(&branch).unwrap().results[0] = Type::Bool;
    expect_check(named, "par sig", &check_blob(&prog), true);
}

fn call_conservation(named: &Named) {
    let target = SubgraphHash([9u8; 32]);
    let sum = Type::Sum(vec![
        vec![Type::Cap(ResourceId::Conn), Type::I64],
        vec![Type::I64],
    ]);
    let mut prog = blank(vec![Type::I64], vec![sum.clone()], EffectMask::PURE);
    let body = prog.body;
    let call = push_node(
        &mut prog,
        body,
        NodeKind::Call {
            target,
            arg_types: vec![Type::I64],
            result_types: vec![sum],
            effects: EffectMask::PURE,
        },
        vec![SrcPort::RegionArg(body, 0)],
    );
    prog.regions.get_mut(&body).unwrap().result_srcs = vec![SrcPort::NodeOut(call, 0)];
    expect_check(named, "call linear sum", &check_blob(&prog), true);

    let mut prog = blank(vec![Type::I64], vec![Type::Buf], EffectMask::PURE);
    let body = prog.body;
    let call = push_node(
        &mut prog,
        body,
        NodeKind::Call {
            target,
            arg_types: vec![Type::I64],
            result_types: vec![Type::Buf],
            effects: EffectMask::PURE,
        },
        vec![SrcPort::RegionArg(body, 0)],
    );
    prog.regions.get_mut(&body).unwrap().result_srcs = vec![SrcPort::NodeOut(call, 0)];
    expect_check(named, "call buf", &check_blob(&prog), true);

    let mut prog = blank(
        vec![Type::I64],
        vec![Type::Cap(ResourceId::Stdout)],
        EffectMask::PURE,
    );
    let body = prog.body;
    let call = push_node(
        &mut prog,
        body,
        NodeKind::Call {
            target,
            arg_types: vec![Type::I64],
            result_types: vec![Type::Cap(ResourceId::Stdout)],
            effects: EffectMask::PURE,
        },
        vec![SrcPort::RegionArg(body, 0)],
    );
    prog.regions.get_mut(&body).unwrap().result_srcs = vec![SrcPort::NodeOut(call, 0)];
    expect_check(named, "call cap mint", &check_blob(&prog), true);

    // Consuming passed-in caps is fine; a cap in the results must have come in.
    let cap = Type::Cap;
    let key = || cap(ResourceId::Key(KeyAlg::Ed25519));
    let copies = || vec![Type::Bool, Type::I64];
    for (label, args, results, accepted) in [
        (
            "call cap consume",
            vec![cap(ResourceId::Conn)],
            copies(),
            true,
        ),
        (
            "call cap keep one",
            vec![cap(ResourceId::Kv), cap(ResourceId::Conn), key()],
            vec![key(), cap(ResourceId::Kv)],
            true,
        ),
        (
            "call cap keep one of two alike",
            vec![cap(ResourceId::Kv), cap(ResourceId::Kv)],
            vec![cap(ResourceId::Kv)],
            true,
        ),
        (
            "call cap mint from nothing",
            vec![],
            vec![cap(ResourceId::Stdout)],
            false,
        ),
        (
            "call cap duplicate",
            vec![cap(ResourceId::Kv)],
            vec![cap(ResourceId::Kv), cap(ResourceId::Kv)],
            false,
        ),
        (
            "call cap swap",
            vec![cap(ResourceId::Conn)],
            vec![cap(ResourceId::Kv)],
            false,
        ),
        (
            "call cap swap back",
            vec![cap(ResourceId::Kv)],
            vec![cap(ResourceId::Conn)],
            false,
        ),
        (
            "call cap mint among kept",
            vec![cap(ResourceId::Kv), cap(ResourceId::Conn)],
            vec![cap(ResourceId::Conn), key(), cap(ResourceId::Kv)],
            false,
        ),
    ] {
        let mut prog = blank(args.clone(), results.clone(), EffectMask::PURE);
        let body = prog.body;
        let inputs = (0..args.len())
            .map(|i| SrcPort::RegionArg(body, i as u16))
            .collect();
        let outputs = (0..results.len() as u16).collect::<Vec<_>>();
        let kind = NodeKind::Call {
            target,
            arg_types: args,
            result_types: results,
            effects: EffectMask::PURE,
        };
        let call = push_node(&mut prog, body, kind, inputs);
        prog.regions.get_mut(&body).unwrap().result_srcs = outputs
            .into_iter()
            .map(|i| SrcPort::NodeOut(call, i))
            .collect();
        let blob = check_blob(&prog);
        let verdict = check_encoded_bytes(CHECK_FORMAT_VERSION, &blob);
        assert_eq!(verdict.is_ok(), accepted, "{label}: {verdict:?}");
        expect_check(named, label, &blob, true);
    }
}

fn multi_fault(named: &Named) {
    // Structural beats type mismatch.
    let mut prog = parse_src(
        "(program [] () -> (i64)\n  (%a (const i64 1))\n  (%b (const bool true))\n  (results %a))",
    );
    let body = prog.body;
    let b = node_of(&prog, |n| matches!(n.kind, NodeKind::Const(Lit::Bool(_))));
    prog.regions.get_mut(&body).unwrap().result_srcs[0] = SrcPort::NodeOut(b, 0);
    let bad = Type::Sum(vec![vec![Type::Buf]]);
    prog.regions.get_mut(&body).unwrap().args.push(bad);
    expect_check(named, "struct vs type", &check_blob(&prog), true);

    // Type mismatch beats a cycle.
    let mut prog = blank(vec![], vec![Type::I64], EffectMask::PURE);
    let body = prog.body;
    let id = prog.alloc_node_id();
    prog.nodes.insert(
        id,
        Node {
            id,
            region: body,
            kind: NodeKind::PrimOp(PrimOp::Not),
            inputs: vec![SrcPort::NodeOut(id, 0)],
        },
    );
    prog.regions.get_mut(&body).unwrap().nodes.push(id);
    prog.regions.get_mut(&body).unwrap().result_srcs = vec![SrcPort::NodeOut(id, 0)];
    expect_check(named, "type vs cycle", &check_blob(&prog), true);

    // Cycle beats use-after-move.
    let mut prog = blank(
        vec![Type::Cap(ResourceId::Stdout)],
        vec![Type::Cap(ResourceId::Stdout)],
        EffectMask::PURE,
    );
    let body = prog.body;
    let id = prog.alloc_node_id();
    prog.nodes.insert(
        id,
        Node {
            id,
            region: body,
            kind: NodeKind::PrimOp(PrimOp::Add),
            inputs: vec![SrcPort::NodeOut(id, 0), SrcPort::NodeOut(id, 0)],
        },
    );
    prog.regions.get_mut(&body).unwrap().nodes.push(id);
    prog.regions.get_mut(&body).unwrap().result_srcs = vec![SrcPort::RegionArg(body, 0)];
    // Also duplicate the cap.
    prog.regions.get_mut(&body).unwrap().results =
        vec![Type::Cap(ResourceId::Stdout), Type::Cap(ResourceId::Stdout)];
    prog.regions.get_mut(&body).unwrap().result_srcs =
        vec![SrcPort::RegionArg(body, 0), SrcPort::RegionArg(body, 0)];
    expect_check(named, "cycle vs uam", &check_blob(&prog), true);

    // Invalid hole degree beats hole forbidden.
    let prog = parse_src(
        "(program [] () -> (i64)\n  (?h (hole i64))\n  (%k (const i64 1))\n  (results %k))",
    );
    expect_check(named, "degree vs hole", &check_blob(&prog), true);

    // Use-after-move beats hole forbidden.
    let mut prog = blank(
        vec![Type::Cap(ResourceId::Stdout)],
        vec![
            Type::Cap(ResourceId::Stdout),
            Type::Cap(ResourceId::Stdout),
            Type::I64,
        ],
        EffectMask::PURE,
    );
    let body = prog.body;
    let hole = push_node(&mut prog, body, NodeKind::Hole(Type::I64), vec![]);
    prog.regions.get_mut(&body).unwrap().result_srcs = vec![
        SrcPort::RegionArg(body, 0),
        SrcPort::RegionArg(body, 0),
        SrcPort::NodeOut(hole, 0),
    ];
    expect_check(named, "uam vs hole", &check_blob(&prog), true);

    // Hole forbidden beats unconsumed linear.
    let mut prog = blank(
        vec![Type::Cap(ResourceId::Stdout)],
        vec![Type::I64],
        EffectMask::PURE,
    );
    let body = prog.body;
    let hole = push_node(&mut prog, body, NodeKind::Hole(Type::I64), vec![]);
    prog.regions.get_mut(&body).unwrap().result_srcs = vec![SrcPort::NodeOut(hole, 0)];
    expect_check(named, "hole vs unc", &check_blob(&prog), true);

    // Unconsumed linear beats effect violation.
    let mut prog = parse_src(
        &fs::read_to_string(
            repo_root().join("tools/bootstrap/corpus/reject/unconsumed_linear.sexpr"),
        )
        .unwrap(),
    );
    let body = prog.body;
    let s = push_node(
        &mut prog,
        body,
        NodeKind::Const(Lit::Str("x".into())),
        vec![],
    );
    let _w = push_node(
        &mut prog,
        body,
        NodeKind::BedrockCall(binaric::ir::BedrockId::StdoutWrite),
        vec![SrcPort::RegionArg(body, 0), SrcPort::NodeOut(s, 0)],
    );
    expect_check(named, "unc vs effect", &check_blob(&prog), true);
}

#[test]
fn stage2_decode_and_mutation() {
    let named = load_named();
    let contracts = contracts();
    let src = fs::read_to_string(repo_root().join("tools/bootstrap/corpus/accept/write_hi.sexpr"))
        .unwrap();
    let prog = parse_src(&src);
    let committed = canonicalize_and_hash(&prog).unwrap();
    expect_check(named, "canonical tag", &committed.canonical_bytes, true);

    let mut mutations = Vec::new();
    for name in ["write_hi", "par_pure"] {
        let src = fs::read_to_string(
            repo_root().join(format!("tools/bootstrap/corpus/accept/{name}.sexpr")),
        )
        .unwrap();
        let blob = check_blob(&parse_src(&src));
        for pos in 0..blob.len() {
            for mask in [0x01u8, 0xff] {
                let mut m = blob.clone();
                m[pos] ^= mask;
                mutations.push((format!("{name}@{pos}^{mask:#x}"), m));
            }
        }
    }
    // Warm the cache, then fan out.
    expect_check(named, "warm", &mutations[0].1, false);
    let n_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(mutations.len())
        .max(1);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let next = &next;
    let mutations_ref = &mutations;
    std::thread::scope(|scope| {
        for _ in 0..n_threads {
            let contracts = contracts.clone();
            scope.spawn(move || loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if i >= mutations_ref.len() {
                    break;
                }
                let (label, blob) = &mutations_ref[i];
                let rust = check_encoded_bytes(CHECK_FORMAT_VERSION, blob);
                let image = &named.images["s2_check"];
                let mut host = RecordingHost::default();
                let got = with_check_slot(|| {
                    vm_exec_with_options(
                        image,
                        vec![
                            HostArg::Bytes(blob.clone()),
                            HostArg::Bytes(contracts.clone()),
                        ],
                        &mut host,
                        named,
                        ExecLimits::fuel_only(FUEL),
                        true,
                        Some(&named.cache),
                    )
                })
                .unwrap_or_else(|e| panic!("{label} birc: {e}"));
                match rust {
                    Ok(mask) => {
                        assert_eq!(got[0], HostResult::Bool(true), "{label} {got:?}");
                        assert_eq!(got[1], HostResult::I64(0), "{label}");
                        assert_eq!(got[2], HostResult::I64(mask.bits() as i64), "{label}");
                    }
                    Err(err) => {
                        assert_eq!(got[0], HostResult::Bool(false), "{label} {err:?} {got:?}");
                        assert_eq!(
                            got[1],
                            HostResult::I64(verdict_code(&err)),
                            "{label} {err:?} {got:?}"
                        );
                        assert_eq!(got[2], HostResult::I64(0), "{label}");
                    }
                }
            });
        }
    });
    with_collected_checks(named, || {
        for (label, blob) in mutations.iter().step_by(97) {
            expect_check(named, label, blob, true);
        }
    });
}

#[test]
fn stage2_checks_bootstrap_cells() {
    let named = load_named();
    with_collected_checks(named, || {
        let keys = ["s1_u8", "s2_check"];
        for name in STAGE1_ORDER.iter().chain(STAGE2_ORDER.iter()) {
            let blob = check_blob(&named.by_name[*name].program);
            expect_check(named, name, &blob, keys.contains(name));
        }
    });
}
