//! Bootstrap Stage 3: pure-Binaric canonicalizer.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use binaric::blake3_ref::{blake3_ref_graph, BLAKE3_SUBGRAPH_NAMES};
use binaric::bytecode::{compile_to_bytecode, vm_exec_with_options, BytecodeImage, ImageCache};
use binaric::check::CheckError;
use binaric::hash::{
    canonicalize_and_hash, decode_check_bytes, encode_check_bytes, CommittedProgram, HashError,
    CHECK_FORMAT_VERSION,
};
use binaric::interp::{
    exec_with_resolver, ExecLimits, HostArg, HostResult, InterpError, RecordingHost,
    SubgraphResolver,
};
use binaric::ir::{Lit, Node, NodeKind, PrimOp, Program, SrcPort, SubgraphHash};
use binaric::sexpr::{parse_program_with_resolver, CallTargetResolver, ResolvedCallTarget};

const FUEL: u64 = 500_000_000;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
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

const STAGE3_ORDER: &[&str] = &[
    "s3_wr",
    "s3_cmp",
    "s3_slice",
    "s3_tylin",
    "s3_rid",
    "s3_edge",
    "s3_load",
    "s3_get",
    "s3_flag",
    "s3_nget",
    "s3_meta",
    "s3_eff",
    "s3_pay",
    "s3_le32",
    "s3_set32",
    "s3_setb",
    "s3_flagb",
    "s3_intr",
    "s3_dce",
    "s3_cflag",
    "s3_ident",
    "s3_cse",
    "s3_zrep",
    "s3_z32",
    "s3_rev",
    "s3_topo",
    "s3_le16",
    "s3_putat",
    "s3_sigent",
    "s3_fwd",
    "s3_be16",
    "s3_be32",
    "s3_ikey",
    "s3_chash",
    "s3_kcmp",
    "s3_kprep",
    "s3_kcmpc",
    "s3_kahn",
    "s3_emit",
    "s3_all",
    "s3_le64",
    "s3_canonicalize",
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
        .unwrap_or_else(|e| panic!("{name}: parse failed: {e}"));
    let committed =
        canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("{name}: commit failed: {e:?}"));
    assert!(
        committed.program.declared_effects.is_pure(),
        "{name} must be pure"
    );
    named.by_name.insert(name.to_string(), committed);
}

fn load_named() -> &'static Named {
    static NAMED: OnceLock<Named> = OnceLock::new();
    NAMED.get_or_init(|| {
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
            load_cell(
                &mut named,
                &repo_root().join("tools/bootstrap/stage1"),
                name,
            );
        }
        for name in STAGE2_ORDER {
            load_cell(
                &mut named,
                &repo_root().join("tools/bootstrap/stage2"),
                name,
            );
        }
        for name in STAGE3_ORDER {
            load_cell(
                &mut named,
                &repo_root().join("tools/bootstrap/stage3"),
                name,
            );
        }
        for (name, committed) in &named.by_name {
            named.by_hash.insert(committed.hash, committed.clone());
            named
                .images
                .insert(name.clone(), compile_to_bytecode(committed));
        }
        named
    })
}

fn run_birc(named: &Named, root: &str, args: Vec<HostArg>) -> Vec<HostResult> {
    let image = &named.images[root];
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
    .unwrap_or_else(|e| panic!("{root} birc: {e}"))
}

fn run_interp(named: &Named, root: &str, args: Vec<HostArg>) -> Vec<HostResult> {
    let prog = &named.by_name[root];
    let mut host = RecordingHost::default();
    exec_with_resolver(prog, args, &mut host, named, FUEL)
        .unwrap_or_else(|e| panic!("{root} interp: {e}"))
}

fn contracts() -> Vec<u8> {
    fs::read(repo_root().join("tools/bootstrap/corpus/contract_table.bin")).unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

fn row_field(text: &str, key: &str) -> String {
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(" = ") {
            if k == key {
                return v.to_string();
            }
        }
    }
    panic!("missing {key}");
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

fn corpus_named() -> CorpusNamed {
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
    let id_src = "(program [] ((%x i64)) -> (i64)\n  (results %x))\n";
    let id_prog = parse_program_with_resolver(id_src, None).unwrap();
    corpus
        .by_name
        .insert("id".into(), canonicalize_and_hash(&id_prog).unwrap());
    corpus
}

fn check_code(err: &CheckError) -> i64 {
    match err {
        CheckError::Structural(_) => 20,
        CheckError::TypeMismatch { .. } => 21,
        CheckError::CycleDetected(_) => 22,
        CheckError::InvalidHoleOutDegree(_, _) => 23,
        CheckError::UseAfterMove { .. } => 24,
        CheckError::HoleForbidden(_) => 25,
        CheckError::UnconsumedLinear { .. } => 26,
        CheckError::EffectViolation { .. } => 27,
        other => panic!("unmapped {other:?}"),
    }
}

fn rust_canon(blob: &[u8]) -> Result<CommittedProgram, HashError> {
    let prog = decode_check_bytes(CHECK_FORMAT_VERSION, blob).expect("decode check");
    canonicalize_and_hash(&prog)
}

fn expect_tie(label: &str, got: &[HostResult]) {
    assert_eq!(got[0], HostResult::Bool(false), "{label} {got:?}");
    assert_eq!(got[1], HostResult::I64(28), "{label}");
    assert_eq!(got[2], HostResult::Bytes(Vec::new()), "{label}");
    assert_eq!(got[3], HostResult::Bytes(Vec::new()), "{label}");
}

fn run_canon(named: &Named, blob: &[u8], both: bool) -> Vec<HostResult> {
    let args = vec![HostArg::Bytes(blob.to_vec()), HostArg::Bytes(contracts())];
    let birc = run_birc(named, "s3_canonicalize", args.clone());
    if both {
        let interp = run_interp(named, "s3_canonicalize", args);
        assert_eq!(interp, birc, "interp/BIRC");
    }
    birc
}

fn verify_stage1(named: &Named, canonical: &[u8]) {
    let got = run_birc(
        named,
        "s1_verify",
        vec![
            HostArg::Bytes(canonical.to_vec()),
            HostArg::Bytes(contracts()),
        ],
    );
    assert_eq!(got[0], HostResult::Bool(true), "s1_verify {got:?}");
}

fn messy_program(prog: &Program, live_duplicate: bool) -> Program {
    let mut messy = prog.clone();
    for reg in messy.regions.values_mut() {
        reg.nodes.reverse();
    }
    let body = messy.body;
    let dead_a = messy.alloc_node_id();
    messy.nodes.insert(
        dead_a,
        Node {
            id: dead_a,
            region: body,
            kind: NodeKind::Const(Lit::I64(0)),
            inputs: vec![],
        },
    );
    let dead_b = messy.alloc_node_id();
    messy.nodes.insert(
        dead_b,
        Node {
            id: dead_b,
            region: body,
            kind: NodeKind::Const(Lit::I64(1)),
            inputs: vec![],
        },
    );
    let dead_op = messy.alloc_node_id();
    messy.nodes.insert(
        dead_op,
        Node {
            id: dead_op,
            region: body,
            kind: NodeKind::PrimOp(PrimOp::Add),
            inputs: vec![SrcPort::NodeOut(dead_a, 0), SrcPort::NodeOut(dead_b, 0)],
        },
    );
    {
        let nodes = &mut messy.regions.get_mut(&body).unwrap().nodes;
        nodes.push(dead_a);
        nodes.push(dead_b);
        nodes.push(dead_op);
    }
    if live_duplicate {
        let body_nodes = messy.regions[&body].nodes.clone();
        let mut source = None;
        for nid in &body_nodes {
            if matches!(messy.nodes[nid].kind, NodeKind::Const(_))
                && *nid != dead_a
                && *nid != dead_b
            {
                source = Some(*nid);
                break;
            }
        }
        if let Some(src) = source {
            let dup = messy.alloc_node_id();
            let mut node = messy.nodes[&src].clone();
            node.id = dup;
            messy.nodes.insert(dup, node);
            messy.regions.get_mut(&body).unwrap().nodes.push(dup);
            let mut redirected = false;
            for nid in body_nodes {
                if redirected || nid == src {
                    continue;
                }
                let inputs = &mut messy.nodes.get_mut(&nid).unwrap().inputs;
                for input in inputs.iter_mut() {
                    if let SrcPort::NodeOut(id, port) = *input {
                        if id == src {
                            *input = SrcPort::NodeOut(dup, port);
                            redirected = true;
                            break;
                        }
                    }
                }
            }
            if !redirected {
                let results = &mut messy.regions.get_mut(&body).unwrap().result_srcs;
                for input in results.iter_mut() {
                    if let SrcPort::NodeOut(id, port) = *input {
                        if id == src {
                            *input = SrcPort::NodeOut(dup, port);
                            redirected = true;
                            break;
                        }
                    }
                }
            }
            if !redirected {
                messy.nodes.remove(&dup);
                messy
                    .regions
                    .get_mut(&body)
                    .unwrap()
                    .nodes
                    .retain(|nid| *nid != dup);
            }
        }
    }
    messy
}

fn reversed_dead(prog: &Program) -> Program {
    messy_program(prog, false)
}

fn parallel_for<T, F>(jobs: &[T], f: F)
where
    T: Sync,
    F: Fn(&T) + Sync,
{
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, jobs.len().max(1));
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if i >= jobs.len() {
                    break;
                }
                f(&jobs[i]);
            });
        }
    });
}

enum CorpusJob {
    Success {
        label: String,
        blob: Vec<u8>,
        both: bool,
        bytes: Vec<u8>,
        hash: Vec<u8>,
    },
    Failure {
        label: String,
        blob: Vec<u8>,
        code: i64,
    },
}

fn stage3_corpus() -> Vec<CorpusJob> {
    load_named();
    let corpus = corpus_named();
    let accept = repo_root().join("tools/bootstrap/corpus/accept");
    let mut names: Vec<_> = fs::read_dir(&accept)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("sexpr"))
        .collect();
    names.sort();
    assert_eq!(names.len(), 16);

    let mut jobs = Vec::new();
    for path in &names {
        let name = path.file_stem().unwrap().to_string_lossy().to_string();
        let src = fs::read_to_string(path).unwrap();
        let parsed = parse_program_with_resolver(&src, Some(&corpus)).unwrap();
        let committed = canonicalize_and_hash(&parsed).unwrap();
        let row = fs::read_to_string(path.with_extension("row")).unwrap();
        let want_bytes = unhex(&row_field(&row, "canonical_hex"));
        let want_hash = unhex(&row_field(&row, "hash"));
        assert_eq!(committed.canonical_bytes, want_bytes, "{name} row bytes");
        assert_eq!(
            committed.hash.as_slice(),
            want_hash.as_slice(),
            "{name} row hash"
        );
        let raw = encode_check_bytes(&parsed).unwrap();
        let canon_check = encode_check_bytes(&committed.program).unwrap();
        let messy = encode_check_bytes(&messy_program(&parsed, true)).unwrap();
        for (label, blob) in [
            (format!("{name} raw"), raw),
            (format!("{name} committed"), canon_check),
            (format!("{name} messy"), messy),
        ] {
            let rust = rust_canon(&blob).unwrap();
            assert_eq!(rust.canonical_bytes, want_bytes, "{label}");
            assert_eq!(rust.hash.as_slice(), want_hash.as_slice(), "{label}");
            jobs.push(CorpusJob::Success {
                label,
                blob,
                both: true,
                bytes: want_bytes.clone(),
                hash: want_hash.clone(),
            });
        }
    }

    let graph = blake3_ref_graph();
    assert_eq!(BLAKE3_SUBGRAPH_NAMES.len(), 10);
    for name in BLAKE3_SUBGRAPH_NAMES {
        let committed = &graph.closure[&graph.named[name]];
        let clean = encode_check_bytes(&committed.program).unwrap();
        let messy = encode_check_bytes(&reversed_dead(&committed.program)).unwrap();
        for (label, blob) in [
            (format!("{name} clean"), clean),
            (format!("{name} messy"), messy),
        ] {
            let rust = rust_canon(&blob).unwrap();
            assert_eq!(rust.canonical_bytes, committed.canonical_bytes, "{label}");
            jobs.push(CorpusJob::Success {
                label,
                blob,
                both: false,
                bytes: rust.canonical_bytes.clone(),
                hash: rust.hash.to_vec(),
            });
        }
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
        let err = rust_canon(&blob).unwrap_err();
        let code = match err {
            HashError::Check(e) => check_code(&e),
            other => panic!("{name}: {other:?}"),
        };
        jobs.push(CorpusJob::Failure {
            label: name.to_string(),
            blob,
            code,
        });
    }

    jobs
}

fn run_corpus_job(job: &CorpusJob) {
    let named = load_named();
    match job {
        CorpusJob::Success {
            label,
            blob,
            both,
            bytes,
            hash,
        } => {
            let got = run_canon(named, blob, false);
            let _ = both;
            assert_eq!(got[0], HostResult::Bool(true), "{label} {got:?}");
            assert_eq!(got[1], HostResult::I64(0), "{label}");
            assert_eq!(got[2], HostResult::Bytes(bytes.clone()), "{label}");
            assert_eq!(got[3], HostResult::Bytes(hash.clone()), "{label}");
            verify_stage1(named, bytes);
        }
        CorpusJob::Failure { label, blob, code } => {
            let got = run_canon(named, blob, false);
            assert_eq!(got[0], HostResult::Bool(false), "{label} {got:?}");
            assert_eq!(got[1], HostResult::I64(*code), "{label}");
            assert_eq!(got[2], HostResult::Bytes(Vec::new()), "{label}");
            assert_eq!(got[3], HostResult::Bytes(Vec::new()), "{label}");
        }
    }
}

struct TargetJob {
    label: String,
    blob: Vec<u8>,
    tie: bool,
    bytes: Vec<u8>,
    hash: Vec<u8>,
}

fn stage3_targeted() -> Vec<TargetJob> {
    load_named();
    let corpus = corpus_named();
    let cases: &[(&str, &str, bool)] = &[
        (
            "dead_const",
            "(program [] ((%x i64)) -> (i64)\n  (%d (const i64 7))\n  (results %x))\n",
            false,
        ),
        (
            "dead_prim",
            "(program [] ((%x i64)) -> (i64)\n  (%d (prim add %x %x))\n  (results %x))\n",
            false,
        ),
        (
            "dead_gamma",
            "(program [] ((%c bool) (%x i64)) -> (i64)\n  (%g (if %c (then (results %x)) (else (results %x))))\n  (results %x))\n",
            false,
        ),
        (
            "dead_freeze",
            "(program [] ((%b buf)) -> ()\n  (%f (prim buf_freeze %b))\n  (results))\n",
            false,
        ),
        (
            "live_buf",
            "(program [] () -> (bytes bytes)\n  (%n (const i64 4))\n  (%z (const i64 0))\n  ((%ok1 %b1) (prim buf_new %n %z))\n  ((%ok2 %b2) (prim buf_new %n %z))\n  (%f1 (prim buf_freeze %b1))\n  (%f2 (prim buf_freeze %b2))\n  (results %f1 %f2))\n",
            false,
        ),
        (
            "cse_chain",
            "(program [] ((%x i64)) -> (i64)\n  (%k1 (const i64 1))\n  (%k2 (const i64 1))\n  (%a1 (prim add %x %k1))\n  (%a2 (prim add %x %k2))\n  (%m (prim mul %a1 %a2))\n  (results %m))\n",
            false,
        ),
        (
            "inject_cse",
            "(program [] ((%x i64)) -> ((sum (i64) (i64)) (sum (i64) (i64)))\n  (%a (inject (sum (i64) (i64)) 0 %x))\n  (%b (inject (sum (i64) (i64)) 0 %x))\n  (results %a %b))\n",
            false,
        ),
        (
            "linear_inject",
            "(program [] ((%c (cap stdout)) (%e i64)) -> ((sum ((cap stdout) i64) (i64)) (sum ((cap stdout) i64) (i64)))\n  (%a (inject (sum ((cap stdout) i64) (i64)) 0 %c %e))\n  (%b (inject (sum ((cap stdout) i64) (i64)) 1 %e))\n  (results %a %b))\n",
            false,
        ),
        (
            "bytes_at_cse",
            "(program [] ((%bs bytes) (%i i64)) -> (bool i64)\n  ((%ok %v) (prim bytes_at %bs %i))\n  ((%ok2 %v2) (prim bytes_at %bs %i))\n  (%both (prim and %ok %ok2))\n  (%sum (prim add %v %v2))\n  (results %both %sum))\n",
            false,
        ),
        (
            "div_cse",
            "(program [] ((%x i64) (%y i64)) -> (bool i64)\n  ((%ok %q) (prim div_s %x %y))\n  ((%ok2 %q2) (prim div_s %x %y))\n  (%both (prim and %ok %ok2))\n  (%sum (prim add %q %q2))\n  (results %both %sum))\n",
            false,
        ),
        (
            "sib_ab",
            "(program [] ((%a i64) (%b i64)) -> (i64 i64)\n  (%s1 (prim sub %a %b))\n  (%s2 (prim sub %b %a))\n  (results %s1 %s2))\n",
            false,
        ),
        (
            "sib_ba",
            "(program [] ((%a i64) (%b i64)) -> (i64 i64)\n  (%s2 (prim sub %b %a))\n  (%s1 (prim sub %a %b))\n  (results %s1 %s2))\n",
            false,
        ),
        (
            "buf_sig",
            "(program [] () -> (bytes bytes)\n  (%n (const i64 4))\n  (%z (const i64 0))\n  ((%ok1 %b1) (prim buf_new %n %z))\n  ((%ok2 %b2) (prim buf_new %n %z))\n  (%f1 (prim buf_freeze %b1))\n  (%f2 (prim buf_freeze %b2))\n  (results %f2 %f1))\n",
            false,
        ),
        (
            "gamma_sig",
            "(program [] ((%c bool) (%x i64)) -> (i64 i64)\n  (%g1 (if %c (then (%a (prim add %x %x)) (results %a)) (else (results %x))))\n  (%g2 (if %c (then (%b (prim add %x %x)) (results %b)) (else (results %x))))\n  (%s (prim add %g1 %g2))\n  (results %g1 %s))\n",
            false,
        ),
        (
            "pure_call",
            "(program [] ((%x i64)) -> (i64 i64)\n  (%a (call @id %x))\n  (%b (call @id %x))\n  (results %a %b))\n",
            true,
        ),
        (
            "impure_call",
            "(program [io] ((%out (cap stdout))) -> ((cap stdout))\n  (%out2 (call @write_hi %out))\n  (results %out2))\n",
            true,
        ),
        (
            "tie",
            "(program [] () -> ()\n  (%n (const i64 4))\n  (%z (const i64 0))\n  ((%ok1 %b1) (prim buf_new %n %z))\n  ((%ok2 %b2) (prim buf_new %n %z))\n  (%f1 (prim buf_freeze %b1))\n  (%f2 (prim buf_freeze %b2))\n  (results))\n",
            false,
        ),
    ];
    let mut jobs = Vec::new();
    let mut sibling = None;
    for (label, src, needs) in cases {
        let resolver: Option<&dyn CallTargetResolver> = if *needs { Some(&corpus) } else { None };
        let prog = parse_program_with_resolver(src, resolver).unwrap();
        let blob = encode_check_bytes(&prog).unwrap();
        let rust = rust_canon(&blob);
        let (tie, bytes, hash) = match &rust {
            Ok(committed) => (
                false,
                committed.canonical_bytes.clone(),
                committed.hash.to_vec(),
            ),
            Err(HashError::NonDeterministicTie { .. }) => {
                assert_eq!(*label, "tie");
                (true, Vec::new(), Vec::new())
            }
            Err(other) => panic!("{label}: {other:?}"),
        };
        if *label == "tie" {
            assert!(tie);
        }
        if *label == "sib_ab" {
            sibling = Some(bytes.clone());
        }
        if *label == "sib_ba" {
            assert_eq!(sibling.as_ref().unwrap(), &bytes, "sibling order");
        }
        if *label == "cse_chain" {
            let committed = rust.as_ref().unwrap();
            let body = &committed.program.regions[&committed.program.body];
            assert_eq!(body.nodes.len(), 3, "cse chain collapses to 3 nodes");
        }
        if *label == "live_buf" || *label == "dead_freeze" {
            let committed = rust.as_ref().unwrap();
            let live = committed
                .program
                .nodes
                .values()
                .filter(|n| matches!(n.kind, NodeKind::PrimOp(PrimOp::BufNew | PrimOp::BufFreeze)))
                .count();
            assert!(live >= 1, "{label} keeps linear buf ops");
        }
        jobs.push(TargetJob {
            label: label.to_string(),
            blob,
            tie,
            bytes,
            hash,
        });
    }
    jobs
}

fn run_target_job(job: &TargetJob) {
    let named = load_named();
    let got = run_canon(named, &job.blob, false);
    if job.tie {
        expect_tie(&job.label, &got);
    } else {
        assert_eq!(got[0], HostResult::Bool(true), "{} {got:?}", job.label);
        assert_eq!(got[1], HostResult::I64(0), "{}", job.label);
        assert_eq!(
            got[2],
            HostResult::Bytes(job.bytes.clone()),
            "{}",
            job.label
        );
        assert_eq!(got[3], HostResult::Bytes(job.hash.clone()), "{}", job.label);
    }
}

type SelfJob = (String, Vec<u8>, bool, Vec<u8>, [u8; 32]);

fn stage3_self_canonicalize() -> Vec<SelfJob> {
    let named = load_named();
    let on_disk = fs::read_dir(repo_root().join("tools/bootstrap/stage3"))
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .path()
                .extension()
                .and_then(|s| s.to_str())
                == Some("sexpr")
        })
        .count();
    assert_eq!(on_disk, STAGE3_ORDER.len());
    assert_eq!(STAGE1_ORDER.len(), 36);
    assert_eq!(STAGE2_ORDER.len(), 83);
    let key = ["s1_u8", "s1_u16", "s2_at", "s2_skip", "s3_wr", "s3_get"];
    let mut jobs = Vec::new();
    for name in STAGE1_ORDER
        .iter()
        .chain(STAGE2_ORDER.iter())
        .chain(STAGE3_ORDER.iter())
    {
        let committed = &named.by_name[*name];
        let blob = encode_check_bytes(&committed.program).unwrap();
        jobs.push((
            name.to_string(),
            blob,
            key.contains(name),
            committed.canonical_bytes.clone(),
            committed.hash,
        ));
    }
    jobs
}

fn run_interp_cell(job: &(String, Vec<u8>, Vec<u8>, [u8; 32])) {
    let (name, blob, bytes, hash) = job;
    let named = load_named();
    let args = vec![HostArg::Bytes(blob.clone()), HostArg::Bytes(contracts())];
    let interp = run_interp(named, "s3_canonicalize", args);
    assert_eq!(interp[0], HostResult::Bool(true), "{name} {interp:?}");
    assert_eq!(interp[1], HostResult::I64(0), "{name}");
    assert_eq!(interp[2], HostResult::Bytes(bytes.clone()), "{name}");
    assert_eq!(interp[3], HostResult::Bytes(hash.to_vec()), "{name}");
}

fn run_interp_blob(label: &str, blob: &[u8], ok: bool, code: i64, bytes: &[u8], hash: &[u8]) {
    let named = load_named();
    let args = vec![HostArg::Bytes(blob.to_vec()), HostArg::Bytes(contracts())];
    let interp = run_interp(named, "s3_canonicalize", args);
    assert_eq!(interp[0], HostResult::Bool(ok), "{label} {interp:?}");
    assert_eq!(interp[1], HostResult::I64(code), "{label}");
    assert_eq!(interp[2], HostResult::Bytes(bytes.to_vec()), "{label}");
    assert_eq!(interp[3], HostResult::Bytes(hash.to_vec()), "{label}");
}

fn run_self_job(job: &SelfJob) {
    let (name, blob, both, bytes, hash) = job;
    let named = load_named();
    let got = run_canon(named, blob, false);
    let _ = both;
    assert_eq!(got[0], HostResult::Bool(true), "{name} {got:?}");
    assert_eq!(got[1], HostResult::I64(0), "{name}");
    assert_eq!(got[2], HostResult::Bytes(bytes.clone()), "{name}");
    assert_eq!(got[3], HostResult::Bytes(hash.to_vec()), "{name}");
}

enum SuiteJob {
    Corpus(CorpusJob),
    Target(TargetJob),
    Cell(SelfJob),
    InterpCell((String, Vec<u8>, Vec<u8>, [u8; 32])),
    InterpBlob {
        label: String,
        blob: Vec<u8>,
        ok: bool,
        code: i64,
        bytes: Vec<u8>,
        hash: Vec<u8>,
    },
}

#[test]
fn stage3_suite() {
    let mut jobs = Vec::new();
    for job in stage3_self_canonicalize() {
        if job.2 {
            jobs.push(SuiteJob::InterpCell((
                job.0.clone(),
                job.1.clone(),
                job.3.clone(),
                job.4,
            )));
        }
        jobs.push(SuiteJob::Cell(job));
    }
    for job in stage3_corpus() {
        match &job {
            CorpusJob::Success {
                label,
                blob,
                both,
                bytes,
                hash,
            } if *both => {
                jobs.push(SuiteJob::InterpBlob {
                    label: label.clone(),
                    blob: blob.clone(),
                    ok: true,
                    code: 0,
                    bytes: bytes.clone(),
                    hash: hash.clone(),
                });
            }
            CorpusJob::Failure { label, blob, code } => {
                jobs.push(SuiteJob::InterpBlob {
                    label: label.clone(),
                    blob: blob.clone(),
                    ok: false,
                    code: *code,
                    bytes: Vec::new(),
                    hash: Vec::new(),
                });
            }
            _ => {}
        }
        jobs.push(SuiteJob::Corpus(job));
    }
    for job in stage3_targeted() {
        jobs.push(SuiteJob::InterpBlob {
            label: job.label.clone(),
            blob: job.blob.clone(),
            ok: !job.tie,
            code: if job.tie { 28 } else { 0 },
            bytes: job.bytes.clone(),
            hash: job.hash.clone(),
        });
        jobs.push(SuiteJob::Target(job));
    }
    jobs.sort_by_key(|job| {
        let weight = match job {
            SuiteJob::Cell((_, blob, _, _, _)) => blob.len(),
            SuiteJob::InterpCell((_, blob, _, _)) => blob.len() * 32,
            SuiteJob::Corpus(CorpusJob::Success { blob, .. }) => blob.len(),
            SuiteJob::Corpus(CorpusJob::Failure { blob, .. }) => blob.len(),
            SuiteJob::Target(job) => job.blob.len(),
            SuiteJob::InterpBlob { blob, .. } => blob.len() * 32,
        };
        std::cmp::Reverse(weight)
    });
    parallel_for(&jobs, |job| match job {
        SuiteJob::Corpus(job) => run_corpus_job(job),
        SuiteJob::Target(job) => run_target_job(job),
        SuiteJob::Cell(job) => run_self_job(job),
        SuiteJob::InterpCell(job) => run_interp_cell(job),
        SuiteJob::InterpBlob {
            label,
            blob,
            ok,
            code,
            bytes,
            hash,
        } => run_interp_blob(label, blob, *ok, *code, bytes, hash),
    });
}
