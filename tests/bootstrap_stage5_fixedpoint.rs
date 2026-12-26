//! Bootstrap Stage 5: self-hosting fixed point.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Instant;

use binaric::blake3_ref::{blake3_ref_graph, BLAKE3_SUBGRAPH_NAMES};
use binaric::bytecode::{compile_to_bytecode, vm_exec_with_options, BytecodeImage, ImageCache};
use binaric::check::CheckError;
use binaric::hash::{
    canonicalize_and_hash, decode_and_verify_canonical, decode_check_bytes, encode_check_bytes,
    CommittedProgram, DecodeError, HashError, CHECK_FORMAT_VERSION, HASH_FORMAT_VERSION,
};
use binaric::interp::{
    ExecLimits, HostArg, HostResult, InterpError, RecordingHost, SubgraphResolver,
};
use binaric::ir::{Lit, Node, NodeKind, PrimOp, Program, ResourceId, SrcPort, SubgraphHash};
use binaric::sexpr::{parse_program_with_resolver, CallTargetResolver, ResolvedCallTarget};

const FUEL: u64 = 1_000_000_000;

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
}

impl SubgraphResolver for Named {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
        self.by_hash
            .get(&hash.0)
            .cloned()
            .ok_or_else(|| InterpError::RuntimeError(format!("unresolved #{}", hash.to_hex())))
    }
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

struct PanicResolver;
impl SubgraphResolver for PanicResolver {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
        panic!("resolver used for {}", hash.to_hex());
    }
}

struct Cell {
    name: String,
    committed: CommittedProgram,
    check_bytes: Vec<u8>,
}

struct Generation {
    images: HashMap<String, BytecodeImage>,
    birc: HashMap<String, Vec<u8>>,
    canon: HashMap<String, Vec<u8>>,
    hash: HashMap<String, [u8; 32]>,
}

struct FixedPoint {
    cells: Vec<Cell>,
    compiler0: HashMap<String, BytecodeImage>,
    compiler1: Generation,
    compiler2: Generation,
    digest: [u8; 32],
    gen01_ms: u128,
    gen12_ms: u128,
    bundle_bytes: usize,
}

fn try_load_cell(named: &mut Named, dir: &Path, name: &str) -> Result<(), String> {
    let path = dir.join(format!("{name}.sexpr"));
    let src = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let prog = parse_program_with_resolver(&src, Some(named))
        .map_err(|e| format!("{name}: parse failed: {e}"))?;
    let committed =
        canonicalize_and_hash(&prog).map_err(|e| format!("{name}: commit failed: {e:?}"))?;
    if !committed.program.declared_effects.is_pure() {
        return Err(format!("{name} must be pure"));
    }
    named.by_hash.insert(committed.hash, committed.clone());
    named.by_name.insert(name.to_string(), committed);
    Ok(())
}

fn load_cell(named: &mut Named, dir: &Path, name: &str) {
    try_load_cell(named, dir, name).unwrap_or_else(|e| panic!("{e}"));
}

fn sexpr_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| {
            let p = e.unwrap().path();
            if p.extension().and_then(|s| s.to_str()) == Some("sexpr") {
                Some(p.file_stem().unwrap().to_string_lossy().into_owned())
            } else {
                None
            }
        })
        .collect();
    names.sort();
    names
}

fn callees(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0;
    while i + 6 < bytes.len() {
        if bytes[i..].starts_with(b"(call @") {
            let start = i + 7;
            let mut end = start;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            out.push(src[start..end].to_string());
            i = end;
        } else {
            i += 1;
        }
    }
    out
}

fn load_topo(named: &mut Named, dir: &Path, label: &str) {
    let mut pending = sexpr_names(dir);
    let mut errors = Vec::new();
    while !pending.is_empty() {
        let mut progressed = false;
        pending.retain(|name| {
            let src = fs::read_to_string(dir.join(format!("{name}.sexpr"))).unwrap();
            let ready = callees(&src).iter().all(|c| named.by_name.contains_key(c));
            if ready {
                match try_load_cell(named, dir, name) {
                    Ok(()) => {}
                    Err(err) => errors.push(err),
                }
                progressed = true;
                false
            } else {
                true
            }
        });
        if !progressed {
            panic!("{label} cells blocked: {pending:?}\n{}", errors.join("\n"));
        }
    }
    if !errors.is_empty() {
        panic!("{label} load errors:\n{}", errors.join("\n"));
    }
}

fn load_named() -> &'static Named {
    static NAMED: OnceLock<Named> = OnceLock::new();
    NAMED.get_or_init(|| {
        let mut named = Named {
            by_name: BTreeMap::new(),
            by_hash: HashMap::new(),
        };
        let graph = blake3_ref_graph();
        for name in BLAKE3_SUBGRAPH_NAMES {
            let committed = graph.closure[&graph.named[name]].clone();
            named.by_hash.insert(committed.hash, committed.clone());
            named.by_name.insert(name.to_string(), committed);
        }
        let root = repo_root();
        for name in STAGE1_ORDER {
            load_cell(&mut named, &root.join("tools/bootstrap/stage1"), name);
        }
        for name in STAGE2_ORDER {
            load_cell(&mut named, &root.join("tools/bootstrap/stage2"), name);
        }
        for name in STAGE3_ORDER {
            load_cell(&mut named, &root.join("tools/bootstrap/stage3"), name);
        }
        load_topo(&mut named, &root.join("tools/bootstrap/stage4"), "stage4");
        load_cell(
            &mut named,
            &root.join("tools/bootstrap/stage5"),
            "s5_compile",
        );
        named
    })
}

fn check_bytes_for(name: &str, named: &Named) -> Vec<u8> {
    if BLAKE3_SUBGRAPH_NAMES.contains(&name) {
        return encode_check_bytes(&named.by_name[name].program).unwrap();
    }
    let dir = if name.starts_with("s1_") {
        "stage1"
    } else if name.starts_with("s2_") {
        "stage2"
    } else if name.starts_with("s3_") {
        "stage3"
    } else if name.starts_with("s4_") {
        "stage4"
    } else if name == "s5_compile" {
        "stage5"
    } else {
        panic!("unknown cell {name}");
    };
    let src = fs::read_to_string(repo_root().join(format!("tools/bootstrap/{dir}/{name}.sexpr")))
        .unwrap();
    let parsed = parse_program_with_resolver(&src, Some(named)).unwrap();
    encode_check_bytes(&parsed).unwrap()
}

fn contracts() -> Vec<u8> {
    fs::read(repo_root().join("tools/bootstrap/corpus/contract_table.bin")).unwrap()
}

fn cache_of(
    images: &HashMap<String, BytecodeImage>,
    hashes: &HashMap<String, [u8; 32]>,
) -> ImageCache {
    let cache = ImageCache::default();
    for (name, image) in images {
        cache.insert(SubgraphHash(hashes[name]), image.clone());
    }
    cache
}

fn run_image(
    image: &BytecodeImage,
    args: Vec<HostArg>,
    cache: &ImageCache,
    fastpath: bool,
) -> Vec<HostResult> {
    let mut host = RecordingHost::default();
    vm_exec_with_options(
        image,
        args,
        &mut host,
        &PanicResolver,
        ExecLimits::fuel_only(FUEL),
        fastpath,
        Some(cache),
    )
    .unwrap_or_else(|e| panic!("vm: {e}"))
}

fn five(out: &[HostResult]) -> (bool, i64, Vec<u8>, Vec<u8>, Vec<u8>) {
    match out {
        [HostResult::Bool(ok), HostResult::I64(err), HostResult::Bytes(canon), HostResult::Bytes(hash), HostResult::Bytes(birc)] => {
            (*ok, *err, canon.clone(), hash.clone(), birc.clone())
        }
        other => panic!("s5 result {other:?}"),
    }
}

fn run_s5(
    entry: &BytecodeImage,
    blob: &[u8],
    table: &[u8],
    cache: &ImageCache,
    fastpath: bool,
) -> (bool, i64, Vec<u8>, Vec<u8>, Vec<u8>) {
    five(&run_image(
        entry,
        vec![
            HostArg::Bytes(blob.to_vec()),
            HostArg::Bytes(table.to_vec()),
        ],
        cache,
        fastpath,
    ))
}

fn compile_generation(
    entry_name: &str,
    images: &HashMap<String, BytecodeImage>,
    hashes: &HashMap<String, [u8; 32]>,
    cells: &[Cell],
    table: &[u8],
) -> Generation {
    let mut order: Vec<usize> = (0..cells.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(cells[i].check_bytes.len()));
    type CompileOut = (bool, i64, Vec<u8>, Vec<u8>, Vec<u8>);
    let slots: Vec<std::sync::Mutex<Option<CompileOut>>> = (0..cells.len())
        .map(|_| std::sync::Mutex::new(None))
        .collect();
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, cells.len());
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let cache = cache_of(images, hashes);
                let entry = &images[entry_name];
                loop {
                    let slot = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if slot >= order.len() {
                        break;
                    }
                    let i = order[slot];
                    let got = run_s5(entry, &cells[i].check_bytes, table, &cache, true);
                    *slots[i].lock().unwrap() = Some(got);
                }
            });
        }
    });
    let mut gen = Generation {
        images: HashMap::new(),
        birc: HashMap::new(),
        canon: HashMap::new(),
        hash: HashMap::new(),
    };
    for (i, cell) in cells.iter().enumerate() {
        let (ok, err, canon, hash, birc) = slots[i].lock().unwrap().take().unwrap();
        assert!(ok && err == 0, "{} compile failed {ok} {err}", cell.name);
        assert_eq!(hash.len(), 32, "{} hash len", cell.name);
        let mut h = [0u8; 32];
        h.copy_from_slice(&hash);
        let img = BytecodeImage::from_bytes(&birc)
            .unwrap_or_else(|e| panic!("{} birc decode: {e}", cell.name));
        gen.images.insert(cell.name.clone(), img);
        gen.birc.insert(cell.name.clone(), birc);
        gen.canon.insert(cell.name.clone(), canon);
        gen.hash.insert(cell.name.clone(), h);
    }
    gen
}

fn bundle_digest(names: &[String], gen: &Generation) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    for name in names {
        hasher.update(name.as_bytes());
        hasher.update(&[0]);
        hasher.update(&gen.hash[name]);
        hasher.update(&(gen.birc[name].len() as u64).to_le_bytes());
        hasher.update(&gen.birc[name]);
    }
    *hasher.finalize().as_bytes()
}

fn build_fixed_point() -> FixedPoint {
    let named = load_named();
    let stage4 = sexpr_names(&repo_root().join("tools/bootstrap/stage4"));
    assert_eq!(BLAKE3_SUBGRAPH_NAMES.len(), 10);
    assert_eq!(STAGE1_ORDER.len(), 36);
    assert_eq!(STAGE2_ORDER.len(), 83);
    assert_eq!(STAGE3_ORDER.len(), 42);
    assert_eq!(stage4.len(), 116);
    assert!(named.by_name.contains_key("s5_compile"));
    assert_eq!(named.by_name.len(), 288);

    let mut cells = Vec::new();
    let mut push = |name: &str| {
        let committed = named.by_name[name].clone();
        assert!(
            committed.program.declared_effects.is_pure(),
            "{name} not pure"
        );
        cells.push(Cell {
            name: name.to_string(),
            check_bytes: check_bytes_for(name, named),
            committed,
        });
    };
    for name in BLAKE3_SUBGRAPH_NAMES {
        push(name);
    }
    for name in STAGE1_ORDER {
        push(name);
    }
    for name in STAGE2_ORDER {
        push(name);
    }
    for name in STAGE3_ORDER {
        push(name);
    }
    for name in &stage4 {
        push(name);
    }
    push("s5_compile");
    assert_eq!(cells.len(), 288);

    let mut compiler0 = HashMap::new();
    let mut hash0 = HashMap::new();
    for cell in &cells {
        let image = compile_to_bytecode(&cell.committed);
        hash0.insert(cell.name.clone(), cell.committed.hash);
        compiler0.insert(cell.name.clone(), image);
    }

    let table = contracts();
    let t0 = Instant::now();
    let compiler1 = compile_generation("s5_compile", &compiler0, &hash0, &cells, &table);
    let gen01_ms = t0.elapsed().as_millis();
    for cell in &cells {
        assert_eq!(
            compiler1.canon[&cell.name], cell.committed.canonical_bytes,
            "{} canon",
            cell.name
        );
        assert_eq!(
            compiler1.hash[&cell.name], cell.committed.hash,
            "{} hash",
            cell.name
        );
        let img = &compiler1.images[&cell.name];
        let rust = &compiler0[&cell.name];
        assert_eq!(img.core_hash, rust.core_hash, "{} core", cell.name);
        assert_eq!(
            img.declared_effects, rust.declared_effects,
            "{} effects",
            cell.name
        );
        assert_eq!(img.arg_types, rust.arg_types, "{} args", cell.name);
        assert_eq!(img.result_types, rust.result_types, "{} results", cell.name);
    }
    assert_ne!(
        compiler1.birc["s5_compile"],
        compiler0["s5_compile"].to_bytes(),
        "compiler1 must emit stage-4 bytecode"
    );

    let t1 = Instant::now();
    let compiler2 = compile_generation(
        "s5_compile",
        &compiler1.images,
        &compiler1.hash,
        &cells,
        &table,
    );
    let gen12_ms = t1.elapsed().as_millis();
    let mut names: Vec<String> = cells.iter().map(|c| c.name.clone()).collect();
    names.sort();
    for name in &names {
        assert_eq!(compiler2.canon[name], compiler1.canon[name], "{name} canon");
        assert_eq!(compiler2.hash[name], compiler1.hash[name], "{name} hash");
        assert_eq!(compiler2.birc[name], compiler1.birc[name], "{name} birc");
    }
    let digest1 = bundle_digest(&names, &compiler1);
    let digest2 = bundle_digest(&names, &compiler2);
    assert_eq!(digest1, digest2, "bundle digest");
    let bundle_bytes = names.iter().map(|n| compiler1.birc[n].len()).sum();

    eprintln!(
        "stage5 cells=288 gen0->gen1={gen01_ms}ms gen1->gen2={gen12_ms}ms bundle_bytes={bundle_bytes} digest={}",
        hex_of(&digest1)
    );

    FixedPoint {
        cells,
        compiler0,
        compiler1,
        compiler2,
        digest: digest1,
        gen01_ms,
        gen12_ms,
        bundle_bytes,
    }
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn fixed_point() -> &'static FixedPoint {
    static FP: OnceLock<FixedPoint> = OnceLock::new();
    FP.get_or_init(build_fixed_point)
}

fn hashes0(fp: &FixedPoint) -> HashMap<String, [u8; 32]> {
    fp.cells
        .iter()
        .map(|c| (c.name.clone(), c.committed.hash))
        .collect()
}

fn compiler_entry(fp: &FixedPoint, generation: u8) -> (&BytecodeImage, ImageCache) {
    match generation {
        0 => (
            &fp.compiler0["s5_compile"],
            cache_of(&fp.compiler0, &hashes0(fp)),
        ),
        1 => (
            &fp.compiler1.images["s5_compile"],
            cache_of(&fp.compiler1.images, &fp.compiler1.hash),
        ),
        2 => (
            &fp.compiler2.images["s5_compile"],
            cache_of(&fp.compiler2.images, &fp.compiler2.hash),
        ),
        _ => panic!("generation"),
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
    corpus
}

fn reversed_dead(prog: &Program) -> Program {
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
    let nodes = &mut messy.regions.get_mut(&body).unwrap().nodes;
    nodes.push(dead_a);
    nodes.push(dead_b);
    nodes.push(dead_op);
    messy
}

fn row_field(row: &str, key: &str) -> String {
    let prefix = format!("{key} = ");
    row.lines()
        .find_map(|l| l.strip_prefix(&prefix))
        .unwrap()
        .to_string()
}

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

fn parse_arg(tok: &str) -> HostArg {
    let (kind, rest) = tok.split_once(':').unwrap();
    match kind {
        "i64" => HostArg::I64(rest.parse().unwrap()),
        "bool" => HostArg::Bool(rest.parse().unwrap()),
        "str" => HostArg::Str(String::from_utf8(unhex(rest)).unwrap()),
        "bytes" => HostArg::Bytes(unhex(rest)),
        "cap" => HostArg::Cap(ResourceId::from_name(rest).unwrap()),
        other => panic!("arg {other}"),
    }
}

fn accept_names() -> Vec<String> {
    let mut names = sexpr_names(&repo_root().join("tools/bootstrap/corpus/accept"));
    names.sort();
    names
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
        DecodeError::Check(e) => check_code(e),
        DecodeError::Hash(HashError::Check(e)) => check_code(e),
        DecodeError::Hash(HashError::NonDeterministicTie { .. }) => 28,
        other => panic!("unmapped decode {other:?}"),
    }
}

fn rust_check_code(blob: &[u8]) -> i64 {
    match decode_check_bytes(CHECK_FORMAT_VERSION, blob) {
        Err(err) => decode_code(&err),
        Ok(prog) => match canonicalize_and_hash(&prog) {
            Ok(_) => panic!("expected reject"),
            Err(HashError::Check(e)) => check_code(&e),
            Err(HashError::NonDeterministicTie { .. }) => 28,
        },
    }
}

fn mutated_write_hi(name: &str) -> Vec<u8> {
    let mut bytes = unhex(&row_field(
        &fs::read_to_string(repo_root().join("tools/bootstrap/corpus/accept/write_hi.row"))
            .unwrap(),
        "canonical_hex",
    ));
    match name {
        "bad_domain_tag" => bytes[0] ^= 0xff,
        "unknown_effect_bits" => bytes[26] ^= 0x01,
        "truncated_blob" => {
            bytes.truncate(bytes.len() - 3);
        }
        "truncated_in_domain_tag" => bytes.truncate(10),
        "trailing_byte" => bytes.push(0),
        other => panic!("{other}"),
    }
    bytes
}

#[test]
fn stage5_fixed_point() {
    let fp = fixed_point();
    assert_eq!(fp.cells.len(), 288);
    assert_eq!(
        fp.digest,
        bundle_digest(
            &{
                let mut names: Vec<_> = fp.cells.iter().map(|c| c.name.clone()).collect();
                names.sort();
                names
            },
            &fp.compiler2,
        )
    );
    let _ = (fp.gen01_ms, fp.gen12_ms, fp.bundle_bytes);
}

#[test]
fn stage5_corpus_agreement() {
    let fp = fixed_point();
    let table = contracts();
    let corpus = corpus_named();
    let names = accept_names();
    assert_eq!(names.len(), 16);
    let corpus_cache = ImageCache::default();
    let rust_cache = ImageCache::default();
    let mut images = HashMap::new();
    for name in &names {
        let src = fs::read_to_string(
            repo_root().join(format!("tools/bootstrap/corpus/accept/{name}.sexpr")),
        )
        .unwrap();
        let parsed = parse_program_with_resolver(&src, Some(&corpus)).unwrap();
        let row = fs::read_to_string(
            repo_root().join(format!("tools/bootstrap/corpus/accept/{name}.row")),
        )
        .unwrap();
        let want_canon = unhex(&row_field(&row, "canonical_hex"));
        let want_hash = unhex(&row_field(&row, "hash"));
        let mut blobs = vec![(format!("{name} raw"), encode_check_bytes(&parsed).unwrap())];
        if matches!(name.as_str(), "write_hi" | "hello_loop" | "par_pure") {
            blobs.push((
                format!("{name} messy"),
                encode_check_bytes(&reversed_dead(&parsed)).unwrap(),
            ));
        }
        let mut emitted = None;
        for (label, blob) in blobs {
            let mut got = Vec::new();
            for generation in 0..3 {
                let (entry, cache) = compiler_entry(fp, generation);
                let result = run_s5(entry, &blob, &table, &cache, true);
                assert!(
                    result.0 && result.1 == 0,
                    "{label} gen{generation} {result:?}"
                );
                assert_eq!(result.2, want_canon, "{label} gen{generation} canon");
                assert_eq!(result.3, want_hash, "{label} gen{generation} hash");
                got.push(result.4);
            }
            assert_eq!(got[0], got[1], "{label} birc0 vs birc1");
            assert_eq!(got[1], got[2], "{label} birc1 vs birc2");
            if label.ends_with(" raw") {
                emitted = Some(got[2].clone());
            }
        }
        let birc = emitted.unwrap();
        let img = BytecodeImage::from_bytes(&birc).unwrap();
        let committed = decode_and_verify_canonical(HASH_FORMAT_VERSION, &want_canon).unwrap();
        corpus_cache.insert(SubgraphHash(committed.hash), img.clone());
        let rust = compile_to_bytecode(&committed);
        rust_cache.insert(SubgraphHash(committed.hash), rust.clone());
        images.insert(name.clone(), (img, rust, row));
    }
    std::thread::scope(|scope| {
        for name in &names {
            let (img, rust, row) = &images[name];
            let corpus_cache = &corpus_cache;
            let rust_cache = &rust_cache;
            scope.spawn(move || {
                for line in row.lines().filter_map(|l| l.strip_prefix("args = ")) {
                    let args: Vec<HostArg> = line.split_whitespace().map(parse_arg).collect();
                    let mut h1 = RecordingHost::default();
                    let mut h2 = RecordingHost::default();
                    let r1 = vm_exec_with_options(
                        img,
                        args.clone(),
                        &mut h1,
                        &PanicResolver,
                        ExecLimits::fuel_only(FUEL),
                        false,
                        Some(corpus_cache),
                    )
                    .unwrap_or_else(|e| panic!("{name} guest: {e}"));
                    let r2 = vm_exec_with_options(
                        rust,
                        args,
                        &mut h2,
                        &PanicResolver,
                        ExecLimits::fuel_only(FUEL),
                        false,
                        Some(rust_cache),
                    )
                    .unwrap_or_else(|e| panic!("{name} rust: {e}"));
                    assert_eq!(r1, r2, "{name} {line}");
                    assert_eq!(h1.lines, h2.lines, "{name} stdout {line}");
                }
            });
        }
    });
}

#[test]
fn stage5_reject_agreement() {
    let fp = fixed_point();
    let table = contracts();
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
        let code = rust_check_code(&blob);
        for generation in 0..3 {
            let (entry, cache) = compiler_entry(fp, generation);
            let got = run_s5(entry, &blob, &table, &cache, true);
            assert!(!got.0, "{name} gen{generation}");
            assert_eq!(got.1, code, "{name} gen{generation}");
            assert!(
                got.2.is_empty() && got.3.is_empty() && got.4.is_empty(),
                "{name}"
            );
        }
    }

    let depth_src = fs::read_to_string(
        repo_root().join("tools/bootstrap/corpus/reject/type_depth_over_limit.sexpr"),
    )
    .unwrap();
    let depth_prog = parse_program_with_resolver(&depth_src, None).unwrap();
    if let Ok(blob) = encode_check_bytes(&depth_prog) {
        let decoded = decode_check_bytes(CHECK_FORMAT_VERSION, &blob);
        if let Err(err) = &decoded {
            assert_eq!(decode_code(err), 6, "type depth");
        }
        let code = rust_check_code(&blob);
        for generation in 0..3 {
            let (entry, cache) = compiler_entry(fp, generation);
            let got = run_s5(entry, &blob, &table, &cache, true);
            assert!(!got.0, "type_depth gen{generation}");
            assert_eq!(got.1, code, "type_depth gen{generation}");
            assert!(got.2.is_empty() && got.3.is_empty() && got.4.is_empty());
        }
    }

    for name in [
        "bad_domain_tag",
        "unknown_effect_bits",
        "truncated_blob",
        "truncated_in_domain_tag",
        "trailing_byte",
    ] {
        let blob = mutated_write_hi(name);
        let code =
            decode_code(&decode_and_verify_canonical(HASH_FORMAT_VERSION, &blob).unwrap_err());
        for generation in 1..3 {
            let images = if generation == 1 {
                &fp.compiler1.images
            } else {
                &fp.compiler2.images
            };
            let hashes = if generation == 1 {
                &fp.compiler1.hash
            } else {
                &fp.compiler2.hash
            };
            let cache = cache_of(images, hashes);
            let s1 = run_image(
                &images["s1_verify"],
                vec![HostArg::Bytes(blob.clone()), HostArg::Bytes(table.clone())],
                &cache,
                true,
            );
            match &s1[..] {
                [HostResult::Bool(false), HostResult::I64(err), _, _] => {
                    assert_eq!(*err, code, "{name} s1 gen{generation}")
                }
                other => panic!("{name} s1 {other:?}"),
            }
            let s4 = run_image(
                &images["s4_emit"],
                vec![HostArg::Bytes(blob.clone()), HostArg::Bytes(table.clone())],
                &cache,
                true,
            );
            match &s4[..] {
                [HostResult::Bool(false), HostResult::I64(err), HostResult::Bytes(bytes)] => {
                    assert_eq!(*err, code, "{name} s4 gen{generation}");
                    assert!(bytes.is_empty());
                }
                other => panic!("{name} s4 {other:?}"),
            }
        }
    }
}

#[test]
fn stage5_zero_fastpath() {
    let fp = fixed_point();
    let table = contracts();
    let corpus = corpus_named();
    let (entry, cache) = compiler_entry(fp, 1);
    for name in ["write_hi", "par_pure", "call_write_hi"] {
        let src = fs::read_to_string(
            repo_root().join(format!("tools/bootstrap/corpus/accept/{name}.sexpr")),
        )
        .unwrap();
        let parsed = parse_program_with_resolver(&src, Some(&corpus)).unwrap();
        let blob = encode_check_bytes(&parsed).unwrap();
        let got = run_s5(entry, &blob, &table, &cache, false);
        let cell_name = name;
        let _ = cell_name;
        assert!(got.0 && got.1 == 0, "{name} zero fastpath");
        let row = fs::read_to_string(
            repo_root().join(format!("tools/bootstrap/corpus/accept/{name}.row")),
        )
        .unwrap();
        assert_eq!(got.2, unhex(&row_field(&row, "canonical_hex")), "{name}");
        assert_eq!(got.3, unhex(&row_field(&row, "hash")), "{name}");
        let (entry0, cache0) = compiler_entry(fp, 0);
        let want = run_s5(entry0, &blob, &table, &cache0, true);
        assert_eq!(got.4, want.4, "{name} birc");
        let (entry2, cache2) = compiler_entry(fp, 2);
        let again = run_s5(entry2, &blob, &table, &cache2, true);
        assert_eq!(got.4, again.4, "{name} birc gen2");
    }
    let blob = fp
        .cells
        .iter()
        .find(|c| c.name == "s5_compile")
        .unwrap()
        .check_bytes
        .clone();
    let got = run_s5(entry, &blob, &table, &cache, false);
    assert!(got.0 && got.1 == 0);
    assert_eq!(got.2, fp.compiler1.canon["s5_compile"]);
    assert_eq!(got.3, fp.compiler1.hash["s5_compile"].to_vec());
    assert_eq!(got.4, fp.compiler1.birc["s5_compile"]);
    assert_eq!(got.4, fp.compiler2.birc["s5_compile"]);
}
