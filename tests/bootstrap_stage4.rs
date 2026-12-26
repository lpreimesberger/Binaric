//! Bootstrap Stage 4: pure-Binaric BIRC v1 emitter.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use binaric::blake3_ref::{blake3_ref_graph, BLAKE3_SUBGRAPH_NAMES};
use binaric::bytecode::{
    compile_to_bytecode, vm_exec_with_options, BedrockExtOp, BytecodeImage, ImageCache,
};
use binaric::hash::{
    canonicalize_and_hash, decode_and_verify_canonical, CommittedProgram, HASH_FORMAT_VERSION,
};
use binaric::interp::{
    exec_with_resolver, ExecLimits, HostArg, HostResult, InterpError, RecordingHost,
    SubgraphResolver,
};
use binaric::ir::{BedrockId, ResourceId, SubgraphHash};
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

fn stage4_names() -> Vec<String> {
    let dir = repo_root().join("tools/bootstrap/stage4");
    let mut names: Vec<String> = fs::read_dir(&dir)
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
        let dir = root.join("tools/bootstrap/stage4");
        let mut pending = stage4_names();
        let mut errors = Vec::new();
        while !pending.is_empty() {
            let mut progressed = false;
            pending.retain(|name| {
                let src = fs::read_to_string(dir.join(format!("{name}.sexpr"))).unwrap();
                let ready = callees(&src).iter().all(|c| named.by_name.contains_key(c));
                if ready {
                    match try_load_cell(&mut named, &dir, name) {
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
                panic!("stage4 cells blocked: {pending:?}\n{}", errors.join("\n"));
            }
        }
        if !errors.is_empty() {
            panic!("stage4 load errors:\n{}", errors.join("\n"));
        }
        named
    })
}

fn compiled_images() -> &'static HashMap<[u8; 32], BytecodeImage> {
    static IMAGES: OnceLock<HashMap<[u8; 32], BytecodeImage>> = OnceLock::new();
    IMAGES.get_or_init(|| {
        let named = load_named();
        named
            .by_name
            .values()
            .map(|committed| (committed.hash, compile_to_bytecode(committed)))
            .collect()
    })
}

fn local_cache() -> ImageCache {
    let cache = ImageCache::default();
    for (hash, image) in compiled_images() {
        cache.insert(SubgraphHash(*hash), image.clone());
    }
    cache
}

fn contracts() -> Vec<u8> {
    fs::read(repo_root().join("tools/bootstrap/corpus/contract_table.bin")).unwrap()
}

fn canonical_of(name: &str) -> Vec<u8> {
    let row =
        fs::read_to_string(repo_root().join(format!("tools/bootstrap/corpus/accept/{name}.row")))
            .unwrap();
    let hex = row
        .lines()
        .find_map(|l| l.strip_prefix("canonical_hex = "))
        .unwrap();
    unhex(hex)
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
    let dir = repo_root().join("tools/bootstrap/corpus/accept");
    let mut names: Vec<String> = fs::read_dir(&dir)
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

fn emit_interp(blob: &[u8], table: &[u8]) -> (bool, i64, Vec<u8>) {
    let named = load_named();
    let mut host = RecordingHost::default();
    let out = exec_with_resolver(
        &named.by_name["s4_emit"],
        vec![
            HostArg::Bytes(blob.to_vec()),
            HostArg::Bytes(table.to_vec()),
        ],
        &mut host,
        named,
        FUEL,
    )
    .unwrap_or_else(|e| panic!("interp emit: {e}"));
    triple(&out)
}

fn emit_birc(blob: &[u8], table: &[u8]) -> (bool, i64, Vec<u8>) {
    thread_local! {
        static CACHE: ImageCache = local_cache();
    }
    CACHE.with(|cache| emit_birc_with(blob, table, cache))
}

fn emit_birc_with(blob: &[u8], table: &[u8], cache: &ImageCache) -> (bool, i64, Vec<u8>) {
    let named = load_named();
    let image = compiled_images()
        .get(&named.by_name["s4_emit"].hash)
        .unwrap();
    let mut host = RecordingHost::default();
    let out = vm_exec_with_options(
        image,
        vec![
            HostArg::Bytes(blob.to_vec()),
            HostArg::Bytes(table.to_vec()),
        ],
        &mut host,
        &PanicResolver,
        ExecLimits::fuel_only(FUEL),
        true,
        Some(cache),
    )
    .unwrap_or_else(|e| panic!("birc emit: {e}"));
    triple(&out)
}

fn triple(out: &[HostResult]) -> (bool, i64, Vec<u8>) {
    match out {
        [HostResult::Bool(ok), HostResult::I64(err), HostResult::Bytes(bytes)] => {
            (*ok, *err, bytes.clone())
        }
        other => panic!("emit result {other:?}"),
    }
}

fn decode_emit(blob: &[u8], table: &[u8], name: &str) -> BytecodeImage {
    let (ok, err, bytes) = emit_birc(blob, table);
    assert!(ok && err == 0, "{name} emit failed {ok} {err}");
    BytecodeImage::from_bytes(&bytes).unwrap_or_else(|e| panic!("decode {name}: {e}"))
}

fn assert_header(img: &BytecodeImage, committed: &CommittedProgram, name: &str) {
    let rust = compile_to_bytecode(committed);
    assert_eq!(img.core_hash, rust.core_hash, "{name} hash");
    assert_eq!(
        img.declared_effects, rust.declared_effects,
        "{name} effects"
    );
    assert_eq!(img.arg_types, rust.arg_types, "{name} args");
    assert_eq!(img.result_types, rust.result_types, "{name} results");
}

fn run_pair(
    stage4: &BytecodeImage,
    rust: &BytecodeImage,
    args: Vec<HostArg>,
    stage4_cache: &ImageCache,
    rust_cache: &ImageCache,
    host_seed: &RecordingHost,
    label: &str,
) {
    let mut h1 = host_seed.clone();
    let mut h2 = host_seed.clone();
    let r1 = vm_exec_with_options(
        stage4,
        args.clone(),
        &mut h1,
        &PanicResolver,
        ExecLimits::fuel_only(FUEL),
        false,
        Some(stage4_cache),
    );
    let r2 = vm_exec_with_options(
        rust,
        args,
        &mut h2,
        &PanicResolver,
        ExecLimits::fuel_only(FUEL),
        false,
        Some(rust_cache),
    );
    assert_eq!(r1, r2, "{label} result");
    assert_eq!(h1.lines, h2.lines, "{label} stdout");
}

fn closed_ext(idx: usize) -> Option<u8> {
    if idx <= 12 {
        None
    } else if idx <= 71 {
        Some((idx - 13) as u8)
    } else if idx == 72 {
        Some(103)
    } else if idx <= 116 {
        Some((idx - 14) as u8)
    } else {
        Some((idx - 13) as u8)
    }
}

#[test]
fn bct1_index_matches_bedrock_ext_op() {
    assert_eq!(BedrockId::ALL.len(), 221);
    for (idx, id) in BedrockId::ALL.iter().enumerate() {
        let mapped = BedrockExtOp::from_bedrock_id(*id).map(|op| op as u8);
        assert_eq!(mapped, closed_ext(idx), "bedrock {idx} {}", id.name());
    }
}

#[test]
fn stage4_cells_parse_and_commit() {
    let named = load_named();
    assert!(named.by_name.contains_key("s4_emit"));
    assert!(named.by_name.contains_key("s4_regroup"));
    assert_eq!(STAGE1_ORDER.len(), 36);
    assert_eq!(STAGE2_ORDER.len(), 83);
    assert_eq!(STAGE3_ORDER.len(), 42);
    let body = &named.by_name["s4_emit"].program.regions[&named.by_name["s4_emit"].program.body];
    assert!(named.by_name["s4_emit"].program.declared_effects.is_pure());
    assert_eq!(body.args.len(), 2);
    assert_eq!(body.results.len(), 3);
}

#[test]
fn corpus_emit_and_execute() {
    let table = contracts();
    let names = accept_names();
    assert_eq!(names.len(), 16);
    let stage4_cache = ImageCache::default();
    let rust_cache = ImageCache::default();
    let mut images = HashMap::new();
    for name in &names {
        let blob = canonical_of(name);
        let committed = decode_and_verify_canonical(HASH_FORMAT_VERSION, &blob).unwrap();
        let img = decode_emit(&blob, &table, name);
        assert_header(&img, &committed, name);
        let rust = compile_to_bytecode(&committed);
        stage4_cache.insert(SubgraphHash(committed.hash), img.clone());
        rust_cache.insert(SubgraphHash(committed.hash), rust.clone());
        images.insert(name.clone(), (img, rust));
    }
    for name in [
        "write_hi",
        "hello_loop",
        "par_pure",
        "typed_chan_copy_lifecycle",
        "call_write_hi",
    ] {
        let blob = canonical_of(name);
        let (ok, err, bytes) = emit_interp(&blob, &table);
        assert!(ok && err == 0, "interp {name}");
        let interp = BytecodeImage::from_bytes(&bytes).unwrap();
        let committed = decode_and_verify_canonical(HASH_FORMAT_VERSION, &blob).unwrap();
        assert_header(&interp, &committed, name);
    }
    let dir = repo_root().join("tools/bootstrap/corpus/accept");
    std::thread::scope(|scope| {
        for name in &names {
            let row = fs::read_to_string(dir.join(format!("{name}.row"))).unwrap();
            let (img, rust) = &images[name];
            let stage4_cache = &stage4_cache;
            let rust_cache = &rust_cache;
            scope.spawn(move || {
                for line in row.lines().filter_map(|l| l.strip_prefix("args = ")) {
                    let args: Vec<HostArg> = line.split_whitespace().map(parse_arg).collect();
                    run_pair(
                        img,
                        rust,
                        args,
                        stage4_cache,
                        rust_cache,
                        &RecordingHost::default(),
                        &format!("{name} {line}"),
                    );
                }
            });
        }
    });
}

#[test]
fn blake3_closure_runs_from_stage4_images() {
    let named = load_named();
    let table = contracts();
    let cache = ImageCache::default();
    for name in BLAKE3_SUBGRAPH_NAMES {
        let committed = &named.by_name[name];
        let img = decode_emit(&committed.canonical_bytes, &table, name);
        assert_header(&img, committed, name);
        cache.insert(SubgraphHash(committed.hash), img);
    }
    let root = cache
        .get(SubgraphHash(named.by_name["blake3_hash"].hash))
        .unwrap();
    for input in [
        Vec::new(),
        b"abc".to_vec(),
        vec![7u8; 64],
        vec![9u8; 1024],
        vec![3u8; 1025],
    ] {
        let mut host = RecordingHost::default();
        let out = vm_exec_with_options(
            &root,
            vec![HostArg::Bytes(input.clone())],
            &mut host,
            &PanicResolver,
            ExecLimits::fuel_only(FUEL),
            false,
            Some(&cache),
        )
        .unwrap();
        let expect = blake3::hash(&input).as_bytes().to_vec();
        assert_eq!(out, vec![HostResult::Bytes(expect)]);
    }
}

fn commit_src(src: &str, resolver: Option<&Named>) -> CommittedProgram {
    let parsed = parse_program_with_resolver(src, resolver.map(|n| n as &dyn CallTargetResolver))
        .unwrap_or_else(|e| panic!("parse: {e}\n{src}"));
    canonicalize_and_hash(&parsed).unwrap_or_else(|e| panic!("commit: {e:?}\n{src}"))
}

fn check_program(name: &str, src: &str, cases: &[Vec<HostArg>], seed: RecordingHost) {
    let table = contracts();
    let committed = commit_src(src, None);
    let img = decode_emit(&committed.canonical_bytes, &table, name);
    assert_header(&img, &committed, name);
    let rust = compile_to_bytecode(&committed);
    let stage4_cache = ImageCache::default();
    let rust_cache = ImageCache::default();
    stage4_cache.insert(SubgraphHash(committed.hash), img.clone());
    rust_cache.insert(SubgraphHash(committed.hash), rust.clone());
    for (i, args) in cases.iter().enumerate() {
        run_pair(
            &img,
            &rust,
            args.clone(),
            &stage4_cache,
            &rust_cache,
            &seed,
            &format!("{name} case {i}"),
        );
    }
}

#[test]
fn instruction_coverage() {
    let mut kv = RecordingHost::default();
    kv.kv.insert("n".into(), 4);
    kv.secrets.insert("tok".into(), "secret".into());
    check_program(
        "legacy",
        r#"(program [kv secret clock http io] ((%kv (cap kv)) (%sec (cap secret)) (%clk (cap clock)) (%http (cap http)) (%out (cap stdout)) (%err (cap stderr)) (%in (cap stdin)) (%mono (cap mono))) -> ((cap kv) (cap secret) (cap clock) (cap http) (cap stdout) (cap stderr) (cap stdin) (cap mono) i64 bool i64 i64 bool i64 bytes i64)
  (%key (const str "n"))
  ((%kv1 %got) (bedrock kv_get %kv %key))
  (%seven (const i64 7))
  (%kv2 (bedrock kv_put %kv1 %key %seven))
  ((%kv3 %hit %look) (bedrock kv_lookup %kv2 %key))
  (%name (const str "tok"))
  ((%sec1 %secret) (bedrock secret_get %sec %name))
  (%provided (const bytes #x"736563726574"))
  (%expect (const bytes #x"736563726574"))
  ((%sec2 %eq) (bedrock secret_eq %sec1 %expect %provided))
  ((%clk1 %now) (bedrock clock_now_ms %clk))
  (%status (const i64 200))
  (%body (const str "ok"))
  (%http1 (bedrock http_respond %http %status %body))
  ((%mono1 %ns) (bedrock mono_now_ns %mono))
  (%zero (const i64 0))
  (%mono2 (bedrock sleep_ms %mono1 %zero))
  (%payload (const bytes #x"6869"))
  ((%out1 %wok %wn) (bedrock stream_write %out %payload))
  ((%err1 %eok %en) (bedrock stderr_write %err %payload))
  (%max (const i64 4))
  ((%in1 %rok %data %rerr) (bedrock stream_read %in %max))
  (results %kv3 %sec2 %clk1 %http1 %out1 %err1 %in1 %mono2 %got %hit %look %now %eq %ns %data %rerr))"#,
        &[vec![
            HostArg::Cap(ResourceId::Kv),
            HostArg::Cap(ResourceId::Secret),
            HostArg::Cap(ResourceId::Clock),
            HostArg::Cap(ResourceId::Http),
            HostArg::Cap(ResourceId::Stdout),
            HostArg::Cap(ResourceId::Stderr),
            HostArg::Cap(ResourceId::Stdin),
            HostArg::Cap(ResourceId::Mono),
        ]],
        kv,
    );

    let mut env = RecordingHost::default();
    env.env.insert(b"HOME".to_vec(), b"/tmp".to_vec());
    check_program(
        "trace_emit",
        r#"(program [io] ((%log (cap log))) -> ((cap log))
  (%code (const i64 1))
  (%msg (const bytes #x"61"))
  (%log1 (bedrock trace_emit %log %code %msg))
  (results %log1))"#,
        &[vec![HostArg::Cap(ResourceId::Log)]],
        RecordingHost::default(),
    );
    check_program(
        "stream_close",
        r#"(program [io] ((%out (cap stdout))) -> ((sum () ((cap stdout) i64)))
  (%closed (bedrock stream_close %out))
  (results %closed))"#,
        &[vec![HostArg::Cap(ResourceId::Stdout)]],
        RecordingHost::default(),
    );
    check_program(
        "sha256",
        r#"(program [crypto] ((%plain bytes)) -> (bytes)
  (%dig (bedrock sha256 %plain))
  (results %dig))"#,
        &[vec![HostArg::Bytes(b"abc".to_vec())]],
        RecordingHost::default(),
    );
    check_program(
        "env_get",
        r#"(program [env] ((%env (cap env))) -> ((cap env) bool bytes)
  (%key (const bytes #x"484f4d45"))
  ((%env1 %hit %val) (bedrock env_get %env %key))
  (results %env1 %hit %val))"#,
        &[vec![HostArg::Cap(ResourceId::Env)]],
        env,
    );
    check_program(
        "rx_dup",
        r#"(program [sched] ((%rx (cap rx))) -> ((cap rx) (sum ((cap rx)) (i64)))
  ((%rx1 %dup) (bedrock rx_dup %rx))
  (results %rx1 %dup))"#,
        &[vec![HostArg::Cap(ResourceId::Rx)]],
        RecordingHost::default(),
    );
    check_program(
        "stream_close_2",
        r#"(program [io] ((%out (cap stdout))) -> (bool i64)
  ((%ok %err) (bedrock stream_close/2 %out))
  (results %ok %err))"#,
        &[vec![HostArg::Cap(ResourceId::Stdout)]],
        RecordingHost::default(),
    );
    check_program(
        "gzip_and_inflate",
        r#"(program [] ((%raw bytes)) -> (bool bytes i64 bool bytes i64 bool bytes i64)
  (%lim (const i64 4096))
  ((%gok %gz %ge) (bedrock gzip_compress %raw %lim))
  ((%dok %plain %de) (bedrock gzip_decompress %gz %lim))
  ((%iok %infl %ie) (bedrock inflate_raw %plain %lim))
  (results %gok %gz %ge %dok %plain %de %iok %infl %ie))"#,
        &[vec![HostArg::Bytes(b"abc".to_vec())]],
        RecordingHost::default(),
    );

    check_program(
        "periph",
        r#"(program [hw] ((%p (cap pin:7))) -> ((cap pin:7) bool)
  (%lvl (const bool true))
  (%p1 (periph gpio_set 7 %p %lvl))
  ((%p2 %got) (periph gpio_get 7 %p1))
  (results %p2 %got))"#,
        &[vec![HostArg::Cap(ResourceId::from_name("pin:7").unwrap())]],
        RecordingHost::default(),
    );

    check_program(
        "theta_swap",
        r#"(program [] ((%a i64) (%b i64)) -> (i64 i64)
  (%yes (const bool true))
  ((%x %y %done)
    (theta ((%p i64 %a) (%q i64 %b) (%cont bool %yes))
      (%no (const bool false))
      (results %no %q %p %no)))
  (results %x %y))"#,
        &[vec![HostArg::I64(3), HostArg::I64(9)]],
        RecordingHost::default(),
    );

    check_program(
        "theta_cont_alias",
        r#"(program [] ((%flag bool) (%n i64)) -> (bool i64)
  ((%c %m)
    (theta ((%cont bool %flag) (%i i64 %n))
      (%one (const i64 1))
      (%next (prim sub %i %one))
      (%again (prim lt %one %i))
      (results %again %again %next)))
  (results %c %m))"#,
        &[vec![HostArg::Bool(true), HostArg::I64(3)]],
        RecordingHost::default(),
    );

    check_program(
        "nested_sum",
        r#"(program [] ((%v i64)) -> (i64)
  (%inner (inject (sum (i64) ()) 0 %v))
  (%outer (inject (sum ((sum (i64) ())) (i64)) 0 %inner))
  (%r
    (match %outer
      (arm 0 (%s)
        (%x
          (match %s
            (arm 0 (%n) (results %n))
            (arm 1 ()
              (%z (const i64 0))
              (results %z))))
        (results %x))
      (arm 1 (%y) (results %y))))
  (results %r))"#,
        &[vec![HostArg::I64(11)]],
        RecordingHost::default(),
    );

    check_program(
        "nested_par",
        r#"(program [] ((%n i64)) -> (i64 i64 i64)
  (%one (const i64 1))
  ((%a %b %c)
    (par
      (branch
        ((%x %y)
          (par
            (branch
              (%s (prim add %n %one))
              (results %s))
            (branch
              (%d (prim mul %n %n))
              (results %d))))
        (results %x %y))
      (branch
        (%e (prim sub %n %one))
        (results %e))))
  (results %a %b %c))"#,
        &[vec![HostArg::I64(6)]],
        RecordingHost::default(),
    );

    let callee = commit_src(
        r#"(program [sched] ((%s (cap sched)) (%tx (cap (tx_t i64))) (%n i64)) -> ((cap sched) (sum () ((cap (tx_t i64)) i64)))
  ((%tx1 %ok %err) (typed chan_send_t i64 %tx %n))
  (%closed (typed tx_close_t i64 %tx1))
  (results %s %closed))"#,
        None,
    );
    let hash = callee
        .hash
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let spawn_src = format!(
        r#"(program [sched] ((%s (cap sched))) -> ((cap sched) (sum () ((cap (tx_t i64)) i64 i64)) bool i64 (sum () ((cap (rx_t i64)) i64)))
  ((%s1 %ch) (typed chan_new_t i64 %s))
  ((%s3 %sp %ok %v %rc)
    (match %ch
      (arm 0 (%tx %rx)
        (%n (const i64 42))
        ((%s2 %sp0) (spawn #{hash} [sched] ((cap (tx_t i64)) i64) %s1 %tx %n))
        ((%sp1 %rx1) (seq %sp0 %rx))
        ((%rx2 %rok %val %rerr) (typed chan_recv_t i64 %rx1))
        (%rc0 (typed rx_close_t i64 %rx2))
        (results %s2 %sp1 %rok %val %rc0))
      (arm 1 (%e)
        (%sp0 (inject (sum () ((cap (tx_t i64)) i64 i64)) 0))
        (%f (const bool false))
        (%z (const i64 0))
        (%rc0 (inject (sum () ((cap (rx_t i64)) i64)) 0))
        (results %s1 %sp0 %f %z %rc0))))
  (results %s3 %sp %ok %v %rc))"#
    );
    let parent = commit_src(&spawn_src, None);
    let table = contracts();
    let callee_img = decode_emit(&callee.canonical_bytes, &table, "spawn_callee");
    let parent_img = decode_emit(&parent.canonical_bytes, &table, "spawn_parent");
    assert_header(&callee_img, &callee, "spawn_callee");
    assert_header(&parent_img, &parent, "spawn_parent");
    let rust_callee = compile_to_bytecode(&callee);
    let rust_parent = compile_to_bytecode(&parent);
    let stage4_cache = ImageCache::default();
    let rust_cache = ImageCache::default();
    stage4_cache.insert(SubgraphHash(callee.hash), callee_img);
    rust_cache.insert(SubgraphHash(callee.hash), rust_callee);
    stage4_cache.insert(SubgraphHash(parent.hash), parent_img.clone());
    rust_cache.insert(SubgraphHash(parent.hash), rust_parent.clone());
    run_pair(
        &parent_img,
        &rust_parent,
        vec![HostArg::Cap(ResourceId::Sched)],
        &stage4_cache,
        &rust_cache,
        &RecordingHost::default(),
        "spawn",
    );

    check_program(
        "chan_linear",
        r#"(program [sched] ((%s (cap sched)) (%m (cap tx))) -> ((cap sched) (sum () ((cap (tx_t (cap tx))) i64)) (sum () ((cap tx) i64)) (sum () ((cap (rx_t (cap tx))) i64)) (sum () ((cap tx) i64)))
  ((%s1 %outer) (typed chan_new_t (cap tx) %s))
  ((%s2 %tc %sent %rc %drop)
    (match %outer
      (arm 0 (%tx %rx)
        ((%tx1 %sent) (typed chan_send_t (cap tx) %tx %m))
        (%tc (typed tx_close_t (cap tx) %tx1))
        (%rc (typed rx_close_t (cap tx) %rx))
        (%drop (inject (sum () ((cap tx) i64)) 0))
        (results %s1 %tc %sent %rc %drop))
      (arm 1 (%e)
        (%tc (inject (sum () ((cap (tx_t (cap tx))) i64)) 0))
        (%sent (inject (sum () ((cap tx) i64)) 0))
        (%rc (inject (sum () ((cap (rx_t (cap tx))) i64)) 0))
        (%drop (bedrock tx_close %m))
        (results %s1 %tc %sent %rc %drop))))
  (results %s2 %tc %sent %rc %drop))"#,
        &[vec![
            HostArg::Cap(ResourceId::Sched),
            HostArg::Cap(ResourceId::Tx),
        ]],
        RecordingHost::default(),
    );

    check_program(
        "chan_event",
        r#"(program [sched clock] ((%s (cap sched)) (%mono (cap mono))) -> ((cap sched) (cap mono) (sum () ((cap (tx_t (sum () (i64)))) i64)) (sum () ((cap (rx_t (sum () (i64)))) i64)))
  ((%s1 %ch) (typed chan_new_t (sum () (i64)) %s))
  ((%s2 %mono1 %hand %rc)
    (match %ch
      (arm 0 (%tx %rx)
        (%ms (const i64 0))
        ((%mono1 %hand) (typed chan_send_after_t (sum () (i64)) 0 %mono %ms %tx))
        (%rc (typed rx_close_t (sum () (i64)) %rx))
        (results %s1 %mono1 %hand %rc))
      (arm 1 (%e)
        (%hand (inject (sum () ((cap (tx_t (sum () (i64)))) i64)) 0))
        (%rc (inject (sum () ((cap (rx_t (sum () (i64)))) i64)) 0))
        (results %s1 %mono %hand %rc))))
  (results %s2 %mono1 %hand %rc))"#,
        &[vec![
            HostArg::Cap(ResourceId::Sched),
            HostArg::Cap(ResourceId::Mono),
        ]],
        RecordingHost::default(),
    );
}

#[test]
fn invalid_blobs_match_stage1() {
    let table = contracts();
    let mut bad_tag = canonical_of("write_hi");
    bad_tag[0] ^= 1;
    let mut truncated = canonical_of("write_hi");
    truncated.pop();
    let mut trailing = canonical_of("write_hi");
    trailing.push(0);
    for (label, blob) in [
        ("tag", bad_tag),
        ("truncated", truncated),
        ("trailing", trailing),
    ] {
        let named = load_named();
        let cache = local_cache();
        let verify = compiled_images()
            .get(&named.by_name["s1_verify"].hash)
            .unwrap();
        let mut host = RecordingHost::default();
        let verified = vm_exec_with_options(
            verify,
            vec![HostArg::Bytes(blob.clone()), HostArg::Bytes(table.clone())],
            &mut host,
            &PanicResolver,
            ExecLimits::fuel_only(FUEL),
            false,
            Some(&cache),
        )
        .unwrap();
        let err = match &verified[..] {
            [HostResult::Bool(false), HostResult::I64(code), _, _] => *code,
            other => panic!("{label} verify {other:?}"),
        };
        let (ok, code, bytes) = emit_birc(&blob, &table);
        assert!(!ok, "{label}");
        assert_eq!(code, err, "{label}");
        assert!(bytes.is_empty(), "{label}");
    }
}

#[test]
fn self_emit_stage_cells_and_verify() {
    let named = load_named();
    let table = contracts();
    let mut names: Vec<String> = BLAKE3_SUBGRAPH_NAMES
        .iter()
        .map(|s| s.to_string())
        .collect();
    names.extend(STAGE1_ORDER.iter().map(|s| s.to_string()));
    names.extend(STAGE2_ORDER.iter().map(|s| s.to_string()));
    names.extend(STAGE3_ORDER.iter().map(|s| s.to_string()));
    names.extend(stage4_names());
    let next = std::sync::atomic::AtomicUsize::new(0);
    let out = std::sync::Mutex::new(Vec::new());
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8)
        .min(names.len());
    std::thread::scope(|scope| {
        for _ in 0..workers {
            let names = &names;
            let table = &table;
            let next = &next;
            let out = &out;
            scope.spawn(move || {
                let named = load_named();
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if i >= names.len() {
                        break;
                    }
                    let name = names[i].clone();
                    let committed = named.by_name[&name].clone();
                    let img = decode_emit(&committed.canonical_bytes, table, &name);
                    assert_header(&img, &committed, &name);
                    out.lock().unwrap().push((name, img, committed));
                }
            });
        }
    });
    let emitted = out.into_inner().unwrap();
    assert_eq!(emitted.len(), names.len());

    let cache = ImageCache::default();
    for (name, img, committed) in &emitted {
        if BLAKE3_SUBGRAPH_NAMES.contains(&name.as_str()) || STAGE1_ORDER.contains(&name.as_str()) {
            cache.insert(SubgraphHash(committed.hash), img.clone());
        }
    }
    let verify = cache
        .get(SubgraphHash(named.by_name["s1_verify"].hash))
        .unwrap();
    for row in ["write_hi", "par_pure"] {
        let blob = canonical_of(row);
        let committed = decode_and_verify_canonical(HASH_FORMAT_VERSION, &blob).unwrap();
        let mut host = RecordingHost::default();
        let out = vm_exec_with_options(
            &verify,
            vec![HostArg::Bytes(blob), HostArg::Bytes(table.clone())],
            &mut host,
            &PanicResolver,
            ExecLimits::fuel_only(FUEL),
            false,
            Some(&cache),
        )
        .unwrap();
        assert_eq!(
            out,
            vec![
                HostResult::Bool(true),
                HostResult::I64(0),
                HostResult::I64(committed.program.declared_effects.0 as i64),
                HostResult::Bytes(committed.hash.to_vec()),
            ],
            "{row}"
        );
    }
}
