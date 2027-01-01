use binaric::blake3_ref::{blake3_hash_digest, blake3_ref_graph, BLAKE3_SUBGRAPH_NAMES};
use binaric::bytecode::{compile_to_bytecode, vm_exec_with_fastpath, BytecodeImage};
use binaric::fastpath::lookup_fastpath;
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::interp::{
    exec_with_resolver, HostArg, HostResult, InterpError, RecordingHost, SubgraphResolver,
};
use binaric::ir::{Lit, NodeKind, SubgraphHash};
use binaric::llvm::{
    compile_to_native_with_options, emit_c_runtime_shim, emit_llvm_module_with_options,
    LlvmEmitOptions,
};
use binaric::sexpr::parse_program;
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EmbedHostArg, HostResult as EmbedHostResult,
    SliceResolver, VmScratch, XipImage, EFFECT_PURE,
};
use std::collections::HashMap;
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
            std::env::temp_dir().join(format!("binaric_p9_{name}_{}_{id}", std::process::id()));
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

#[derive(Default)]
struct PureEmbedHost;

impl EmbedHost for PureEmbedHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
}

struct MapResolver(HashMap<SubgraphHash, CommittedProgram>);

impl SubgraphResolver for MapResolver {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
        self.0.get(&hash).cloned().ok_or_else(|| {
            InterpError::RuntimeError(format!("missing subgraph #{}", hash.to_hex()))
        })
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn decode_hex_lit(raw: &str) -> Vec<u8> {
    let hex = raw
        .trim()
        .strip_prefix("#x\"")
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or_else(|| panic!("expected #x\"...\" literal, got {raw:?}"));
    assert!(hex.len().is_multiple_of(2));
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

fn run_elf_bytes(elf_path: &PathBuf, input: &[u8]) -> Vec<u8> {
    let cli_arg = format!("#x\"{}\"", encode_hex(input));
    let out = Command::new(elf_path)
        .arg(&cli_arg)
        .output()
        .expect("execute native ELF");
    assert!(
        out.status.success(),
        "native ELF failed on len={}: {}",
        input.len(),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout.lines().next().expect("ELF stdout line");
    decode_hex_lit(line)
}

#[test]
fn v06d_blake3_ref_4way_and_fastpath_vectors() {
    let tmp = TempDir::new("vectors");
    let g = blake3_ref_graph();
    assert_eq!(g.closure.len(), 10);

    // 1. Validate XIP limits (<= 256 instrs & EFFECT_PURE) for all 10 subgraphs
    let mut exec_blobs: Vec<Vec<u8>> = Vec::with_capacity(g.closure.len());
    let mut non_root_blobs: Vec<Vec<u8>> = Vec::with_capacity(9);
    for name in BLAKE3_SUBGRAPH_NAMES {
        let h = g.named[name];
        let image = compile_to_bytecode(&g.closure[&h]);
        assert!(
            image.code.len() <= 256,
            "{name} exceeded MAX_INSTRS=256: {}",
            image.code.len()
        );
        let exec_bytes = image.to_exec_bytes();
        assert_eq!(BytecodeImage::from_bytes(&image.to_bytes()).unwrap(), image);
        let xip = XipImage::validate(&exec_bytes, EFFECT_PURE)
            .unwrap_or_else(|e| panic!("XipImage::validate failed on {name}: {e}"));
        assert_eq!(xip.core_hash, h.0);
        if h != g.root_hash {
            non_root_blobs.push(exec_bytes.clone());
        }
        exec_blobs.push(exec_bytes);
    }

    let root_image = compile_to_bytecode(&g.root);
    let root_xip =
        XipImage::validate(&exec_blobs[BLAKE3_SUBGRAPH_NAMES.len() - 1], EFFECT_PURE).unwrap();
    let helper_xips: Vec<XipImage<'_>> = non_root_blobs
        .iter()
        .map(|b| XipImage::validate(b, EFFECT_PURE).unwrap())
        .collect();
    let embed_resolver = SliceResolver(&helper_xips);

    // 2. Emit LLVM IR with and without fastpath & check C99 shim under -Werror
    let mod_fast = emit_llvm_module_with_options(
        &g.root,
        g,
        LlvmEmitOptions {
            enable_fastpath: true,
            ..Default::default()
        },
    )
    .unwrap();
    let mod_pure = emit_llvm_module_with_options(
        &g.root,
        g,
        LlvmEmitOptions {
            enable_fastpath: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        mod_fast.ir_text.contains("@binaric_fastpath_blake3_hash"),
        "expected fastpath LLVM IR to call @binaric_fastpath_blake3_hash"
    );
    assert!(
        !mod_pure.ir_text.contains("@binaric_fastpath_blake3_hash"),
        "expected pure LLVM IR to omit @binaric_fastpath_blake3_hash"
    );
    assert_eq!(mod_fast.functions.len(), 1);
    assert_eq!(mod_pure.functions.len(), 10);

    let c_path = tmp.path.join("shim.c");
    let obj_path = tmp.path.join("shim.o");
    std::fs::write(&c_path, emit_c_runtime_shim(&g.root)).unwrap();
    let clang_c = Command::new("clang")
        .args(["-c", "-O2", "-std=c99", "-Wall", "-Wextra", "-Werror"])
        .arg(&c_path)
        .arg("-o")
        .arg(&obj_path)
        .output()
        .expect("run clang -c");
    assert!(
        clang_c.status.success(),
        "clang -std=c99 -Wall -Wextra -Werror failed: {}",
        String::from_utf8_lossy(&clang_c.stderr)
    );

    let elf_fast = tmp.path.join("b3_fast");
    let elf_pure = tmp.path.join("b3_pure");
    compile_to_native_with_options(
        &g.root,
        g,
        &elf_fast,
        LlvmEmitOptions {
            enable_fastpath: true,
            ..Default::default()
        },
    )
    .unwrap();
    compile_to_native_with_options(
        &g.root,
        g,
        &elf_pure,
        LlvmEmitOptions {
            enable_fastpath: false,
            ..Default::default()
        },
    )
    .unwrap();

    // 3. Test vectors across 6 execution engines + blake3 oracle
    let mut vectors: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"a".to_vec(),
        b"abc".to_vec(),
        b"hello".to_vec(),
    ];
    for len in [
        63usize, 64, 65, 127, 128, 1023, 1024, 1025, 2048, 2049, 4096, 4097,
    ] {
        vectors.push((0..len).map(|i| (i % 251) as u8).collect());
    }

    let mut scratch: VmScratch<512, 32768> = VmScratch::new();
    for input in &vectors {
        let len = input.len();
        let expected = blake3::hash(input).as_bytes().to_vec();

        // Pure RVSDG Interpreter
        let mut h_interp = RecordingHost::default();
        let r_interp = exec_with_resolver(
            &g.root,
            vec![HostArg::Bytes(input.clone())],
            &mut h_interp,
            g,
            500_000,
        )
        .unwrap_or_else(|e| panic!("interp len={len}: {e}"));
        assert_eq!(r_interp, vec![HostResult::Bytes(expected.clone())]);

        // std BIRC (pure)
        let mut h_birc_pure = RecordingHost::default();
        let r_birc_pure = vm_exec_with_fastpath(
            &root_image,
            vec![HostArg::Bytes(input.clone())],
            &mut h_birc_pure,
            g,
            500_000,
            false,
        )
        .unwrap_or_else(|e| panic!("BIRC pure len={len}: {e}"));
        assert_eq!(r_birc_pure, vec![HostResult::Bytes(expected.clone())]);

        // std BIRC (fastpath)
        let mut h_birc_fast = RecordingHost::default();
        let r_birc_fast = vm_exec_with_fastpath(
            &root_image,
            vec![HostArg::Bytes(input.clone())],
            &mut h_birc_fast,
            g,
            100,
            true,
        )
        .unwrap_or_else(|e| panic!("BIRC fast len={len}: {e}"));
        assert_eq!(r_birc_fast, vec![HostResult::Bytes(expected.clone())]);

        // LLVM native ELF (pure)
        let r_elf_pure = run_elf_bytes(&elf_pure, input);
        assert_eq!(r_elf_pure, expected, "LLVM ELF pure mismatch at len={len}");

        // LLVM native ELF (fastpath)
        let r_elf_fast = run_elf_bytes(&elf_fast, input);
        assert_eq!(r_elf_fast, expected, "LLVM ELF fast mismatch at len={len}");

        // #![no_std] binaric-embed XIP VM
        let mut h_embed = PureEmbedHost;
        let r_embed = embed_vm_exec(
            &root_xip,
            &[EmbedHostArg::Bytes(input.as_slice())],
            &mut h_embed,
            &embed_resolver,
            &mut scratch,
            500_000,
        )
        .unwrap_or_else(|e| panic!("embed XIP len={len}: {e}"));
        assert_eq!(
            r_embed.as_slice(),
            &[EmbedHostResult::Bytes(expected.as_slice())],
            "embed XIP mismatch at len={len}"
        );
    }
}

#[test]
fn v06d_fastpath_caller_and_single_node_edit_fallback() {
    let tmp = TempDir::new("caller_edit");
    let g = blake3_ref_graph();
    let b3_hex = blake3_hash_digest().to_hex();

    // 1. Caller graph: double_blake3(x) = blake3_hash(blake3_hash(x))
    let caller_src = format!(
        r#"(program [] ((%x bytes)) -> (bytes)
  (%h1 (call #{b3_hex} [] (bytes) -> (bytes) %x))
  (%h2 (call #{b3_hex} [] (bytes) -> (bytes) %h1))
  (results %h2))"#
    );
    let caller_committed = canonicalize_and_hash(&parse_program(&caller_src).unwrap()).unwrap();
    let caller_image = compile_to_bytecode(&caller_committed);

    let mod_caller_fast = emit_llvm_module_with_options(
        &caller_committed,
        g,
        LlvmEmitOptions {
            enable_fastpath: true,
            ..Default::default()
        },
    )
    .unwrap();
    let mod_caller_pure = emit_llvm_module_with_options(
        &caller_committed,
        g,
        LlvmEmitOptions {
            enable_fastpath: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(mod_caller_fast
        .ir_text
        .contains("@binaric_fastpath_blake3_hash"));
    assert!(!mod_caller_pure
        .ir_text
        .contains("@binaric_fastpath_blake3_hash"));
    // Fast-path skips pulling blake3's internal helpers into LLVM IR
    assert_eq!(mod_caller_fast.functions.len(), 2);
    assert_eq!(mod_caller_pure.functions.len(), 11);

    let elf_caller_fast = tmp.path.join("double_fast");
    let elf_caller_pure = tmp.path.join("double_pure");
    compile_to_native_with_options(
        &caller_committed,
        g,
        &elf_caller_fast,
        LlvmEmitOptions {
            enable_fastpath: true,
            ..Default::default()
        },
    )
    .unwrap();
    compile_to_native_with_options(
        &caller_committed,
        g,
        &elf_caller_pure,
        LlvmEmitOptions {
            enable_fastpath: false,
            ..Default::default()
        },
    )
    .unwrap();

    let payload: Vec<u8> = (0..1200).map(|i| (i % 251) as u8).collect();
    let once = blake3::hash(&payload);
    let twice = blake3::hash(once.as_bytes()).as_bytes().to_vec();

    let mut h_int = RecordingHost::default();
    let r_int = exec_with_resolver(
        &caller_committed,
        vec![HostArg::Bytes(payload.clone())],
        &mut h_int,
        g,
        500_000,
    )
    .unwrap();
    assert_eq!(r_int, vec![HostResult::Bytes(twice.clone())]);

    // Pure BIRC exhausts tiny fuel=50, while fastpath BIRC completes in 2 fastpath calls
    let mut h_pure_small = RecordingHost::default();
    assert!(vm_exec_with_fastpath(
        &caller_image,
        vec![HostArg::Bytes(payload.clone())],
        &mut h_pure_small,
        g,
        50,
        false
    )
    .is_err());

    let mut h_pure = RecordingHost::default();
    let r_pure = vm_exec_with_fastpath(
        &caller_image,
        vec![HostArg::Bytes(payload.clone())],
        &mut h_pure,
        g,
        500_000,
        false,
    )
    .unwrap();
    let mut h_fast = RecordingHost::default();
    let r_fast = vm_exec_with_fastpath(
        &caller_image,
        vec![HostArg::Bytes(payload.clone())],
        &mut h_fast,
        g,
        50,
        true,
    )
    .unwrap();
    assert_eq!(r_pure, vec![HostResult::Bytes(twice.clone())]);
    assert_eq!(r_fast, vec![HostResult::Bytes(twice.clone())]);
    assert_eq!(run_elf_bytes(&elf_caller_fast, &payload), twice);
    assert_eq!(run_elf_bytes(&elf_caller_pure, &payload), twice);

    // 2. Single-node mutation to blake3_hash misses fast-path table & falls back faithfully
    let mut mut_prog = g.root.program.clone();
    let gamma_false_reg = mut_prog
        .nodes
        .values()
        .find_map(|n| match &n.kind {
            NodeKind::Gamma { branches, .. } => Some(branches[0]),
            _ => None,
        })
        .expect("root Gamma node");
    let c0_nid = mut_prog.regions[&gamma_false_reg]
        .nodes
        .iter()
        .copied()
        .find(|nid| matches!(mut_prog.nodes[nid].kind, NodeKind::Const(Lit::I64(0))))
        .expect("single-chunk counter=0 constant");
    mut_prog.nodes.get_mut(&c0_nid).unwrap().kind = NodeKind::Const(Lit::I64(1));

    let mut_committed = canonicalize_and_hash(&mut_prog).unwrap();
    let mut_hash = SubgraphHash(mut_committed.hash);
    assert_ne!(mut_hash, blake3_hash_digest());
    assert!(lookup_fastpath(mut_hash).is_none());

    // Even a caller targeting the mutated hash fails to hit the table and computes the new semantics
    let mut closure_with_mut: HashMap<SubgraphHash, CommittedProgram> =
        g.closure.iter().map(|(&k, v)| (k, v.clone())).collect();
    closure_with_mut.insert(mut_hash, mut_committed.clone());
    let mut_resolver = MapResolver(closure_with_mut);

    let mut_mod = emit_llvm_module_with_options(
        &mut_committed,
        &mut_resolver,
        LlvmEmitOptions {
            enable_fastpath: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!mut_mod.ir_text.contains("@binaric_fastpath_blake3_hash"));

    let mut_elf = tmp.path.join("mut_blake3");
    compile_to_native_with_options(
        &mut_committed,
        &mut_resolver,
        &mut_elf,
        LlvmEmitOptions {
            enable_fastpath: true,
            ..Default::default()
        },
    )
    .unwrap();

    let mut h_mut_int = RecordingHost::default();
    let r_mut_int = exec_with_resolver(
        &mut_committed,
        vec![HostArg::Bytes(b"hello".to_vec())],
        &mut h_mut_int,
        &mut_resolver,
        100_000,
    )
    .unwrap();
    let mut h_mut_birc = RecordingHost::default();
    let mut_img = compile_to_bytecode(&mut_committed);
    let r_mut_birc = vm_exec_with_fastpath(
        &mut_img,
        vec![HostArg::Bytes(b"hello".to_vec())],
        &mut h_mut_birc,
        &mut_resolver,
        100_000,
        true,
    )
    .unwrap();
    let r_mut_elf = run_elf_bytes(&mut_elf, b"hello");

    let real_hello = blake3::hash(b"hello").as_bytes().to_vec();
    assert_eq!(r_mut_int, r_mut_birc);
    assert_eq!(r_mut_int, vec![HostResult::Bytes(r_mut_elf)]);
    assert_ne!(r_mut_int, vec![HostResult::Bytes(real_hello)]);
}

#[test]
fn v06d_cli_bnr_compile_emit_bytecode_and_fastpaths() {
    let tmp = TempDir::new("cli");
    let bin = env!("CARGO_BIN_EXE_binaric");
    let store_dir = tmp.path.join("store");
    let bnr_path = tmp.path.join("blake3.bnr");

    // 1. `binaric fastpaths`
    let fp_out = Command::new(bin).arg("fastpaths").output().unwrap();
    assert!(fp_out.status.success());
    let fp_json: serde_json::Value = serde_json::from_slice(&fp_out.stdout).unwrap();
    let fp_arr = fp_json.as_array().unwrap();
    assert!(fp_arr
        .iter()
        .any(|e| { e["name"] == "blake3_hash" && e["hash"] == blake3_hash_digest().to_hex() }));

    // 2. `store init-blake3` -> `store export blake3_hash` -> `bundle verify`
    let init_out = Command::new(bin)
        .args([
            "store",
            "init-blake3",
            "--store",
            store_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "store init-blake3 failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_json: serde_json::Value = serde_json::from_slice(&init_out.stdout).unwrap();
    assert_eq!(
        init_json["root_hash"].as_str().unwrap(),
        blake3_hash_digest().to_hex()
    );

    let exp_out = Command::new(bin)
        .args([
            "store",
            "export",
            "blake3_hash",
            "-o",
            bnr_path.to_str().unwrap(),
            "--store",
            store_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(exp_out.status.success());

    let ver_out = Command::new(bin)
        .args(["bundle", "verify", bnr_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(ver_out.status.success());

    // 3. `run blake3.bnr` vs `run blake3.bnr --no-fastpath`
    let hello_digest = blake3::hash(b"hello").as_bytes().to_vec();
    let expected_lit = format!("#x\"{}\"", encode_hex(&hello_digest));
    for extra in [&[][..], &["--no-fastpath"][..]] {
        let mut cmd = Command::new(bin);
        cmd.arg("run").arg(&bnr_path);
        cmd.args(extra);
        cmd.arg("hello");
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "run {:?} failed: {}",
            extra,
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), expected_lit);
    }

    // 4. `emit-ll blake3.bnr` vs `--no-fastpath`
    let ir_fast = Command::new(bin)
        .args(["emit-ll", bnr_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(ir_fast.status.success());
    assert!(String::from_utf8_lossy(&ir_fast.stdout).contains("@binaric_fastpath_blake3_hash"));

    let ir_pure = Command::new(bin)
        .args(["emit-ll", bnr_path.to_str().unwrap(), "--no-fastpath"])
        .output()
        .unwrap();
    assert!(ir_pure.status.success());
    assert!(!String::from_utf8_lossy(&ir_pure.stdout).contains("@binaric_fastpath_blake3_hash"));

    // 5. `compile blake3.bnr` with & without `--no-fastpath` + run ELFs
    let b3_fast = tmp.path.join("b3_fast");
    let b3_pure = tmp.path.join("b3_pure");
    assert!(Command::new(bin)
        .args([
            "compile",
            bnr_path.to_str().unwrap(),
            "-o",
            b3_fast.to_str().unwrap()
        ])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new(bin)
        .args([
            "compile",
            bnr_path.to_str().unwrap(),
            "-o",
            b3_pure.to_str().unwrap(),
            "--no-fastpath",
        ])
        .output()
        .unwrap()
        .status
        .success());

    let p1025: Vec<u8> = (0..1025).map(|i| (i % 251) as u8).collect();
    for elf in [&b3_fast, &b3_pure] {
        assert_eq!(run_elf_bytes(elf, b""), blake3::hash(b"").as_bytes());
        assert_eq!(
            run_elf_bytes(elf, b"hello"),
            blake3::hash(b"hello").as_bytes()
        );
        assert_eq!(run_elf_bytes(elf, &p1025), blake3::hash(&p1025).as_bytes());
    }

    // 6. `bytecode blake3.bnr --run hello` (with and without fastpath)
    for extra in [&[][..], &["--no-fastpath"][..]] {
        let mut cmd = Command::new(bin);
        cmd.arg("bytecode").arg(&bnr_path);
        cmd.args(extra);
        cmd.args(["--run", "hello"]);
        let bc_out = cmd.output().unwrap();
        assert!(
            bc_out.status.success(),
            "bytecode {:?} --run failed: {}",
            extra,
            String::from_utf8_lossy(&bc_out.stderr)
        );
        let bc_json: serde_json::Value = serde_json::from_slice(&bc_out.stdout).unwrap();
        assert_eq!(
            bc_json["results"][0].as_str().unwrap(),
            format!("Bytes({expected_lit})")
        );
    }

    // 7. Compile existing sample bundles (`hello_loop.bnr` and multi-root `cloud_api.bnr --root`)
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let hello_bnr = manifest_dir.join("tools/samples/hello_loop.bnr");
    let cloud_bnr = manifest_dir.join("tools/samples/cloud_api.bnr");
    let hello_elf = tmp.path.join("hello_loop");
    let fmt_elf = tmp.path.join("fmt_hit");

    assert!(Command::new(bin)
        .args([
            "compile",
            hello_bnr.to_str().unwrap(),
            "-o",
            hello_elf.to_str().unwrap()
        ])
        .output()
        .unwrap()
        .status
        .success());
    let hello_run = Command::new(&hello_elf).arg("3").output().unwrap();
    assert!(hello_run.status.success());
    assert_eq!(
        String::from_utf8_lossy(&hello_run.stdout),
        "hello\nworld\nhello\n"
    );

    assert!(Command::new(bin)
        .args([
            "compile",
            cloud_bnr.to_str().unwrap(),
            "--root",
            "format_hit_json",
            "-o",
            fmt_elf.to_str().unwrap(),
        ])
        .output()
        .unwrap()
        .status
        .success());
    let fmt_run = Command::new(&fmt_elf)
        .args(["hits", "7", "1234"])
        .output()
        .unwrap();
    assert!(fmt_run.status.success());
    assert_eq!(
        String::from_utf8_lossy(&fmt_run.stdout).trim(),
        r#"{"ok":true,"key":"hits","hits":7,"ts":1234}"#
    );

    // 8. Negative flags: `--store` with `.bnr`, and missing `--root` on multi-root bundle
    let neg_store = Command::new(bin)
        .args([
            "compile",
            bnr_path.to_str().unwrap(),
            "--store",
            store_dir.to_str().unwrap(),
            "-o",
            tmp.path.join("bad1").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!neg_store.status.success());

    let neg_root = Command::new(bin)
        .args([
            "compile",
            cloud_bnr.to_str().unwrap(),
            "-o",
            tmp.path.join("bad2").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!neg_root.status.success());
}
