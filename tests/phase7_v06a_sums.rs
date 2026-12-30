use binaric::bytecode::{compile_to_bytecode, vm_exec, BytecodeImage};
use binaric::check::{check_commit, check_edit, CheckError};
use binaric::edit::{EditOp, EditOutcome, Editor};
use binaric::embed_demo::{embed_outputs_to_host, EmbedHostBridge, DEFAULT_EMBED_FUEL};
use binaric::hash::{
    canonicalize_and_hash, CommittedProgram, HASH_DOMAIN_TAG, HASH_FORMAT_VERSION,
};
use binaric::hello_loop_trace;
use binaric::interp::{
    exec_with_resolver, HostArg, HostResult, InterpError, RecordingHost, SubgraphResolver,
};
use binaric::ir::{
    DstPort, EffectMask, NodeBlueprint, NodeKind, Program, Region, RegionId, ResourceId, SrcPort,
    SubgraphHash, Type,
};
use binaric::llvm::{compile_to_native, emit_c_runtime_shim, emit_llvm_module};
use binaric::sexpr::{parse_program, print_program};
use binaric::store::{Store, StoreError};
use binaric_embed::{
    vm_exec as embed_vm_exec, HostArg as EmbedHostArg, ResourceId as EmbedResourceId,
    SliceResolver, VmScratch, XipImage, EFFECT_IO, EFFECT_PURE, FLAG_SUM_TYPES,
};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

const LEGACY_V05_HELLO_HASH: &str =
    "053c8b8aea29e395032fa96745a5ad1052aa9cf9206ec720a1d607a89c0f908c";
const V06_HELLO_HASH: &str = "a78475f00a4f3c3c60001a0310b92c5079c813d8bba8d4ec29a908d203d4671e";

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_binaric")
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("binaric_p7a_{label}_{}_{id}", std::process::id()));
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
struct MapResolver {
    map: BTreeMap<SubgraphHash, CommittedProgram>,
}

impl MapResolver {
    fn insert(&mut self, committed: &CommittedProgram) {
        self.map
            .insert(SubgraphHash(committed.hash), committed.clone());
    }
}

impl SubgraphResolver for MapResolver {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
        self.map
            .get(&hash)
            .cloned()
            .ok_or_else(|| InterpError::RuntimeError(format!("missing subgraph {}", hash.to_hex())))
    }
}

fn res_cli_name(r: ResourceId) -> String {
    r.name().into_owned()
}

fn format_bytes_hex(bytes: &[u8]) -> String {
    let mut s = String::from("#x\"");
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s.push('"');
    s
}

fn format_sum_field_like_c_shim(r: &HostResult) -> String {
    match r {
        HostResult::I64(v) => v.to_string(),
        HostResult::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        HostResult::Str(s) => format!("{s:?}"),
        HostResult::Bytes(b) => format_bytes_hex(b),
        HostResult::Cap(res) => format!("(cap {})", res_cli_name(res.clone())),
        HostResult::Sum { tag, fields, .. } => {
            if fields.is_empty() {
                format!("(sum {tag})")
            } else {
                let fs: Vec<String> = fields.iter().map(format_sum_field_like_c_shim).collect();
                format!("(sum {tag} {})", fs.join(" "))
            }
        }
    }
}

fn expected_cli_stdout_lines(stdout_lines: &[String], results: &[HostResult]) -> Vec<String> {
    let mut out = stdout_lines.to_vec();
    for r in results {
        match r {
            HostResult::I64(v) => out.push(v.to_string()),
            HostResult::Bool(b) => out.push(if *b { "true" } else { "false" }.to_string()),
            HostResult::Str(s) => out.push(s.clone()),
            HostResult::Bytes(b) => out.push(format_bytes_hex(b)),
            HostResult::Cap(_) => {}
            HostResult::Sum { .. } => out.push(format_sum_field_like_c_shim(r)),
        }
    }
    out
}

fn to_embed_arg_non_sum(arg: &HostArg) -> EmbedHostArg<'_> {
    match arg {
        HostArg::I64(v) => EmbedHostArg::I64(*v),
        HostArg::Bool(b) => EmbedHostArg::Bool(*b),
        HostArg::Str(s) => EmbedHostArg::Str(s.as_str()),
        HostArg::Bytes(b) => EmbedHostArg::Bytes(b.as_slice()),
        HostArg::Cap(r) => EmbedHostArg::Cap(match r {
            ResourceId::Stdout => EmbedResourceId::Stdout,
            ResourceId::Kv => EmbedResourceId::Kv,
            ResourceId::Secret => EmbedResourceId::Secret,
            ResourceId::Clock => EmbedResourceId::Clock,
            ResourceId::Http => EmbedResourceId::Http,
            ResourceId::Mono => EmbedResourceId::Mono,
            ResourceId::Stdin => EmbedResourceId::Stdin,
            ResourceId::Stderr => EmbedResourceId::Stderr,
            ResourceId::Log => EmbedResourceId::Log,
            ResourceId::FsRoot => EmbedResourceId::FsRoot,
            ResourceId::File => EmbedResourceId::File,
            ResourceId::Dns => EmbedResourceId::Dns,
            ResourceId::Net => EmbedResourceId::Net,
            ResourceId::NetScoped => EmbedResourceId::NetScoped,
            ResourceId::Conn => EmbedResourceId::Conn,
            ResourceId::Listener => EmbedResourceId::Listener,
            ResourceId::PublicRng => EmbedResourceId::PublicRng,
            ResourceId::KeyRng => EmbedResourceId::KeyRng,
            ResourceId::NonceCounter => EmbedResourceId::NonceCounter,
            ResourceId::Ota => EmbedResourceId::Ota,
            ResourceId::Tls => EmbedResourceId::Tls,
            ResourceId::Sched => EmbedResourceId::Sched,
            ResourceId::Tx => EmbedResourceId::Tx,
            ResourceId::Rx => EmbedResourceId::Rx,
            ResourceId::Env => EmbedResourceId::Env,
            ResourceId::Proc => EmbedResourceId::Proc,
            ResourceId::Child => EmbedResourceId::Child,
            ResourceId::Args => EmbedResourceId::Args,
            ResourceId::Exit => EmbedResourceId::Exit,
            ResourceId::KeyStore => EmbedResourceId::KeyStore,
            ResourceId::Window => EmbedResourceId::Window,
            ResourceId::Clipboard => EmbedResourceId::Clipboard,
            ResourceId::Trust => EmbedResourceId::Trust,
            ResourceId::TxOf(c) => EmbedResourceId::TxOf(binaric_embed::Carry::ALL[c.index()]),
            ResourceId::RxOf(c) => EmbedResourceId::RxOf(binaric_embed::Carry::ALL[c.index()]),
            ResourceId::Key(alg) => EmbedResourceId::Key(match alg {
                binaric::ir::KeyAlg::MlDsa87 => binaric_embed::KeyAlg::MlDsa87,
                binaric::ir::KeyAlg::Ed25519 => binaric_embed::KeyAlg::Ed25519,
                binaric::ir::KeyAlg::Aes256Gcm => binaric_embed::KeyAlg::Aes256Gcm,
                binaric::ir::KeyAlg::HmacSha256 => binaric_embed::KeyAlg::HmacSha256,
                binaric::ir::KeyAlg::HmacSha384 => binaric_embed::KeyAlg::HmacSha384,
                binaric::ir::KeyAlg::HmacSha512 => binaric_embed::KeyAlg::HmacSha512,
                binaric::ir::KeyAlg::MlKem1024 => binaric_embed::KeyAlg::MlKem1024,
                binaric::ir::KeyAlg::KdfSecret => binaric_embed::KeyAlg::KdfSecret,
                binaric::ir::KeyAlg::EcdsaP384 => binaric_embed::KeyAlg::EcdsaP384,
            }),
            ResourceId::Pin(n) => {
                EmbedResourceId::Pin(u8::try_from(*n).expect("embed pins are u8"))
            }
            ResourceId::Pwm(n) => {
                EmbedResourceId::Pwm(u8::try_from(*n).expect("embed hw instances are u8"))
            }
            ResourceId::I2c(n) => {
                EmbedResourceId::I2c(u8::try_from(*n).expect("embed hw instances are u8"))
            }
            ResourceId::Spi(n) => {
                EmbedResourceId::Spi(u8::try_from(*n).expect("embed hw instances are u8"))
            }
            ResourceId::Audio(n) => {
                EmbedResourceId::Audio(u8::try_from(*n).expect("embed hw instances are u8"))
            }
            ResourceId::Led(n) => {
                EmbedResourceId::Led(u8::try_from(*n).expect("embed hw instances are u8"))
            }
            ResourceId::Touch(n) => {
                EmbedResourceId::Touch(u8::try_from(*n).expect("embed hw instances are u8"))
            }
            ResourceId::Display(n) => {
                EmbedResourceId::Display(u8::try_from(*n).expect("embed hw instances are u8"))
            }
            ResourceId::Dir(n) => {
                EmbedResourceId::Dir(u8::try_from(*n).expect("embed hw instances are u8"))
            }
            ResourceId::TxT(_) | ResourceId::RxT(_) => {
                unreachable!("typed channels are not supported in the embed mirror yet")
            }
        }),
        HostArg::Sum { .. } => panic!("host test inputs use non-sum args"),
    }
}

fn assert_c_shim_warning_free(dir: &TempDir, name: &str, committed: &CommittedProgram) {
    let c_src = emit_c_runtime_shim(committed);
    let c_path = dir.path.join(format!("{name}_shim.c"));
    let obj_path = dir.path.join(format!("{name}_shim.o"));
    std::fs::write(&c_path, c_src).unwrap();
    let out = Command::new("clang")
        .args(["-c", "-O2", "-std=c99", "-Wall", "-Wextra", "-Werror"])
        .arg(&c_path)
        .arg("-o")
        .arg(&obj_path)
        .output()
        .expect("invoke clang on generated C99 shim");
    assert!(
        out.status.success(),
        "clang failed on C99 shim for {name}:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stderr.is_empty(),
        "expected zero warnings from clang on C99 shim for {name}, got:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn assert_four_way(
    dir: &TempDir,
    label: &str,
    committed: &CommittedProgram,
    resolver: &MapResolver,
    callees_xip: &[XipImage<'_>],
    eff_mask: u64,
    cases: &[Vec<HostArg>],
) {
    let std_img = compile_to_bytecode(committed);
    let full_bytes = std_img.to_bytes();
    let roundtrip_img = BytecodeImage::from_bytes(&full_bytes).unwrap();
    assert_eq!(std_img, roundtrip_img);

    let exec_bytes = std_img.to_exec_bytes();
    assert_ne!(
        exec_bytes[5] & FLAG_SUM_TYPES,
        0,
        "{label}: expected FLAG_SUM_TYPES bit in header flags=0x{:02x}",
        exec_bytes[5]
    );

    let xip = XipImage::validate(&exec_bytes, eff_mask).expect("valid XIP image");
    let slice_resolver = SliceResolver(callees_xip);
    let mut scratch: VmScratch<128, 2048> = VmScratch::new();

    let elf_path = dir.path.join(format!("{label}_elf"));
    compile_to_native(committed, resolver, &elf_path).expect("compile_to_native");
    assert_c_shim_warning_free(dir, label, committed);

    for (case_idx, args) in cases.iter().enumerate() {
        // 1. Direct RVSDG interpreter
        let mut h_interp = RecordingHost::default();
        let r_interp = exec_with_resolver(committed, args.clone(), &mut h_interp, resolver, 50_000)
            .unwrap_or_else(|e| panic!("{label}[{case_idx}] interp failed: {e}"));

        // 2. std BIRC VM
        let mut h_birc = RecordingHost::default();
        let r_birc = vm_exec(&roundtrip_img, args.clone(), &mut h_birc, resolver, 50_000)
            .unwrap_or_else(|e| panic!("{label}[{case_idx}] birc failed: {e}"));
        assert_eq!(
            r_interp, r_birc,
            "{label}[{case_idx}] interp != birc results"
        );
        assert_eq!(
            h_interp.lines, h_birc.lines,
            "{label}[{case_idx}] interp != birc stdout"
        );

        // 3. #![no_std] binaric-embed XIP VM
        let embed_args: Vec<EmbedHostArg<'_>> = args.iter().map(to_embed_arg_non_sum).collect();
        let mut h_embed = EmbedHostBridge::default();
        let embed_outs = embed_vm_exec(
            &xip,
            &embed_args,
            &mut h_embed,
            &slice_resolver,
            &mut scratch,
            DEFAULT_EMBED_FUEL,
        )
        .unwrap_or_else(|e| panic!("{label}[{case_idx}] embed failed: {e:?}"));
        let r_embed = embed_outputs_to_host(&xip, &embed_outs).unwrap();
        assert_eq!(
            r_interp, r_embed,
            "{label}[{case_idx}] interp != embed results"
        );
        assert_eq!(
            h_interp.lines, h_embed.lines,
            "{label}[{case_idx}] interp != embed stdout"
        );

        // 4. LLVM 18 native ELF
        let mut cli_args = Vec::new();
        for a in args {
            match a {
                HostArg::I64(v) => cli_args.push(v.to_string()),
                HostArg::Bool(b) => cli_args.push(if *b { "true" } else { "false" }.to_string()),
                HostArg::Str(s) => cli_args.push(s.clone()),
                HostArg::Cap(_) => {}
                HostArg::Bytes(_) | HostArg::Sum { .. } => {
                    panic!("native CLI test harness avoids raw Bytes/Sum argv")
                }
            }
        }
        let nat = Command::new(&elf_path)
            .args(&cli_args)
            .output()
            .expect("run native ELF");
        assert!(
            nat.status.success(),
            "{label}[{case_idx}] native ELF exited non-zero: {}",
            String::from_utf8_lossy(&nat.stderr)
        );
        let actual_lines: Vec<String> = String::from_utf8_lossy(&nat.stdout)
            .lines()
            .map(ToString::to_string)
            .collect();
        let want_lines = expected_cli_stdout_lines(&h_interp.lines, &r_interp);
        assert_eq!(
            actual_lines, want_lines,
            "{label}[{case_idx}] interp != native ELF stdout"
        );
    }
}

fn write_legacy_v1_store(
    dir: &std::path::Path,
    omit_hash_version: bool,
) -> (SubgraphHash, SubgraphHash) {
    std::fs::create_dir_all(dir.join("objects")).unwrap();

    let old_callee_hex = "11".repeat(32);
    let old_caller_hex = "22".repeat(32);
    let old_callee = SubgraphHash::from_hex(&old_callee_hex).unwrap();
    let old_caller = SubgraphHash::from_hex(&old_caller_hex).unwrap();

    let callee_sexpr = r#"(program [] ((%x i64)) -> (i64)
  (%k (const i64 10))
  (%s (prim add %x %k))
  (results %s))"#;
    let caller_sexpr = format!(
        r#"(program [] ((%x i64)) -> (i64)
  (%r (call #{old_callee_hex} [] (i64) -> (i64) %x))
  (results %r))"#
    );

    std::fs::write(
        dir.join("objects").join(format!("{old_callee_hex}.sexpr")),
        callee_sexpr,
    )
    .unwrap();
    std::fs::write(
        dir.join("objects").join(format!("{old_callee_hex}.bin")),
        b"legacy-v1-callee-bin",
    )
    .unwrap();

    std::fs::write(
        dir.join("objects").join(format!("{old_caller_hex}.sexpr")),
        &caller_sexpr,
    )
    .unwrap();
    std::fs::write(
        dir.join("objects").join(format!("{old_caller_hex}.bin")),
        b"legacy-v1-caller-bin",
    )
    .unwrap();

    let manifest_json = if omit_hash_version {
        serde_json::json!({
            "names": {
                "callee": old_callee_hex,
                "caller": old_caller_hex
            },
            "history": {
                "callee": [old_callee_hex],
                "caller": [old_caller_hex]
            }
        })
    } else {
        serde_json::json!({
            "hash_version": 1,
            "names": {
                "callee": old_callee_hex,
                "caller": old_caller_hex
            },
            "history": {
                "callee": [old_callee_hex],
                "caller": [old_caller_hex]
            }
        })
    };
    std::fs::write(
        dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest_json).unwrap(),
    )
    .unwrap();

    (old_callee, old_caller)
}

#[test]
fn v06a_hash_flag_day_and_store_migration() {
    assert_eq!(HASH_FORMAT_VERSION, 3);
    assert_eq!(HASH_DOMAIN_TAG, b"binaric-rvsdg-v0.13");

    // Replay hello_loop trace and verify deterministic v0.6 hash distinct from legacy v0.5.
    let (_, hello_committed) = Editor::replay_trace(&hello_loop_trace()).unwrap();
    assert_eq!(hello_committed.hash_hex(), V06_HELLO_HASH);
    assert_ne!(hello_committed.hash_hex(), LEGACY_V05_HELLO_HASH);

    // hello_loop contains no Sum types, so FLAG_SUM_TYPES must remain clear.
    let hello_img = compile_to_bytecode(&hello_committed);
    assert_eq!(
        hello_img.to_exec_bytes()[5] & FLAG_SUM_TYPES,
        0,
        "hello_loop must not set FLAG_SUM_TYPES"
    );

    let tmp = TempDir::new("flag_day");
    let store_dir = tmp.path.join("store_api");
    let (old_callee, old_caller) = write_legacy_v1_store(&store_dir, true);
    let store = Store::open(&store_dir).unwrap();

    assert!(matches!(
        store.load_manifest(),
        Err(StoreError::UnsupportedHashVersion {
            found: 1,
            expected: 3
        })
    ));
    assert!(matches!(
        store.get(old_caller),
        Err(StoreError::UnsupportedHashVersion {
            found: 1,
            expected: 3
        })
    ));
    assert!(matches!(
        store.resolve_name("caller"),
        Err(StoreError::UnsupportedHashVersion {
            found: 1,
            expected: 3
        })
    ));

    // CLI fails loudly before migrate and succeeds via `binaric store migrate`.
    let cli_dir = tmp.path.join("store_cli");
    write_legacy_v1_store(&cli_dir, false);
    let cli_dir_str = cli_dir.to_str().unwrap();

    let pre_list = Command::new(bin_path())
        .args(["store", "list", "--store", cli_dir_str])
        .output()
        .unwrap();
    assert!(!pre_list.status.success());
    let pre_err = format!(
        "{}{}",
        String::from_utf8_lossy(&pre_list.stdout),
        String::from_utf8_lossy(&pre_list.stderr)
    );
    assert!(
        pre_err.contains("migrate") && pre_err.contains("version 1"),
        "expected unsupported hash version message mentioning migrate, got: {pre_err}"
    );

    let cli_migrate = Command::new(bin_path())
        .args(["store", "migrate", "--store", cli_dir_str])
        .output()
        .unwrap();
    assert!(
        cli_migrate.status.success(),
        "cli store migrate failed: {}",
        String::from_utf8_lossy(&cli_migrate.stderr)
    );

    let post_list = Command::new(bin_path())
        .args(["store", "list", "--store", cli_dir_str])
        .output()
        .unwrap();
    assert!(
        post_list.status.success(),
        "cli store list after migrate failed: {}",
        String::from_utf8_lossy(&post_list.stderr)
    );

    // Migrate store_api and execute migrated caller(32) == 42 across Interp, BIRC, LLVM.
    let report = store.migrate().unwrap();
    assert_eq!(report.from_version, 1);
    assert_eq!(report.to_version, 3);
    assert_eq!(report.objects_migrated, 2);
    assert_eq!(report.names_updated, 2);
    assert_eq!(store.load_manifest().unwrap().hash_version, 3);

    let new_callee = store.resolve_name("callee").unwrap();
    let new_caller = store.resolve_name("caller").unwrap();
    assert_ne!(new_callee, old_callee);
    assert_ne!(new_caller, old_caller);

    let caller_committed = store.get(new_caller).unwrap();
    let args = vec![HostArg::I64(32)];
    let mut hi = RecordingHost::default();
    let ri = exec_with_resolver(&caller_committed, args.clone(), &mut hi, &store, 50_000).unwrap();
    assert_eq!(ri, vec![HostResult::I64(42)]);

    let caller_bc = compile_to_bytecode(&caller_committed);
    let mut hv = RecordingHost::default();
    let rv = vm_exec(&caller_bc, args, &mut hv, &store, 50_000).unwrap();
    assert_eq!(rv, vec![HostResult::I64(42)]);

    let elf = tmp.path.join("migrated_caller");
    compile_to_native(&caller_committed, &store, &elf).unwrap();
    let nat = Command::new(&elf).arg("32").output().unwrap();
    assert!(nat.status.success());
    assert_eq!(String::from_utf8_lossy(&nat.stdout).trim(), "42");
}

#[test]
fn v06a_sum_soundness_and_linearity() {
    // 1. Empty sum (0 variants) rejected by parser and check_edit/check_commit.
    assert!(
        parse_program("(program [] ((%s (sum))) -> ((sum)) (results %s))").is_err(),
        "parser must reject empty (sum)"
    );

    let mut regions = BTreeMap::new();
    regions.insert(
        RegionId(0),
        Region {
            id: RegionId(0),
            parent: None,
            args: vec![Type::Sum(vec![])],
            results: vec![Type::Sum(vec![])],
            nodes: Vec::new(),
            result_srcs: vec![SrcPort::RegionArg(RegionId(0), 0)],
        },
    );
    let empty_sum_prog = Program {
        declared_effects: EffectMask::PURE,
        body: RegionId(0),
        regions,
        nodes: BTreeMap::new(),
        next_region_id: 1,
        next_node_id: 0,
    };
    assert!(matches!(
        check_edit(&empty_sum_prog),
        Err(CheckError::Structural(_))
    ));
    assert!(matches!(
        check_commit(&empty_sum_prog),
        Err(CheckError::Structural(_))
    ));

    // 2. Dropped linear Sum even when constructing the non-linear variant (tag 1 carrying i64).
    let dropped_non_linear_variant = parse_program(
        r#"(program [io] ((%out (cap stdout))) -> ((cap stdout))
  (%zero (const i64 0))
  (%dead_sum (inject (sum ((cap stdout)) (i64)) 1 %zero))
  (results %out))"#,
    )
    .unwrap();
    assert!(matches!(
        check_commit(&dropped_non_linear_variant),
        Err(CheckError::UnconsumedLinear { .. })
    ));

    // 3. Duplicated linear Sum value.
    let duplicated_linear_sum = parse_program(
        r#"(program [io] ((%s (sum ((cap stdout)) (i64)))) -> ((sum ((cap stdout)) (i64)) (sum ((cap stdout)) (i64)))
  (results %s %s))"#,
    )
    .unwrap();
    assert!(matches!(
        check_commit(&duplicated_linear_sum),
        Err(CheckError::UseAfterMove { .. })
    ));

    // 4. Dropped payload Cap inside a Match arm.
    let dropped_payload_cap = parse_program(
        r#"(program [io] ((%s (sum ((cap stdout) i64) ((cap stdout)))) (%out2 (cap stdout))) -> ((cap stdout) i64)
  (%k0 (const i64 0))
  (%v
    (match %s ((%fk0 i64 %k0)) -> (i64)
      (arm 0 ((%c0 (cap stdout)) (%n i64) (%fk i64)) -> (i64)
        (results %n))
      (arm 1 ((%c1 (cap stdout)) (%fk i64)) -> (i64)
        (results %fk))))
  (results %out2 %v))"#,
    )
    .unwrap();
    assert!(matches!(
        check_commit(&dropped_payload_cap),
        Err(CheckError::UnconsumedLinear { .. })
    ));

    // 5. Duplicated outer Cap inside a Match arm.
    let duplicated_outer_cap = parse_program(
        r#"(program [io] ((%out (cap stdout)) (%x i64)) -> ((cap stdout) (cap stdout))
  (%s (inject (sum (i64) (str)) 0 %x))
  (%msg1 (const str "a"))
  (%msg2 (const str "b"))
  ((%r0 %r1)
    (match %s ((%o (cap stdout) %out) (%m1 str %msg1) (%m2 str %msg2)) -> ((cap stdout) (cap stdout))
      (arm 0 ((%n i64) (%o0 (cap stdout)) (%a str) (%b str)) -> ((cap stdout) (cap stdout))
        (%o1 (bedrock stdout_write %o0 %a))
        (%o2 (bedrock stdout_write %o0 %b))
        (results %o1 %o2))
      (arm 1 ((%e str) (%o0 (cap stdout)) (%a str) (%b str)) -> ((cap stdout) (cap stdout))
        (%o1 (bedrock stdout_write %o0 %e))
        (%o2 (bedrock stdout_write %o1 %b))
        (results %o2 %o2))))
  (results %r0 %r1))"#,
    )
    .unwrap();
    assert!(matches!(
        check_commit(&duplicated_outer_cap),
        Err(CheckError::UseAfterMove { .. })
    ));
}

#[test]
fn v06a_match_sugar_cse_dce_and_capture_outer() {
    // 1. Canonical Match vs auto-capturing `(match %s (arm ok ...) (arm err ...))` + roundtrip.
    let canonical_src = r#"(program [io] ((%flag bool) (%x i64) (%base i64) (%out (cap stdout))) -> ((cap stdout) i64)
  (%k10 (const i64 10))
  (%err_s (const str "bad"))
  (%sum_v
    (gamma %flag ((%gx i64 %x) (%gs str %err_s)) -> ((sum (i64) (str)))
      (branch false ((%fx i64) (%fs str)) -> ((sum (i64) (str)))
        (%e (inject (sum (i64) (str)) 1 %fs))
        (results %e))
      (branch true ((%tx i64) (%ts str)) -> ((sum (i64) (str)))
        (%ok (inject (sum (i64) (str)) 0 %tx))
        (results %ok))))
  ((%out1 %val)
    (match %sum_v ((%m_out (cap stdout) %out) (%m_base i64 %base) (%m_k i64 %k10)) -> ((cap stdout) i64)
      (arm ok ((%v i64) (%m_out0 (cap stdout)) (%m_base0 i64) (%m_k0 i64)) -> ((cap stdout) i64)
        (%msg_ok (const str "ok"))
        (%o1 (bedrock stdout_write %m_out0 %msg_ok))
        (%tot (prim add %v %m_base0))
        (results %o1 %tot))
      (arm err ((%e str) (%m_out1 (cap stdout)) (%m_base1 i64) (%m_k1 i64)) -> ((cap stdout) i64)
        (%o1 (bedrock stdout_write %m_out1 %e))
        (results %o1 %m_k1))))
  (results %out1 %val))"#;

    let sugar_src = r#"(program [io] ((%flag bool) (%x i64) (%base i64) (%out (cap stdout))) -> ((cap stdout) i64)
  (%k10 (const i64 10))
  (%err_s (const str "bad"))
  (%sum_v
    (if %flag
      (then
        (%ok (inject (sum (i64) (str)) ok %x))
        (results %ok))
      (else
        (%e (inject (sum (i64) (str)) err %err_s))
        (results %e))))
  ((%out1 %val)
    (match %sum_v
      (arm ok (%v)
        (%msg_ok (const str "ok"))
        (%o1 (bedrock stdout_write %out %msg_ok))
        (%tot (prim add %v %base))
        (results %o1 %tot))
      (arm err (%e)
        (%o1 (bedrock stdout_write %out %e))
        (results %o1 %k10))))
  (results %out1 %val))"#;

    let canonical_committed =
        canonicalize_and_hash(&parse_program(canonical_src).unwrap()).unwrap();
    let sugar_prog = parse_program(sugar_src).unwrap();
    let sugar_committed = canonicalize_and_hash(&sugar_prog).unwrap();
    assert_eq!(canonical_committed.hash, sugar_committed.hash);
    assert_eq!(
        canonical_committed.canonical_bytes,
        sugar_committed.canonical_bytes
    );

    let printed = print_program(&sugar_committed.program);
    let reparsed = canonicalize_and_hash(&parse_program(&printed).unwrap()).unwrap();
    assert_eq!(reparsed.hash, sugar_committed.hash);

    // 2. Pure Inject CSE & DCE, and non-CSE of linear Injects.
    let pure_single = canonicalize_and_hash(
        &parse_program(
            r#"(program [] ((%x i64)) -> ((sum (i64) (str)) (sum (i64) (str)))
  (%s (inject (sum (i64) (str)) 0 %x))
  (results %s %s))"#,
        )
        .unwrap(),
    )
    .unwrap();
    let pure_dup = canonicalize_and_hash(
        &parse_program(
            r#"(program [] ((%x i64)) -> ((sum (i64) (str)) (sum (i64) (str)))
  (%s1 (inject (sum (i64) (str)) 0 %x))
  (%s2 (inject (sum (i64) (str)) 0 %x))
  (results %s1 %s2))"#,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        pure_single.hash, pure_dup.hash,
        "pure duplicate Inject nodes must merge via CSE"
    );

    let pure_dead_inject = canonicalize_and_hash(
        &parse_program(
            r#"(program [] ((%x i64)) -> ((sum (i64) (str)) (sum (i64) (str)))
  (%unused (inject (sum (i64) (str)) 0 %x))
  (%s (inject (sum (i64) (str)) 0 %x))
  (results %s %s))"#,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        pure_single.hash, pure_dead_inject.hash,
        "dead pure Inject must be eliminated by DCE"
    );

    let linear_dup_inject = canonicalize_and_hash(
        &parse_program(
            r#"(program [io] () -> ((sum ((cap stdout)) (i64)) (sum ((cap stdout)) (i64)))
  (%c5 (const i64 5))
  (%s1 (inject (sum ((cap stdout)) (i64)) 1 %c5))
  (%s2 (inject (sum ((cap stdout)) (i64)) 1 %c5))
  (results %s1 %s2))"#,
        )
        .unwrap(),
    );
    // Since v0.8a the structural tie is broken by where each node's output goes
    // (result 0 vs result 1), so this commits, with both nodes kept.
    let linear_dup_inject = linear_dup_inject.expect("tie broken by consumers");
    let injects = linear_dup_inject
        .program
        .nodes
        .values()
        .filter(|n| matches!(n.kind, NodeKind::Inject { .. }))
        .count();
    assert_eq!(
        injects, 2,
        "linear Sum Inject nodes must NOT be merged by CSE (stay distinct siblings)"
    );

    let pure_same_shape_dup = canonicalize_and_hash(
        &parse_program(
            r#"(program [] () -> ((sum (str) (i64)) (sum (str) (i64)))
  (%c5 (const i64 5))
  (%s1 (inject (sum (str) (i64)) 1 %c5))
  (%s2 (inject (sum (str) (i64)) 1 %c5))
  (results %s1 %s2))"#,
        )
        .unwrap(),
    )
    .unwrap();
    let pure_inject_count = pure_same_shape_dup
        .program
        .nodes
        .values()
        .filter(|n| matches!(n.kind, NodeKind::Inject { .. }))
        .count();
    assert_eq!(pure_inject_count, 1);

    // 3. Editor::apply(EditOp::CaptureOuter) into a Match arm preserves payload RegionArg indices.
    let variants = vec![vec![Type::I64], vec![Type::Str, Type::Bytes]];
    let mut editor = Editor::new(
        EffectMask::IO,
        vec![
            Type::Sum(variants.clone()),
            Type::I64,
            Type::Cap(ResourceId::Stdout),
        ],
        vec![Type::Cap(ResourceId::Stdout), Type::I64],
    );
    let r0 = editor.program().body;
    // Editor::new creates 2 result holes in r0 matching outputs (Cap(Stdout), I64).
    let match_res = editor
        .apply(EditOp::AddNode {
            region: r0,
            blueprint: NodeBlueprint::Match {
                variants,
                forwarded_types: Vec::new(),
                output_types: vec![Type::I64],
            },
        })
        .unwrap();
    let EditOutcome::Edited { created_nodes, .. } = match_res else {
        panic!("expected Edited outcome");
    };
    let match_nid = created_nodes[0];
    let NodeKind::Match { arms, .. } = editor.program().nodes[&match_nid].kind.clone() else {
        panic!("expected Match node");
    };
    let arm0 = arms[0];
    let arm1 = arms[1];

    // Wire scrutinee r0_a0 into match input 0.
    editor
        .apply(EditOp::Wire {
            src: SrcPort::RegionArg(r0, 0),
            dst: DstPort::NodeIn(match_nid, 0),
        })
        .unwrap();

    // Capture outer pure i64 (r0_a1) targeting arm0.
    let cap_i64 = editor
        .apply(EditOp::CaptureOuter {
            outer_src: SrcPort::RegionArg(r0, 1),
            target_region: arm0,
        })
        .unwrap();
    let EditOutcome::Edited { captured_port, .. } = cap_i64 else {
        panic!("expected Edited");
    };
    assert_eq!(
        captured_port,
        Some(SrcPort::RegionArg(arm0, 1)),
        "arm0 payload index 0 must be preserved before captured arg 1"
    );
    assert_eq!(
        editor.program().regions[&arm1].args,
        vec![Type::Str, Type::Bytes, Type::I64],
        "arm1 payload indices 0,1 must precede captured i64 at index 2"
    );

    // Capture outer linear Cap(Stdout) (r0_a2) targeting arm1.
    // Linear CaptureOuter also appends Cap(Stdout) to Match output_types & arm results!
    let cap_out = editor
        .apply(EditOp::CaptureOuter {
            outer_src: SrcPort::RegionArg(r0, 2),
            target_region: arm1,
        })
        .unwrap();
    let EditOutcome::Edited {
        captured_port: cap_out_port,
        ..
    } = cap_out
    else {
        panic!("expected Edited");
    };
    assert_eq!(
        cap_out_port,
        Some(SrcPort::RegionArg(arm1, 3)),
        "arm1 must preserve payload (0,1) and prior forward (2) before new cap (3)"
    );
    assert_eq!(
        editor.program().regions[&arm0].args,
        vec![Type::I64, Type::I64, Type::Cap(ResourceId::Stdout)]
    );
    assert_eq!(
        editor.program().regions[&arm0].results,
        vec![Type::I64, Type::Cap(ResourceId::Stdout)]
    );

    // Finish wiring both arms (result 0 = I64, result 1 = Cap(Stdout)) and match outputs -> commit cleanly.
    let add_out = editor
        .apply(EditOp::AddNode {
            region: arm0,
            blueprint: NodeBlueprint::PrimOp(binaric::ir::PrimOp::Add),
        })
        .unwrap();
    let EditOutcome::Edited {
        created_nodes: add_nodes,
        ..
    } = add_out
    else {
        panic!("expected Edited");
    };
    let add_nid = add_nodes[0];
    editor
        .apply(EditOp::Wire {
            src: SrcPort::RegionArg(arm0, 0),
            dst: DstPort::NodeIn(add_nid, 0),
        })
        .unwrap();
    editor
        .apply(EditOp::Wire {
            src: SrcPort::RegionArg(arm0, 1),
            dst: DstPort::NodeIn(add_nid, 1),
        })
        .unwrap();
    editor
        .apply(EditOp::Wire {
            src: SrcPort::NodeOut(add_nid, 0),
            dst: DstPort::RegionResult(arm0, 0),
        })
        .unwrap();
    editor
        .apply(EditOp::Wire {
            src: SrcPort::RegionArg(arm0, 2),
            dst: DstPort::RegionResult(arm0, 1),
        })
        .unwrap();

    // Arm 1 writes payload str (arg 0) to captured stdout (arg 3), returns (forwarded i64, out)
    let sw_out = editor
        .apply(EditOp::AddNode {
            region: arm1,
            blueprint: NodeBlueprint::BedrockCall(binaric::ir::BedrockId::StdoutWrite),
        })
        .unwrap();
    let EditOutcome::Edited {
        created_nodes: sw_nodes,
        ..
    } = sw_out
    else {
        panic!("expected Edited");
    };
    let sw_nid = sw_nodes[0];
    editor
        .apply(EditOp::Wire {
            src: SrcPort::RegionArg(arm1, 3),
            dst: DstPort::NodeIn(sw_nid, 0),
        })
        .unwrap();
    editor
        .apply(EditOp::Wire {
            src: SrcPort::RegionArg(arm1, 0),
            dst: DstPort::NodeIn(sw_nid, 1),
        })
        .unwrap();
    editor
        .apply(EditOp::Wire {
            src: SrcPort::RegionArg(arm1, 2),
            dst: DstPort::RegionResult(arm1, 0),
        })
        .unwrap();
    editor
        .apply(EditOp::Wire {
            src: SrcPort::NodeOut(sw_nid, 0),
            dst: DstPort::RegionResult(arm1, 1),
        })
        .unwrap();

    // Wire match outputs (port 0 = I64, port 1 = Cap(Stdout)) into r0 results (Cap, I64).
    editor
        .apply(EditOp::Wire {
            src: SrcPort::NodeOut(match_nid, 1),
            dst: DstPort::RegionResult(r0, 0),
        })
        .unwrap();
    editor
        .apply(EditOp::Wire {
            src: SrcPort::NodeOut(match_nid, 0),
            dst: DstPort::RegionResult(r0, 1),
        })
        .unwrap();

    assert!(
        editor.open_holes().is_empty(),
        "unexpected open holes before commit: {:?}",
        editor.open_holes()
    );

    let committed = editor
        .apply(EditOp::Commit)
        .expect("commit after CaptureOuter into Match");
    assert!(matches!(committed, EditOutcome::Committed(_)));
}

#[test]
fn v06a_four_way_differential_sums_and_llvm_invariants() {
    let tmp = TempDir::new("diff4");
    let empty_resolver = MapResolver::default();

    // (A1) 3-way N-ary Sum (sum () (i64) (str bytes)) built & matched internally
    let src_nary_match = r#"(program [] ((%sel i64) (%n i64)) -> (i64 str bytes)
  (%k0 (const i64 0))
  (%k1 (const i64 1))
  (%is0 (prim eq %sel %k0))
  (%empty_str (const str ""))
  (%empty_b (const bytes #x""))
  (%sum_val
    (if %is0
      (then
        (%u (inject (sum () (i64) (str bytes)) 0))
        (results %u))
      (else
        (%is1 (prim eq %sel %k1))
        (%sub
          (if %is1
            (then
              (%s1 (inject (sum () (i64) (str bytes)) 1 %n))
              (results %s1))
            (else
              (%lit_s (const str "tag2"))
              (%lit_b (const bytes #x"cafe02"))
              (%s2 (inject (sum () (i64) (str bytes)) 2 %lit_s %lit_b))
              (results %s2))))
        (results %sub))))
  ((%out_i %out_s %out_b)
    (match %sum_val
      (arm 0 ()
        (results %k0 %empty_str %empty_b))
      (arm 1 (%v)
        (%ten (const i64 10))
        (%added (prim add %v %ten))
        (%lbl (const str "one"))
        (%b1 (const bytes #x"01"))
        (results %added %lbl %b1))
      (arm 2 (%sv %bv)
        (%len (prim bytes_len %bv))
        (results %len %sv %bv))))
  (results %out_i %out_s %out_b))"#;
    let c_nary_match = canonicalize_and_hash(&parse_program(src_nary_match).unwrap()).unwrap();
    assert_four_way(
        &tmp,
        "nary_match",
        &c_nary_match,
        &empty_resolver,
        &[],
        EFFECT_PURE,
        &[
            vec![HostArg::I64(0), HostArg::I64(99)],
            vec![HostArg::I64(1), HostArg::I64(7)],
            vec![HostArg::I64(2), HostArg::I64(0)],
        ],
    );

    // (A2) 3-way N-ary Sum returned directly from root + warning-free C99 sum printer
    let src_nary_root = r#"(program [] ((%sel i64) (%n i64)) -> ((sum () (i64) (str bytes)))
  (%k0 (const i64 0))
  (%k1 (const i64 1))
  (%is0 (prim eq %sel %k0))
  (%res
    (if %is0
      (then
        (%u (inject (sum () (i64) (str bytes)) 0))
        (results %u))
      (else
        (%is1 (prim eq %sel %k1))
        (%sub
          (if %is1
            (then
              (%s1 (inject (sum () (i64) (str bytes)) 1 %n))
              (results %s1))
            (else
              (%lit_s (const str "tag2"))
              (%lit_b (const bytes #x"cafe02"))
              (%s2 (inject (sum () (i64) (str bytes)) 2 %lit_s %lit_b))
              (results %s2))))
        (results %sub))))
  (results %res))"#;
    let c_nary_root = canonicalize_and_hash(&parse_program(src_nary_root).unwrap()).unwrap();
    assert_four_way(
        &tmp,
        "nary_root",
        &c_nary_root,
        &empty_resolver,
        &[],
        EFFECT_PURE,
        &[
            vec![HostArg::I64(0), HostArg::I64(0)],
            vec![HostArg::I64(1), HostArg::I64(-42)],
            vec![HostArg::I64(2), HostArg::I64(0)],
        ],
    );

    // (B) Nested Sum + cross-subgraph Call where caller and callee assign different sum_idx to Inner!
    let src_callee = r#"(program [] ((%sel i64)) -> ((sum (i64) (str)))
  (%k0 (const i64 0))
  (%is0 (prim eq %sel %k0))
  (%res
    (if %is0
      (then
        (%k42 (const i64 42))
        (%s (inject (sum (i64) (str)) 0 %k42))
        (results %s))
      (else
        (%msg (const str "hello-sum"))
        (%s (inject (sum (i64) (str)) 1 %msg))
        (results %s))))
  (results %res))"#;
    let c_callee = canonicalize_and_hash(&parse_program(src_callee).unwrap()).unwrap();
    let callee_exec = compile_to_bytecode(&c_callee).to_exec_bytes();
    let callee_xip = XipImage::validate(&callee_exec, EFFECT_PURE).unwrap();

    let callee_hex = c_callee.hash_hex();
    let src_caller = format!(
        r#"(program [] ((%sel i64)) -> ((sum () (bytes)) i64)
  (%dummy_u (inject (sum () (bytes)) 0))
  (%dummy_k (match %dummy_u (arm 0 () (%z (const i64 0)) (results %z)) (arm 1 (%b) (%l (prim bytes_len %b)) (results %l))))
  (%inner (call #{callee_hex} [] (i64) -> ((sum (i64) (str))) %sel))
  (%outer (inject (sum ((sum (i64) (str))) (i64)) 0 %inner))
  (%score
    (match %outer
      (arm 0 (%in_val)
        (%v
          (match %in_val
            (arm 0 (%n) (%s (prim add %n %dummy_k)) (results %s))
            (arm 1 (%t) (%k100 (const i64 100)) (results %k100))))
        (results %v))
      (arm 1 (%fallback)
        (results %fallback))))
  (results %dummy_u %score))"#
    );
    let c_caller = canonicalize_and_hash(&parse_program(&src_caller).unwrap()).unwrap();

    // Verify sum_idx differs between callee (Inner = 0) and caller (Dummy = 0, Inner != 0).
    let caller_bc = compile_to_bytecode(&c_caller);
    let callee_bc = compile_to_bytecode(&c_callee);
    assert!(
        caller_bc.sum_defs.len() >= 2 && caller_bc.sum_defs[0] != callee_bc.sum_defs[0],
        "expected mismatched sum_idx 0 between caller ({:?}) and callee ({:?})",
        caller_bc.sum_defs,
        callee_bc.sum_defs
    );

    let mut call_resolver = MapResolver::default();
    call_resolver.insert(&c_callee);
    assert_four_way(
        &tmp,
        "nested_call_sum",
        &c_caller,
        &call_resolver,
        &[callee_xip],
        EFFECT_PURE,
        &[vec![HostArg::I64(0)], vec![HostArg::I64(1)]],
    );

    // (C1) Linear Sum carrying Cap<Stdout> consumed by Match with IO effects
    let src_lin_match = r#"(program [io] ((%which i64) (%out (cap stdout))) -> ((cap stdout) i64)
  (%k0 (const i64 0))
  (%is0 (prim eq %which %k0))
  (%lsum
    (if %is0
      (then
        (%v7 (const i64 7))
        (%s0 (inject (sum ((cap stdout) i64) ((cap stdout) str)) 0 %out %v7))
        (results %s0))
      (else
        (%m (const str "arm1-str"))
        (%s1 (inject (sum ((cap stdout) i64) ((cap stdout) str)) 1 %out %m))
        (results %s1))))
  ((%out_res %ans)
    (match %lsum
      (arm 0 (%c0 %n)
        (%lbl (const str "arm0"))
        (%o1 (bedrock stdout_write %c0 %lbl))
        (%c100 (const i64 100))
        (%tot (prim add %n %c100))
        (results %o1 %tot))
      (arm 1 (%c1 %s)
        (%o1 (bedrock stdout_write %c1 %s))
        (%neg1 (const i64 -1))
        (results %o1 %neg1))))
  (results %out_res %ans))"#;
    let c_lin_match = canonicalize_and_hash(&parse_program(src_lin_match).unwrap()).unwrap();
    assert_four_way(
        &tmp,
        "linear_sum_match",
        &c_lin_match,
        &empty_resolver,
        &[],
        EFFECT_IO,
        &[
            vec![HostArg::I64(0), HostArg::Cap(ResourceId::Stdout)],
            vec![HostArg::I64(1), HostArg::Cap(ResourceId::Stdout)],
        ],
    );

    // (C2) Root returning Linear Sum directly across all 4 backends + warning-free C99 shim
    let src_lin_root = r#"(program [io] ((%which i64) (%out (cap stdout))) -> ((sum ((cap stdout) i64) ((cap stdout) str)))
  (%k0 (const i64 0))
  (%is0 (prim eq %which %k0))
  (%lsum
    (if %is0
      (then
        (%v77 (const i64 77))
        (%s0 (inject (sum ((cap stdout) i64) ((cap stdout) str)) 0 %out %v77))
        (results %s0))
      (else
        (%m (const str "ok"))
        (%s1 (inject (sum ((cap stdout) i64) ((cap stdout) str)) 1 %out %m))
        (results %s1))))
  (results %lsum))"#;
    let c_lin_root = canonicalize_and_hash(&parse_program(src_lin_root).unwrap()).unwrap();
    assert_four_way(
        &tmp,
        "linear_sum_root",
        &c_lin_root,
        &empty_resolver,
        &[],
        EFFECT_IO,
        &[
            vec![HostArg::I64(0), HostArg::Cap(ResourceId::Stdout)],
            vec![HostArg::I64(1), HostArg::Cap(ResourceId::Stdout)],
        ],
    );

    // (D) LLVM entry alloca hoisting invariant when Match is inside a Theta loop
    let src_loop_match = r#"(program [] ((%n i64)) -> (i64)
  (%k0 (const i64 0))
  ((%fn %fi %facc)
    (theta ((%ln i64 %n) (%li i64 %k0) (%lacc i64 %k0))
      (%tk0 (const i64 0))
      (%k1 (const i64 1))
      (%bit (prim bitand %li %k1))
      (%even (prim eq %bit %tk0))
      (%s
        (if %even
          (then (%a (inject (sum (i64) (i64)) 0 %li)) (results %a))
          (else (%b (inject (sum (i64) (i64)) 1 %k1)) (results %b))))
      (%delta
        (match %s
          (arm 0 (%v) (results %v))
          (arm 1 (%v) (results %v))))
      (%next_acc (prim add %lacc %delta))
      (%next_i (prim add %li %k1))
      (%cont (prim lt %next_i %ln))
      (results %cont %ln %next_i %next_acc)))
  (results %facc))"#;
    let c_loop_match = canonicalize_and_hash(&parse_program(src_loop_match).unwrap()).unwrap();
    let ll = emit_llvm_module(&c_loop_match, &empty_resolver).unwrap();
    let fn_pos = ll.ir_text.find("define i64 @binaric_fn_").expect("LLVM fn");
    let fn_body = &ll.ir_text[fn_pos..];
    let (before_entry, after_entry) = fn_body
        .split_once("br label %r0_entry")
        .expect("LLVM IR must contain entry branch");
    assert!(
        before_entry.contains("= alloca "),
        "Match/Theta allocas must appear in entry block before r0_entry"
    );
    assert!(
        before_entry.contains("_out_"),
        "expected hoisted %m*_out_* alloca in entry block"
    );
    assert!(
        !after_entry.contains("= alloca "),
        "no alloca allowed inside loop/match basic blocks:\n{after_entry}"
    );
}
