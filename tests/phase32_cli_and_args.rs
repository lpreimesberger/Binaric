// Copyright (c) 2026 Creative Artistic Technology Camp

//! v0.18 tests: `Cap<Args>` (`args_count`, `args_get`) across interp, BIRC, `binaric-embed`,
//! native LLVM ELF, `binaric run`, `store run`, `cloud invoke`, and `DevicePolicy`, plus
//! native compiled ELF runtime CLI flags (`--fs-root`, `--tls-cert`, `--tls-key`, `--tls-ca`,
//! `--max-tasks`, `--clock-ms`, `--mono-ns`, `--secret`, `--trace-out`, `--`, `--help`,
//! `--binaric-help`).

use binaric::bundle::Bundle;
use binaric::bytecode::{compile_to_bytecode, vm_exec, BedrockExtOp};
use binaric::device::DevicePolicy;
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg, HostResult, RecordingHost, SubgraphResolver,
};
use binaric::ir::{
    BedrockId, CapLaw, CapWire, EffectMask, ResourceId, SubgraphHash, V018_BEDROCKS,
};
use binaric::llvm::{compile_to_native, emit_c_runtime_shim, emit_c_runtime_shim_with_crypto};
use binaric::os_host::OsHost;
use binaric::sexpr::{parse_program, print_program};
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EmbedHostArg, ResourceId as EmbedRes,
    SliceResolver, VmScratch, XipImage,
};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

const FUEL: u64 = 100_000;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("binaric_p32_{label}_{}_{id}", std::process::id()));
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
    fn insert(&mut self, prog: &CommittedProgram) -> SubgraphHash {
        let h = SubgraphHash(prog.hash);
        self.map.insert(h, prog.clone());
        h
    }
}

impl SubgraphResolver for MapResolver {
    fn resolve(
        &self,
        hash: SubgraphHash,
    ) -> Result<CommittedProgram, binaric::interp::InterpError> {
        self.map.get(&hash).cloned().ok_or_else(|| {
            binaric::interp::InterpError::RuntimeError(format!("unresolved #{}", hash.to_hex()))
        })
    }
}

fn commit(src: &str) -> CommittedProgram {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}\n{src}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("check failed: {e}\n{src}"))
}

fn check_shim_c99(dir: &TempDir, name: &str, prog: &CommittedProgram, with_crypto: bool) {
    let c_path = dir.path.join(format!("{name}.c"));
    let o_path = dir.path.join(format!("{name}.o"));
    let c_src = if with_crypto {
        emit_c_runtime_shim_with_crypto(prog, true)
    } else {
        emit_c_runtime_shim(prog)
    };
    std::fs::write(&c_path, c_src).unwrap();
    let mut cmd = Command::new("clang");
    cmd.args(["-c", "-O2", "-std=c99", "-Wall", "-Wextra", "-Werror"]);
    cmd.arg(&c_path).arg("-o").arg(&o_path);
    let out = cmd.output().expect("invoke clang");
    assert!(
        out.status.success() && out.stderr.is_empty(),
        "{name} (crypto={with_crypto}): C99 shim warning/error:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

struct TestArgsEmbedHost {
    args: Vec<Vec<u8>>,
}

impl EmbedHost for TestArgsEmbedHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
    fn args_count(&mut self, _args_tok: u64) -> i64 {
        self.args.len() as i64
    }

    fn args_get(&mut self, _args_tok: u64, idx: i64, out: &mut [u8]) -> Option<usize> {
        if idx < 0 {
            return None;
        }
        let a = self.args.get(idx as usize)?;
        if a.len() > out.len() {
            return None;
        }
        out[..a.len()].copy_from_slice(a);
        Some(a.len())
    }
}

fn write_test_pki(dir: &TempDir, prefix: &str, san: &str) -> (PathBuf, PathBuf, PathBuf) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "binaric p32 ca");
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec![san.to_string()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    let ca_path = dir.path.join(format!("{prefix}_ca.pem"));
    let cert_path = dir.path.join(format!("{prefix}_cert.pem"));
    let key_path = dir.path.join(format!("{prefix}_key.pem"));
    std::fs::write(&ca_path, ca.pem()).unwrap();
    std::fs::write(&cert_path, leaf.pem()).unwrap();
    std::fs::write(&key_path, leaf_key.serialize_pem()).unwrap();
    (ca_path, cert_path, key_path)
}

#[test]
fn v018_ir_wire_sexpr_and_c99_shim() {
    assert_eq!(ResourceId::Args.wire_repr(), CapWire::Simple(27));
    assert_eq!(ResourceId::from_simple_wire(27), Some(ResourceId::Args));
    assert_eq!(ResourceId::Args.name(), "args");
    assert_eq!(ResourceId::from_name("args"), Some(ResourceId::Args));
    assert!(ResourceId::ALL.contains(&ResourceId::Args));

    assert_eq!(V018_BEDROCKS, [BedrockId::ArgsCount, BedrockId::ArgsGet]);
    assert_eq!(BedrockId::ArgsCount.contract_id(), "binaric.args.count/1");
    assert_eq!(BedrockId::ArgsGet.contract_id(), "binaric.args.get/1");
    assert_eq!(BedrockId::ArgsCount.cap_law(), CapLaw::Preserve);
    assert_eq!(BedrockId::ArgsGet.cap_law(), CapLaw::Preserve);
    assert_eq!(BedrockId::ArgsCount.effect(), EffectMask::IO);
    assert_eq!(BedrockId::ArgsGet.effect(), EffectMask::IO);
    BedrockId::ArgsCount.verify_cap_law();
    BedrockId::ArgsGet.verify_cap_law();

    assert_eq!(BedrockExtOp::from_u8(142), Some(BedrockExtOp::ArgsCount));
    assert_eq!(BedrockExtOp::from_u8(143), Some(BedrockExtOp::ArgsGet));
    assert_eq!(
        BedrockExtOp::from_bedrock_id(BedrockId::ArgsCount),
        Some(BedrockExtOp::ArgsCount)
    );
    assert_eq!(
        BedrockExtOp::from_bedrock_id(BedrockId::ArgsGet),
        Some(BedrockExtOp::ArgsGet)
    );

    let args_prog = commit(
        r#"(program [io] ((%a (cap args))) -> ((cap args) i64 bool bytes)
  ((%a1 %n) (bedrock args_count %a))
  (%z (const i64 0))
  ((%a2 %ok %val) (bedrock args_get %a1 %z))
  (results %a2 %n %ok %val))"#,
    );
    let printed = print_program(&args_prog.program);
    let reparsed = commit(&printed);
    assert_eq!(args_prog.hash, reparsed.hash);

    let no_args_prog = commit(
        r#"(program [] () -> (i64)
  (%v (const i64 7))
  (results %v))"#,
    );
    let sum_arg_prog = commit(
        r#"(program [] ((%s (sum (i64) (bool)))) -> (i64)
  (%v (match %s (arm 0 (%x) (results %x)) (arm 1 (%_b) (%z (const i64 0)) (results %z))))
  (results %v))"#,
    );

    let dir = TempDir::new("c99");
    check_shim_c99(&dir, "with_args", &args_prog, false);
    check_shim_c99(&dir, "with_args_crypto", &args_prog, true);
    check_shim_c99(&dir, "no_args", &no_args_prog, false);
    check_shim_c99(&dir, "no_args_crypto", &no_args_prog, true);
    check_shim_c99(&dir, "sum_arg", &sum_arg_prog, false);
}

#[test]
fn v018_args_cross_backend_parity_and_spawn() {
    let dir = TempDir::new("parity");

    // Clean explicit RVSDG syntax (auto-capturing `if` + `theta`).
    let collect_src = r#"(program [io] ((%a (cap args))) -> ((cap args) i64 bytes bool bytes bool bytes)
  ((%a1 %n) (bedrock args_count %a))
  (%neg (const i64 -1))
  ((%a2 %neg_ok %neg_val) (bedrock args_get %a1 %neg))
  ((%a3 %oob_ok %oob_val) (bedrock args_get %a2 %n))
  (%z (const i64 0))
  (%empty (const bytes #x""))
  (%has_any (prim lt %z %n))
  ((%a4 %joined)
    (gamma %has_any ((%ga (cap args) %a3) (%gn i64 %n) (%gz i64 %z) (%ge bytes %empty)) -> ((cap args) bytes)
      (branch false ((%fa (cap args)) (%_fn i64) (%_fz i64) (%fe bytes)) -> ((cap args) bytes)
        (results %fa %fe))
      (branch true ((%ta0 (cap args)) (%tn i64) (%tz i64) (%te bytes)) -> ((cap args) bytes)
        ((%ta_end %_i %out %_lim)
          (theta ((%ta (cap args) %ta0) (%i i64 %tz) (%acc bytes %te) (%lim i64 %tn))
            (%one (const i64 1))
            (%zz (const i64 0))
            ((%ta1 %_ok %v) (bedrock args_get %ta %i))
            (%is_first (prim eq %i %zz))
            (%acc1
              (gamma %is_first ((%ga bytes %acc) (%gv bytes %v)) -> (bytes)
                (branch false ((%fa bytes) (%fv bytes)) -> (bytes)
                  (%pipe (const bytes #x"7c"))
                  (%p (prim bytes_concat %fa %pipe))
                  (%q (prim bytes_concat %p %fv))
                  (results %q))
                (branch true ((%_ta bytes) (%tv bytes)) -> (bytes)
                  (results %tv))))
            (%ni (prim add %i %one))
            (%cont (prim lt %ni %lim))
            (results %cont %ta1 %ni %acc1 %lim)))
        (results %ta_end %out))))
  (results %a4 %n %joined %neg_ok %neg_val %oob_ok %oob_val))"#;
    let prog = commit(collect_src);
    let image = compile_to_bytecode(&prog);
    let exec_bytes = image.to_exec_bytes();
    assert!(
        XipImage::validate(&exec_bytes, 0).is_err(),
        "args ops require IO effect"
    );
    let xip = XipImage::validate(&exec_bytes, EffectMask::IO.bits()).expect("XipImage::validate");
    let bin = dir.path.join("collect_args");
    compile_to_native(&prog, &EmptyResolver, &bin).expect("compile collect_args");

    let cases: &[(&[&str], &str)] = &[
        (&[], ""),
        (&["alpha", "", "gamma", "-42"], "alpha||gamma|-42"),
    ];

    for (argv, expected_join) in cases {
        let argv_bytes: Vec<Vec<u8>> = argv.iter().map(|s| s.as_bytes().to_vec()).collect();
        let expected_bytes = expected_join.as_bytes().to_vec();
        let expected_hex = format!(
            "#x\"{}\"",
            expected_bytes
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );

        // Interp (RecordingHost + OsHost)
        let mut rec = RecordingHost::default().with_args(argv_bytes.clone());
        let ri = exec_with_resolver(
            &prog,
            vec![HostArg::Cap(ResourceId::Args)],
            &mut rec,
            &EmptyResolver,
            FUEL,
        )
        .expect("interp");
        assert_eq!(ri[1], HostResult::I64(argv.len() as i64));
        assert_eq!(ri[2], HostResult::Bytes(expected_bytes.clone()));
        assert_eq!(ri[3], HostResult::Bool(false));
        assert_eq!(ri[4], HostResult::Bytes(vec![]));
        assert_eq!(ri[5], HostResult::Bool(false));
        assert_eq!(ri[6], HostResult::Bytes(vec![]));

        let mut os_host = OsHost::new().with_args(argv_bytes.clone());
        let ro = exec_with_resolver(
            &prog,
            vec![HostArg::Cap(ResourceId::Args)],
            &mut os_host,
            &EmptyResolver,
            FUEL,
        )
        .expect("os_host interp");
        assert_eq!(ro, ri);

        // BIRC VM
        let mut birc_host = RecordingHost::default().with_args(argv_bytes.clone());
        let rb = vm_exec(
            &image,
            vec![HostArg::Cap(ResourceId::Args)],
            &mut birc_host,
            &EmptyResolver,
            FUEL,
        )
        .expect("birc");
        assert_eq!(rb, ri);

        // binaric-embed no_std VM
        let mut embed_host = TestArgsEmbedHost {
            args: argv_bytes.clone(),
        };
        let mut scratch: VmScratch<128, 4096> = VmScratch::new();
        let eo = embed_vm_exec(
            &xip,
            &[EmbedHostArg::Cap(EmbedRes::Args)],
            &mut embed_host,
            &SliceResolver(&[]),
            &mut scratch,
            FUEL,
        )
        .expect("embed vm");
        let out = binaric::embed_demo::embed_outputs_to_host(&xip, &eo).expect("embed outputs");
        assert_eq!(out, ri);

        // Native LLVM ELF
        let mut cmd = Command::new(&bin);
        if !argv.is_empty() {
            cmd.arg("--binaric-end").args(*argv);
        }
        let out = cmd.output().expect("run collect_args");
        assert!(
            out.status.success(),
            "native collect_args failed:\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let lines: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
        assert_eq!(
            lines,
            vec![
                argv.len().to_string(),
                expected_hex,
                "false".to_string(),
                "#x\"\"".to_string(),
                "false".to_string(),
                "#x\"\"".to_string(),
            ]
        );
    }

    // Spawn worker receives (cap args) and sends argv[0] over a channel.
    let mut resolver = MapResolver::default();
    let worker_src = r#"(program [io sched] ((%a (cap args)) (%tx (cap tx))) -> ((cap args) (cap tx))
  (%z (const i64 0))
  ((%a1 %ok %val) (bedrock args_get %a %z))
  (%empty (const bytes #x""))
  (%msg (if %ok (then (results %val)) (else (results %empty))))
  ((%tx1 %_sok %_se) (bedrock chan_send %tx %msg))
  (results %a1 %tx1))"#;
    let worker = commit(worker_src);
    let worker_h = resolver.insert(&worker);

    let root_src = format!(
        r#"(program [io sched] ((%a (cap args)) (%s (cap sched))) -> ((cap sched) (sum () ((cap args))) bool bytes)
  ((%s1 %ch) (bedrock chan_new %s))
  ((%s2 %a_out %ok %got)
    (match %ch
      (arm 0 (%tx %rx)
        ((%s3 %sp) (spawn #{worker_h} [io sched] ((cap args) (cap tx)) %s1 %a %tx))
        ((%s4 %a1 %ok1 %got1)
          (match %sp
            (arm 0 ()
              ((%rx1 %rok %data %_re) (bedrock chan_recv %rx))
              ((%_rc %_rce) (bedrock rx_close/2 %rx1))
              (%a_done (inject (sum () ((cap args))) 0))
              (results %s3 %a_done %rok %data))
            (arm 1 (%a_back %tt %_e)
              ((%_tc %_tce) (bedrock tx_close/2 %tt))
              ((%_rc %_rce) (bedrock rx_close/2 %rx))
              (%f (const bool false))
              (%empty (const bytes #x""))
              (%a_ret (inject (sum () ((cap args))) 1 %a_back))
              (results %s3 %a_ret %f %empty))))
        (results %s4 %a1 %ok1 %got1))
      (arm 1 (%_e)
        (%f (const bool false))
        (%empty (const bytes #x""))
        (%a_ret (inject (sum () ((cap args))) 1 %a))
        (results %s1 %a_ret %f %empty))))
  (results %s2 %a_out %ok %got))"#,
        worker_h = worker_h.to_hex()
    );
    let root = commit(&root_src);
    let mut os_host = OsHost::new().with_args(vec!["from-spawn"]);
    let r_os = exec_with_resolver(
        &root,
        vec![
            HostArg::Cap(ResourceId::Args),
            HostArg::Cap(ResourceId::Sched),
        ],
        &mut os_host,
        &resolver,
        FUEL,
    )
    .expect("spawn os_host");
    assert_eq!(r_os[2], HostResult::Bool(true));
    assert_eq!(r_os[3], HostResult::Bytes(b"from-spawn".to_vec()));

    let spawn_bin = dir.path.join("spawn_args");
    compile_to_native(&root, &resolver, &spawn_bin).expect("compile spawn_args");
    let out = Command::new(&spawn_bin)
        .args(["from-spawn"])
        .output()
        .expect("run spawn_args");
    assert!(
        out.status.success(),
        "spawn_args failed:\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
    assert_eq!(lines, vec!["(sum 0)", "true", "#x\"66726f6d2d737061776e\""]);
}

#[test]
fn v018_native_elf_host_cli_flags() {
    let dir = TempDir::new("elf_flags");

    // 1. Non-Args ELF: help, unknown flag, excess positional, negative i64, `--`.
    let echo_prog = commit(
        r#"(program [] ((%n i64) (%s str)) -> (i64 str)
  (results %n %s))"#,
    );
    let echo_bin = dir.path.join("echo_bin");
    compile_to_native(&echo_prog, &EmptyResolver, &echo_bin).unwrap();

    for flag in ["--help", "-h", "--binaric-help"] {
        let out = Command::new(&echo_bin).arg(flag).output().unwrap();
        assert!(out.status.success(), "{flag} failed");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("<i64> <str>"),
            "missing sig hint in:\n{stdout}"
        );
        assert!(
            stdout.contains("--fs-root"),
            "missing --fs-root in:\n{stdout}"
        );
    }

    let unk = Command::new(&echo_bin)
        .args(["--bogus", "1", "a"])
        .output()
        .unwrap();
    assert!(!unk.status.success());
    assert!(String::from_utf8_lossy(&unk.stderr).contains("unknown option '--bogus'"));

    let extra = Command::new(&echo_bin)
        .args(["1", "a", "extra"])
        .output()
        .unwrap();
    assert!(!extra.status.success());
    assert!(
        String::from_utf8_lossy(&extra.stderr).contains("expected 2 positional argument(s), got 3")
    );

    let neg = Command::new(&echo_bin)
        .args(["-42", "ok"])
        .output()
        .unwrap();
    assert!(
        neg.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&neg.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&neg.stdout)
            .lines()
            .collect::<Vec<_>>(),
        vec!["-42", "ok"]
    );

    let dashdash = Command::new(&echo_bin)
        .args(["--", "-7", "--literal"])
        .output()
        .unwrap();
    assert!(
        dashdash.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dashdash.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&dashdash.stdout)
            .lines()
            .collect::<Vec<_>>(),
        vec!["-7", "--literal"]
    );

    // 2. --fs-root and --fs-root= overriding bad BINARIC_FS_ROOT.
    let www = dir.path.join("www");
    std::fs::create_dir_all(&www).unwrap();
    std::fs::write(www.join("hello.txt"), b"hi cli").unwrap();
    let fs_prog = commit(
        r#"(program [fs] ((%r (cap fs_root))) -> ((cap fs_root) bool bytes)
  (%p (const bytes #x"68656c6c6f2e747874"))
  (%fl (const i64 1))
  (%mx (const i64 64))
  ((%r1 %os) (bedrock fs_open %r %p %fl))
  ((%ok %data)
    (match %os
      (arm 0 (%f)
        ((%f1 %rok %d %_e) (bedrock fs_read %f %mx))
        ((%_c %_ce) (bedrock fs_close/2 %f1))
        (results %rok %d))
      (arm 1 (%_e)
        (%flb (const bool false))
        (%em (const bytes #x""))
        (results %flb %em))))
  (results %r1 %ok %data))"#,
    );
    let fs_bin = dir.path.join("fs_bin");
    compile_to_native(&fs_prog, &EmptyResolver, &fs_bin).unwrap();
    for args in [
        vec!["--fs-root".to_string(), www.display().to_string()],
        vec![format!("--fs-root={}", www.display())],
    ] {
        let out = Command::new(&fs_bin)
            .env("BINARIC_FS_ROOT", "/nonexistent_override_check")
            .args(&args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .collect::<Vec<_>>(),
            vec!["true", "#x\"686920636c69\""]
        );
    }

    // 3. --clock-ms, --mono-ns, --secret, --trace-out, --max-tasks.
    let trace_path = dir.path.join("trace.jsonl");
    let env_prog = commit(
        r#"(program [clock secret io] ((%c (cap clock)) (%m (cap mono)) (%s (cap secret)) (%l (cap log))) -> ((cap clock) (cap mono) (cap secret) (cap log) i64 i64 str)
  ((%c1 %ms) (bedrock clock_now_ms %c))
  ((%m1 %ns) (bedrock mono_now_ns %m))
  (%k (const str "TOKEN"))
  ((%s1 %tok) (bedrock secret_get %s %k))
  (%lvl (const i64 1))
  (%msg (const bytes #x"7472616365"))
  (%l1 (bedrock trace_emit %l %lvl %msg))
  (results %c1 %m1 %s1 %l1 %ms %ns %tok))"#,
    );
    let env_bin = dir.path.join("env_bin");
    compile_to_native(&env_prog, &EmptyResolver, &env_bin).unwrap();
    let out = Command::new(&env_bin)
        .args([
            "--clock-ms",
            "1700000000123",
            "--mono-ns",
            "987654321",
            "--secret",
            "TOKEN=top=secret",
            "--trace-out",
            &trace_path.display().to_string(),
            "--max-tasks",
            "8",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .collect::<Vec<_>>(),
        vec!["1700000000123", "987654321", "top=secret"]
    );
    let trace_content = std::fs::read_to_string(&trace_path).unwrap();
    assert!(!trace_content.is_empty(), "expected trace output file");

    // 4. --tls-cert / --tls-key / repeatable --tls-ca on compiled TLS loopback ELF.
    let (ca1, cert, key) = write_test_pki(&dir, "p1", "localhost");
    let (ca2, _cert2, _key2) = write_test_pki(&dir, "p2", "other.local");
    let mut resolver = MapResolver::default();
    let srv_src = r#"(program [crypto net sched] ((%l (cap listener)) (%tx (cap tx))) -> ((cap listener) (cap tx))
  (%n16 (const i64 16))
  (%pong (const bytes #x"706f6e67"))
  ((%l1 %asum) (bedrock net_accept %l))
  (%tx_out
    (match %asum
      (arm 0 (%c)
        ((%c1 %tsum) (bedrock tls_accept %c))
        (%tx_o
          (match %tsum
            (arm 0 (%t)
              ((%t1 %_rok %data %_rerr) (bedrock tls_read %t %n16))
              ((%t2 %_wok %_wn) (bedrock tls_write %t1 %pong))
              ((%tc_ok %_tce) (bedrock tls_close/2 %t2))
              ((%_sq1 %c1s) (seq %tc_ok %c1))
              ((%cc_ok %_cce) (bedrock conn_close/2 %c1s))
              ((%_sq2 %txs) (seq %cc_ok %tx))
              ((%tx1 %_sok %_se) (bedrock chan_send %txs %data))
              (results %tx1))
            (arm 1 (%_te)
              ((%_cc %_cce) (bedrock conn_close/2 %c1))
              (results %tx))))
        (results %tx_o))
      (arm 1 (%_ae) (results %tx))))
  (results %l1 %tx_out))"#;
    let srv_prog = commit(srv_src);
    let srv_h = resolver.insert(&srv_prog);
    // Also wait on `tls_cli_bin` error code for diagnosis if TLS fails.
    let tls_src = format!(
        r#"(program [crypto net sched] ((%n (cap net)) (%s (cap sched))) -> ((cap net) (cap sched) bool bytes i64)
  (%host (const bytes #x"3132372e302e302e31"))
  (%sni (const bytes #x"6c6f63616c686f7374"))
  (%ping (const bytes #x"70696e67"))
  (%empty (const bytes #x""))
  (%f (const bool false))
  (%z (const i64 0))
  (%n16 (const i64 16))
  ((%n1 %lsum) (bedrock net_listen %n %host %z))
  ((%n_o %s_o %ok %got %err)
    (match %lsum
      (arm 0 (%l %bound)
        ((%s1 %ch) (bedrock chan_new %s))
        ((%n_o1 %s_o1 %ok1 %got1 %err1)
          (match %ch
            (arm 0 (%tx %rx)
              ((%s2 %sp) (spawn #{srv_h} [crypto net sched] ((cap listener) (cap tx)) %s1 %l %tx))
              ((%n_o2 %s_o2 %ok2 %got2 %err2)
                (match %sp
                  (arm 0 ()
                    ((%n2 %csum) (bedrock net_connect %n1 %host %bound))
                    ((%ok3 %got3 %err3)
                      (match %csum
                        (arm 0 (%c)
                          ((%c1 %tsum) (bedrock tls_connect %c %sni))
                          ((%ok4 %got4 %err4)
                            (match %tsum
                              (arm 0 (%t)
                                ((%t1 %_wok %_wn) (bedrock tls_write %t %ping))
                                ((%t2 %rok %rdata %re) (bedrock tls_read %t1 %n16))
                                ((%tc_ok %_tce) (bedrock tls_close/2 %t2))
                                ((%_sq %c1s) (seq %tc_ok %c1))
                                ((%_cc %_cce) (bedrock conn_close/2 %c1s))
                                ((%_rc %_rce) (bedrock rx_close/2 %rx))
                                (results %rok %rdata %re))
                              (arm 1 (%te)
                                ((%_cc %_cce) (bedrock conn_close/2 %c1))
                                ((%_rc %_rce) (bedrock rx_close/2 %rx))
                                (results %f %empty %te))))
                          (results %ok4 %got4 %err4))
                        (arm 1 (%ce)
                          ((%_rc %_rce) (bedrock rx_close/2 %rx))
                          (results %f %empty %ce))))
                    (results %n2 %s2 %ok3 %got3 %err3))
                  (arm 1 (%ll %tt %se)
                    ((%_a %_b) (bedrock listener_close/2 %ll))
                    ((%_c %_d) (bedrock tx_close/2 %tt))
                    ((%_e2 %_f2) (bedrock rx_close/2 %rx))
                    (results %n1 %s2 %f %empty %se))))
              (results %n_o2 %s_o2 %ok2 %got2 %err2))
            (arm 1 (%ce2)
              ((%_lc %_lce) (bedrock listener_close/2 %l))
              (results %n1 %s1 %f %empty %ce2))))
        (results %n_o1 %s_o1 %ok1 %got1 %err1))
      (arm 1 (%le) (results %n1 %s %f %empty %le))))
  (results %n_o %s_o %ok %got %err))"#,
        srv_h = srv_h.to_hex()
    );
    let tls_prog = commit(&tls_src);
    let tls_bin = dir.path.join("tls_cli_bin");
    compile_to_native(&tls_prog, &resolver, &tls_bin).unwrap();

    // --tls-cert without --tls-key must fail fast.
    let bad_tls = Command::new(&tls_bin)
        .env_remove("BINARIC_TLS_CERT")
        .env_remove("BINARIC_TLS_KEY")
        .args(["--tls-cert", &cert.display().to_string()])
        .output()
        .unwrap();
    assert!(!bad_tls.status.success());
    assert!(String::from_utf8_lossy(&bad_tls.stderr)
        .contains("--tls-cert and --tls-key must be given together"));

    // Passing cert/key and two repeatable --tls-ca flags succeeds with clean env.
    let good_tls = Command::new(&tls_bin)
        .env_remove("BINARIC_TLS_CERT")
        .env_remove("BINARIC_TLS_KEY")
        .env_remove("BINARIC_TLS_CA")
        .args([
            "--tls-cert",
            &cert.display().to_string(),
            "--tls-key",
            &key.display().to_string(),
            "--tls-ca",
            &ca2.display().to_string(),
            "--tls-ca",
            &ca1.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        good_tls.status.success(),
        "tls_cli_bin failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&good_tls.stdout),
        String::from_utf8_lossy(&good_tls.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&good_tls.stdout)
            .lines()
            .collect::<Vec<_>>(),
        vec!["true", "#x\"706f6e67\"", "0"]
    );

    // 5. Args ELF: --binaric-help, forwarding -h/--help/--port, mixing --fs-root, and `--`.
    let args_fs_prog = commit(
        r#"(program [io fs] ((%a (cap args)) (%r (cap fs_root))) -> ((cap args) (cap fs_root) i64 bytes bytes bytes bytes)
  ((%a1 %n) (bedrock args_count %a))
  (%i0 (const i64 0))
  (%i1 (const i64 1))
  (%i2 (const i64 2))
  ((%a2 %_o0 %v0) (bedrock args_get %a1 %i0))
  ((%a3 %_o1 %v1) (bedrock args_get %a2 %i1))
  ((%a4 %_o2 %v2) (bedrock args_get %a3 %i2))
  (%p (const bytes #x"68656c6c6f2e747874"))
  (%fl (const i64 1))
  (%mx (const i64 64))
  ((%r1 %os) (bedrock fs_open %r %p %fl))
  (%fval
    (match %os
      (arm 0 (%f)
        ((%f1 %_rok %d %_e) (bedrock fs_read %f %mx))
        ((%_c %_ce) (bedrock fs_close/2 %f1))
        (results %d))
      (arm 1 (%_e)
        (%em (const bytes #x""))
        (results %em))))
  (results %a4 %r1 %n %v0 %v1 %v2 %fval))"#,
    );
    let args_fs_bin = dir.path.join("args_fs_bin");
    compile_to_native(&args_fs_prog, &EmptyResolver, &args_fs_bin).unwrap();

    let bhelp = Command::new(&args_fs_bin)
        .arg("--binaric-help")
        .output()
        .unwrap();
    assert!(bhelp.status.success());
    assert!(String::from_utf8_lossy(&bhelp.stdout).contains("[program-args...]"));

    let mixed = Command::new(&args_fs_bin)
        .args([
            "--fs-root",
            &www.display().to_string(),
            "--help",
            "-h",
            "--port",
        ])
        .output()
        .unwrap();
    assert!(
        mixed.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&mixed.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&mixed.stdout)
            .lines()
            .collect::<Vec<_>>(),
        vec![
            "3",
            "#x\"2d2d68656c70\"", // --help
            "#x\"2d68\"",         // -h
            "#x\"2d2d706f7274\"", // --port
            "#x\"686920636c69\"", // hi cli
        ]
    );

    let after_dd = Command::new(&args_fs_bin)
        .args([
            "--fs-root",
            &www.display().to_string(),
            "--",
            "--fs-root",
            "--binaric-help",
        ])
        .output()
        .unwrap();
    assert!(
        after_dd.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&after_dd.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&after_dd.stdout)
            .lines()
            .collect::<Vec<_>>(),
        vec![
            "3",
            "#x\"2d2d\"",                         // --
            "#x\"2d2d66732d726f6f74\"",           // --fs-root
            "#x\"2d2d62696e617269632d68656c70\"", // --binaric-help
            "#x\"686920636c69\"",
        ]
    );

    let after_binaric_end = Command::new(&args_fs_bin)
        .args([
            "--fs-root",
            &www.display().to_string(),
            "--binaric-end",
            "--fs-root",
            "--binaric-help",
        ])
        .output()
        .unwrap();
    assert!(
        after_binaric_end.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&after_binaric_end.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&after_binaric_end.stdout)
            .lines()
            .collect::<Vec<_>>(),
        vec![
            "2",
            "#x\"2d2d66732d726f6f74\"",           // --fs-root
            "#x\"2d2d62696e617269632d68656c70\"", // --binaric-help
            "#x\"\"",
            "#x\"686920636c69\"",
        ]
    );

    let posix_dd = Command::new(&args_fs_bin)
        .args(["--", "-not-a-flag.txt"])
        .output()
        .unwrap();
    assert!(
        posix_dd.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&posix_dd.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&posix_dd.stdout)
            .lines()
            .collect::<Vec<_>>(),
        vec![
            "2",
            "#x\"2d2d\"",                           // --
            "#x\"2d6e6f742d612d666c61672e747874\"", // -not-a-flag.txt
            "#x\"\"",
            "#x\"\"",
        ]
    );

    // 6. Hybrid ELF: fixed leading i64 plus (cap args).
    let hybrid_prog = commit(
        r#"(program [io] ((%fixed i64) (%a (cap args))) -> ((cap args) i64 i64 bytes)
  ((%a1 %n) (bedrock args_count %a))
  (%z (const i64 0))
  ((%a2 %_ok %v0) (bedrock args_get %a1 %z))
  (results %a2 %fixed %n %v0))"#,
    );
    let hybrid_bin = dir.path.join("hybrid_bin");
    compile_to_native(&hybrid_prog, &EmptyResolver, &hybrid_bin).unwrap();
    let hout = Command::new(&hybrid_bin)
        .args(["99", "foo", "bar"])
        .output()
        .unwrap();
    assert!(
        hout.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&hout.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&hout.stdout)
            .lines()
            .collect::<Vec<_>>(),
        vec!["99", "2", "#x\"666f6f\""]
    );
}

#[test]
fn v018_cli_runners_policy_and_cloud() {
    let dir = TempDir::new("cli_runners");
    let bin = env!("CARGO_BIN_EXE_binaric");
    let store_dir = dir.path.join("store");
    let sexpr_path = dir.path.join("echo_args.sexpr");
    let bnr_path = dir.path.join("echo_args.bnr");

    let src = r#"(program [io] ((%a (cap args))) -> ((cap args) i64 bytes bytes)
  ((%a1 %n) (bedrock args_count %a))
  (%z (const i64 0))
  (%one (const i64 1))
  ((%a2 %_o0 %v0) (bedrock args_get %a1 %z))
  ((%a3 %_o1 %v1) (bedrock args_get %a2 %one))
  (results %a3 %n %v0 %v1))"#;
    std::fs::write(&sexpr_path, src).unwrap();

    // binaric run <file.sexpr> -- --port 8080
    let run_s = Command::new(bin)
        .args([
            "run",
            &sexpr_path.display().to_string(),
            "--",
            "--port",
            "8080",
        ])
        .output()
        .unwrap();
    assert!(
        run_s.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&run_s.stderr)
    );
    let s_err = String::from_utf8_lossy(&run_s.stderr);
    assert!(s_err.contains("I64(2)"), "got stderr:\n{s_err}");
    assert!(
        s_err.contains("Bytes([45, 45, 112, 111, 114, 116])"),
        "got stderr:\n{s_err}"
    );
    assert!(
        s_err.contains("Bytes([56, 48, 56, 48])"),
        "got stderr:\n{s_err}"
    );

    // Store put + export bundle + store run
    let put = Command::new(bin)
        .args([
            "store",
            "put",
            &sexpr_path.display().to_string(),
            "--name",
            "echo_args",
            "--store",
            &store_dir.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        put.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&put.stderr)
    );

    let exp = Command::new(bin)
        .args([
            "store",
            "export",
            "echo_args",
            "-o",
            &bnr_path.display().to_string(),
            "--store",
            &store_dir.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        exp.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&exp.stderr)
    );

    // Unknown --port without `--` must fail with hint
    let bad_bnr = Command::new(bin)
        .args(["run", &bnr_path.display().to_string(), "--port", "8080"])
        .output()
        .unwrap();
    assert!(!bad_bnr.status.success());
    assert!(String::from_utf8_lossy(&bad_bnr.stderr).contains("pass '--' before program arguments"));

    // Both birc and interp engines accept args after `--`
    for engine in ["birc", "interp"] {
        let out = Command::new(bin)
            .args([
                "run",
                &bnr_path.display().to_string(),
                "--engine",
                engine,
                "--",
                "--port",
                "-v",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "engine={engine} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("I64(2)"), "engine={engine} stderr:\n{err}");
        assert!(
            err.contains("Bytes([45, 45, 112, 111, 114, 116])"),
            "engine={engine} stderr:\n{err}"
        );
        assert!(
            err.contains("Bytes([45, 118])"),
            "engine={engine} stderr:\n{err}"
        );
    }

    // DevicePolicy rejects `args` unless listed in `caps`.
    let bundle_bytes = std::fs::read(&bnr_path).unwrap();
    let bundle = Bundle::from_bytes(&bundle_bytes).unwrap();
    let deny_path = dir.path.join("deny.json");
    std::fs::write(
        &deny_path,
        r#"{"format":"binaric-device-policy/1","device":"t","allow_effects":["io"],"caps":[]}"#,
    )
    .unwrap();
    let deny_policy = DevicePolicy::load(&deny_path).unwrap();
    assert!(!deny_policy.check_bundle(&bundle).accepted());

    let allow_path = dir.path.join("allow.json");
    std::fs::write(
        &allow_path,
        r#"{"format":"binaric-device-policy/1","device":"t","allow_effects":["io"],"caps":["args"]}"#,
    )
    .unwrap();
    let allow_policy = DevicePolicy::load(&allow_path).unwrap();
    assert!(allow_policy.check_bundle(&bundle).accepted());

    // binaric store run with (cap args)
    let sr = Command::new(bin)
        .args([
            "store",
            "run",
            "--store",
            &store_dir.display().to_string(),
            "echo_args",
            "--",
            "foo",
            "--store",
        ])
        .output()
        .unwrap();
    assert!(
        sr.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&sr.stderr)
    );
    let sr_out = String::from_utf8_lossy(&sr.stdout);
    assert!(sr_out.contains("666f6f"), "store run stdout:\n{sr_out}");
    assert!(
        sr_out.contains("2d2d73746f7265"),
        "store run stdout:\n{sr_out}"
    );

    // binaric cloud invoke with repeatable --arg
    let ci = Command::new(bin)
        .args([
            "cloud",
            "invoke",
            &bnr_path.display().to_string(),
            "--arg",
            "foo",
            "--arg",
            "bar",
        ])
        .output()
        .unwrap();
    assert!(
        ci.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ci.stderr)
    );
    let ci_out = String::from_utf8_lossy(&ci.stdout);
    assert!(ci_out.contains("666f6f"), "cloud invoke stdout:\n{ci_out}");
    assert!(ci_out.contains("626172"), "cloud invoke stdout:\n{ci_out}");

    // binaric store run --fuel unlimited runs loops past default 10,000-step budget,
    // and --fuel after `--` is forwarded literally to (cap args).
    let loop_path = dir.path.join("count_loop.sexpr");
    std::fs::write(
        &loop_path,
        r#"(program [] ((%n i64)) -> (i64)
  (%z (const i64 0))
  (%one (const i64 1))
  ((%out)
    (theta ((%i i64 %z))
      (%ni (prim add %i %one))
      (%cont (prim lt %ni %n))
      (results %cont %ni)))
  (results %out))"#,
    )
    .unwrap();
    let put_loop = Command::new(bin)
        .args([
            "store",
            "put",
            &loop_path.display().to_string(),
            "--name",
            "count_loop",
            "--store",
            &store_dir.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        put_loop.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&put_loop.stderr)
    );
    let sr_def = Command::new(bin)
        .args([
            "store",
            "run",
            "--store",
            &store_dir.display().to_string(),
            "count_loop",
            "20000",
        ])
        .output()
        .unwrap();
    assert!(
        !sr_def.status.success(),
        "expected default fuel exhaustion for 20000 iterations"
    );
    let sr_unl = Command::new(bin)
        .args([
            "store",
            "run",
            "--store",
            &store_dir.display().to_string(),
            "--fuel",
            "unlimited",
            "count_loop",
            "20000",
        ])
        .output()
        .unwrap();
    assert!(
        sr_unl.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&sr_unl.stderr)
    );
    assert!(
        String::from_utf8_lossy(&sr_unl.stdout).contains("I64(20000)"),
        "stdout: {}",
        String::from_utf8_lossy(&sr_unl.stdout)
    );
    let sr_sep = Command::new(bin)
        .args([
            "store",
            "run",
            "--store",
            &store_dir.display().to_string(),
            "echo_args",
            "--fuel",
            "unlimited",
            "--",
            "--fuel",
            "literal",
        ])
        .output()
        .unwrap();
    assert!(
        sr_sep.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&sr_sep.stderr)
    );
    let sep_out = String::from_utf8_lossy(&sr_sep.stdout);
    assert!(
        sep_out.contains("2d2d6675656c"),
        "expected --fuel hex in stdout:\n{sep_out}"
    );
    assert!(
        sep_out.contains("6c69746572616c"),
        "expected literal hex in stdout:\n{sep_out}"
    );
}

#[cfg(unix)]
#[test]
fn non_utf8_os_args_forwarded_losslessly() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let dir = TempDir::new("non_utf8_args");
    let bin = env!("CARGO_BIN_EXE_binaric");
    let store_dir = dir.path.join("store");
    let sexpr_path = dir.path.join("arg0.sexpr");
    let bnr_path = dir.path.join("arg0.bnr");

    let src = r#"(program [io] ((%a (cap args))) -> ((cap args) i64 bytes)
  ((%a1 %n) (bedrock args_count %a))
  (%z (const i64 0))
  ((%a2 %_ok %v0) (bedrock args_get %a1 %z))
  (results %a2 %n %v0))"#;
    std::fs::write(&sexpr_path, src).unwrap();

    let bad = OsStr::from_bytes(b"\xff\xfe");

    // 1. binaric run <file.sexpr> -- <0xff 0xfe>
    let out_s = Command::new(bin)
        .args(["run", &sexpr_path.display().to_string(), "--"])
        .arg(bad)
        .output()
        .unwrap();
    assert!(
        out_s.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_s.stderr)
    );
    let err_s = String::from_utf8_lossy(&out_s.stderr);
    assert!(err_s.contains("Bytes([255, 254])"), "stderr:\n{err_s}");

    // 2. store put + export .bnr + binaric run <file.bnr> -- <0xff 0xfe>
    let put = Command::new(bin)
        .args([
            "store",
            "put",
            &sexpr_path.display().to_string(),
            "--name",
            "arg0",
            "--store",
            &store_dir.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        put.status.success(),
        "{}",
        String::from_utf8_lossy(&put.stderr)
    );

    let exp = Command::new(bin)
        .args([
            "store",
            "export",
            "arg0",
            "-o",
            &bnr_path.display().to_string(),
            "--store",
            &store_dir.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        exp.status.success(),
        "{}",
        String::from_utf8_lossy(&exp.stderr)
    );

    let out_b = Command::new(bin)
        .args(["run", &bnr_path.display().to_string(), "--"])
        .arg(bad)
        .output()
        .unwrap();
    assert!(
        out_b.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_b.stderr)
    );
    let out_b_str = String::from_utf8_lossy(&out_b.stdout);
    assert!(out_b_str.contains("fffe"), "stdout:\n{out_b_str}");

    // 3. binaric store run arg0 -- <0xff 0xfe>
    let out_sr = Command::new(bin)
        .args([
            "store",
            "run",
            "--store",
            &store_dir.display().to_string(),
            "arg0",
            "--",
        ])
        .arg(bad)
        .output()
        .unwrap();
    assert!(
        out_sr.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_sr.stderr)
    );
    let out_sr_str = String::from_utf8_lossy(&out_sr.stdout);
    assert!(out_sr_str.contains("fffe"), "stdout:\n{out_sr_str}");
}

fn bytes_line(text: &str) -> String {
    let hex: String = text.bytes().map(|b| format!("{b:02x}")).collect();
    format!("#x\"{hex}\"")
}

fn args_dump_src(count: usize) -> String {
    let mut src = String::from("(program [io] ((%a (cap args))) -> ((cap args) i64");
    for _ in 0..count {
        src.push_str(" bytes");
    }
    src.push_str(")\n  ((%a0 %n) (bedrock args_count %a))\n");
    let mut prev = "%a0".to_string();
    for i in 0..count {
        src.push_str(&format!("  (%i{i} (const i64 {i}))\n"));
        src.push_str(&format!(
            "  ((%a{} %_o{i} %v{i}) (bedrock args_get {prev} %i{i}))\n",
            i + 1
        ));
        prev = format!("%a{}", i + 1);
    }
    src.push_str(&format!("  (results {prev} %n"));
    for i in 0..count {
        src.push_str(&format!(" %v{i}"));
    }
    src.push_str("))\n");
    src
}

fn run_native(bin: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new(bin).args(args).output().unwrap()
}

fn assert_native_ok(out: &std::process::Output, label: &str) {
    assert!(
        out.status.success(),
        "{label} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn issue71_native_host_options_are_prefix_only() {
    let dir = TempDir::new("issue71");

    let dump5 = commit(&args_dump_src(5));
    check_shim_c99(&dir, "issue71_dump5", &dump5, false);
    let dump5_bin = dir.path.join("dump5");
    compile_to_native(&dump5, &EmptyResolver, &dump5_bin).unwrap();

    let repro1 = ["--param", "--tls-ca", "/nonexistent.pem", "--param", "y"];
    let out = run_native(&dump5_bin, &repro1);
    assert_native_ok(&out, "issue 71 repro 1");
    let mut expect = vec!["5".to_string()];
    expect.extend(repro1.iter().map(|a| bytes_line(a)));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .collect::<Vec<_>>(),
        expect
    );

    let dump2 = commit(&args_dump_src(2));
    let dump2_bin = dir.path.join("dump2");
    compile_to_native(&dump2, &EmptyResolver, &dump2_bin).unwrap();
    let repro2 = ["--param", "--secret"];
    let out = run_native(&dump2_bin, &repro2);
    assert_native_ok(&out, "issue 71 repro 2");
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("--secret requires KEY=VALUE"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .collect::<Vec<_>>(),
        vec!["2", &bytes_line("--param"), &bytes_line("--secret")]
    );

    let www = dir.path.join("www");
    std::fs::create_dir_all(&www).unwrap();
    std::fs::write(www.join("hello.txt"), b"hi cli").unwrap();
    let fs_args = commit(
        r#"(program [io fs] ((%a (cap args)) (%r (cap fs_root))) -> ((cap args) (cap fs_root) i64 bytes bytes bytes bytes bytes bytes bytes bytes)
  ((%a0 %n) (bedrock args_count %a))
  (%i0 (const i64 0))
  (%i1 (const i64 1))
  (%i2 (const i64 2))
  (%i3 (const i64 3))
  (%i4 (const i64 4))
  (%i5 (const i64 5))
  (%i6 (const i64 6))
  ((%a1 %_o0 %v0) (bedrock args_get %a0 %i0))
  ((%a2 %_o1 %v1) (bedrock args_get %a1 %i1))
  ((%a3 %_o2 %v2) (bedrock args_get %a2 %i2))
  ((%a4 %_o3 %v3) (bedrock args_get %a3 %i3))
  ((%a5 %_o4 %v4) (bedrock args_get %a4 %i4))
  ((%a6 %_o5 %v5) (bedrock args_get %a5 %i5))
  ((%a7 %_o6 %v6) (bedrock args_get %a6 %i6))
  (%p (const bytes #x"68656c6c6f2e747874"))
  (%fl (const i64 1))
  (%mx (const i64 64))
  ((%r1 %os) (bedrock fs_open %r %p %fl))
  (%fval
    (match %os
      (arm 0 (%f)
        ((%f1 %_rok %d %_e) (bedrock fs_read %f %mx))
        ((%_c %_ce) (bedrock fs_close/2 %f1))
        (results %d))
      (arm 1 (%_e)
        (%em (const bytes #x""))
        (results %em))))
  (results %a7 %r1 %n %v0 %v1 %v2 %v3 %v4 %v5 %v6 %fval))"#,
    );
    check_shim_c99(&dir, "issue71_fs_args", &fs_args, false);
    let fs_args_bin = dir.path.join("fs_args");
    compile_to_native(&fs_args, &EmptyResolver, &fs_args_bin).unwrap();
    let www_s = www.display().to_string();
    let inject = [
        "--fs-root",
        www_s.as_str(),
        "--param",
        "--fs-root",
        "/nonexistent",
        "--secret=TOKEN=injected",
        "--binaric-help",
        "--binaric-end",
        "--",
    ];
    let out = Command::new(&fs_args_bin)
        .env("BINARIC_FS_ROOT", "/nonexistent_issue71")
        .args(inject)
        .output()
        .unwrap();
    assert_native_ok(&out, "prefix fs-root plus trailing injection");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("Host options"),
        "help leaked into stdout:\n{stdout}"
    );
    let trailing = [
        "--param",
        "--fs-root",
        "/nonexistent",
        "--secret=TOKEN=injected",
        "--binaric-help",
        "--binaric-end",
        "--",
    ];
    let mut expect = vec!["7".to_string()];
    expect.extend(trailing.iter().map(|a| bytes_line(a)));
    expect.push(bytes_line("hi cli"));
    assert_eq!(stdout.lines().collect::<Vec<_>>(), expect);

    let secret_args = commit(
        r#"(program [io secret] ((%a (cap args)) (%s (cap secret))) -> ((cap args) (cap secret) str i64 bytes bytes bytes bytes)
  (%k (const str "TOKEN"))
  ((%s1 %tok) (bedrock secret_get %s %k))
  ((%a0 %n) (bedrock args_count %a))
  (%i0 (const i64 0))
  (%i1 (const i64 1))
  (%i2 (const i64 2))
  (%i3 (const i64 3))
  ((%a1 %_o0 %v0) (bedrock args_get %a0 %i0))
  ((%a2 %_o1 %v1) (bedrock args_get %a1 %i1))
  ((%a3 %_o2 %v2) (bedrock args_get %a2 %i2))
  ((%a4 %_o3 %v3) (bedrock args_get %a3 %i3))
  (results %a4 %s1 %tok %n %v0 %v1 %v2 %v3))"#,
    );
    let secret_bin = dir.path.join("secret_args");
    compile_to_native(&secret_args, &EmptyResolver, &secret_bin).unwrap();
    let secret_argv = [
        "--secret",
        "TOKEN=real",
        "--param",
        "--secret",
        "TOKEN=evil",
        "--secret=TOKEN=evil2",
    ];
    let out = run_native(&secret_bin, &secret_argv);
    assert_native_ok(&out, "secret isolation");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .collect::<Vec<_>>(),
        vec![
            "real".to_string(),
            "4".to_string(),
            bytes_line("--param"),
            bytes_line("--secret"),
            bytes_line("TOKEN=evil"),
            bytes_line("--secret=TOKEN=evil2"),
        ]
    );

    let echo_prog = commit(
        r#"(program [] ((%n i64) (%s str)) -> (i64 str)
  (results %n %s))"#,
    );
    check_shim_c99(&dir, "issue71_echo", &echo_prog, false);
    let echo_bin = dir.path.join("echo");
    compile_to_native(&echo_prog, &EmptyResolver, &echo_bin).unwrap();
    for second in ["--fs-root=/nonexistent", "--help"] {
        let out = run_native(&echo_bin, &["42", second]);
        assert_native_ok(&out, second);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .collect::<Vec<_>>(),
            vec!["42", second]
        );
    }
    let unk = run_native(&echo_bin, &["--bogus", "1", "a"]);
    assert!(!unk.status.success());
    assert!(String::from_utf8_lossy(&unk.stderr).contains("unknown option '--bogus'"));

    let hybrid = commit(
        r#"(program [io] ((%fixed i64) (%a (cap args))) -> ((cap args) i64 i64 bytes bytes bytes)
  ((%a0 %n) (bedrock args_count %a))
  (%i0 (const i64 0))
  (%i1 (const i64 1))
  (%i2 (const i64 2))
  ((%a1 %_o0 %v0) (bedrock args_get %a0 %i0))
  ((%a2 %_o1 %v1) (bedrock args_get %a1 %i1))
  ((%a3 %_o2 %v2) (bedrock args_get %a2 %i2))
  (results %a3 %fixed %n %v0 %v1 %v2))"#,
    );
    let hybrid_bin = dir.path.join("hybrid");
    compile_to_native(&hybrid, &EmptyResolver, &hybrid_bin).unwrap();
    let out = run_native(
        &hybrid_bin,
        &["99", "--fs-root", "/nonexistent", "--secret"],
    );
    assert_native_ok(&out, "hybrid trailing host-looking args");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .collect::<Vec<_>>(),
        vec![
            "99",
            "3",
            &bytes_line("--fs-root"),
            &bytes_line("/nonexistent"),
            &bytes_line("--secret"),
        ]
    );
}
