//! v0.30: `blake3` (217), `sign_mldsa87_ctx` (218), `fs_lock` (219), `fs_sync_dir` (220),
//! `conn_shutdown` (221) and the exclusive-create flag of `fs_open`, on the interpreter, the
//! BIRC VM, the embedded VM and native ELF.

use binaric::bytecode::{compile_to_bytecode, vm_exec, BedrockExtOp};
use binaric::embed_demo::embed_outputs_to_host;
use binaric::hash::{canonicalize_and_hash, CommittedProgram, HASH_FORMAT_VERSION};
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult, InterpError, RecordingHost,
};
use binaric::ir::{
    fs_lock_mode_ok, BedrockId, CapLaw, EffectMask, KeyAlg, ResourceId, Type, CONN_SHUT_RD,
    CONN_SHUT_RDWR, CONN_SHUT_WR, FS_LOCK_EX, FS_LOCK_NONBLOCK, FS_LOCK_SHARED, FS_LOCK_UNLOCK,
    FS_O_EXCL, V030_BEDROCKS,
};
use binaric::llvm::{
    compile_to_native, emit_c_runtime_shim_with_crypto, emit_llvm_module, is_crypto_bedrock,
};
use binaric::os_host::OsHost;
use binaric::sexpr::{parse_program, print_program};
use binaric_crypto_rt::tls::{TlsConfig, TlsSession};
use binaric_crypto_rt::{mldsa87_keygen_from_seed, mldsa87_verify, KeyFlags};
use binaric_embed::{
    blake3_nostd, vm_exec as embed_vm_exec, EmbedError, EmbedHost, HostArg as EArg,
    KeyAlg as EKeyAlg, ResourceId as ERes, SliceResolver, VmScratch, XipImage,
};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::thread;
use std::time::{Duration, Instant};

const FUEL: u64 = 50_000_000;

// ---- plumbing --------------------------------------------------------------------------------

fn commit(src: &str) -> CommittedProgram {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}\n{src}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("check failed: {e}\n{src}"))
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("binaric_p54_{}_{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn file(&self, name: &str, data: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, data).unwrap();
        path
    }

    fn elf(&self, name: &str, prog: &CommittedProgram) -> PathBuf {
        let elf = self
            .0
            .join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
        compile_to_native(prog, &EmptyResolver, &elf).expect("compile_to_native");
        elf
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hex(bytes: &[u8]) -> String {
    let digits: String = bytes.iter().map(|x| format!("{x:02x}")).collect();
    format!("#x\"{digits}\"")
}

fn unhex(line: &str) -> Vec<u8> {
    let digits = line.trim_start_matches("#x\"").trim_end_matches('"');
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
        .collect()
}

/// The copy results, one per line, as a native ELF prints them.
fn lines(results: &[HostResult]) -> Vec<String> {
    let line = |r: &HostResult| match r {
        HostResult::I64(v) => Some(v.to_string()),
        HostResult::Bool(b) => Some(b.to_string()),
        HostResult::Bytes(b) => Some(hex(b)),
        HostResult::Cap(_) => None,
        other => panic!("{other:?}"),
    };
    results.iter().filter_map(line).collect()
}

fn cap(r: ResourceId) -> HostArg {
    HostArg::Cap(r)
}

fn bytes(b: &[u8]) -> HostArg {
    HostArg::Bytes(b.to_vec())
}

fn on_std(
    vm: bool,
    prog: &CommittedProgram,
    args: &[HostArg],
    host: &mut dyn HostEnv,
) -> Vec<String> {
    let out = if vm {
        vm_exec(
            &compile_to_bytecode(prog),
            args.to_vec(),
            host,
            &EmptyResolver,
            FUEL,
        )
        .expect("vm")
    } else {
        exec_with_resolver(prog, args.to_vec(), host, &EmptyResolver, FUEL).expect("interp")
    };
    lines(&out)
}

fn native_args(args: &[HostArg]) -> Vec<String> {
    let arg = |a: &HostArg| match a {
        HostArg::I64(v) => Some(v.to_string()),
        HostArg::Bytes(b) => Some(hex(b)),
        HostArg::Cap(_) => None,
        other => panic!("{other:?}"),
    };
    args.iter().filter_map(arg).collect()
}

fn stdout_lines(out: &Output) -> Vec<String> {
    assert!(out.status.success(), "{out:?}");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_string)
        .collect()
}

fn on_native(elf: &Path, root: Option<&Path>, args: &[HostArg]) -> Vec<String> {
    let mut cmd = Command::new(elf);
    if let Some(root) = root {
        cmd.arg("--fs-root").arg(root);
    }
    stdout_lines(&cmd.args(native_args(args)).output().expect("run elf"))
}

const OS_ENGINES: [&str; 3] = ["interp", "vm", "native"];

/// Runs on a real filesystem under `root`.
fn on_disk(
    engine: &str,
    prog: &CommittedProgram,
    elf: &Path,
    root: &Path,
    args: &[HostArg],
) -> Vec<String> {
    if engine == "native" {
        return on_native(elf, Some(root), args);
    }
    on_std(engine == "vm", prog, args, &mut OsHost::with_fs_root(root))
}

struct NoHost;

impl EmbedHost for NoHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
}

fn try_embed(
    prog: &CommittedProgram,
    args: &[EArg<'_>],
    fuel: u64,
) -> Result<Vec<String>, EmbedError> {
    let image = compile_to_bytecode(prog).to_exec_bytes();
    let xip = XipImage::validate(&image, u64::MAX).expect("embed accepts the image");
    let mut scratch: VmScratch<128, 8192> = VmScratch::new();
    let out = embed_vm_exec(
        &xip,
        args,
        &mut NoHost,
        &SliceResolver(&[]),
        &mut scratch,
        fuel,
    )?;
    Ok(lines(
        &embed_outputs_to_host(&xip, &out).expect("outputs convert"),
    ))
}

fn on_embed(prog: &CommittedProgram, args: &[EArg<'_>]) -> Vec<String> {
    try_embed(prog, args, FUEL).expect("embed")
}

/// One op on its entry cap, for the embedded VM.
fn single_op(effect: &str, cap: &str, arg: &str, op: &str) -> CommittedProgram {
    commit(&format!(
        "(program [{effect}] ((%c (cap {cap})) (%a {arg})) -> ((cap {cap}) bool i64)
  ((%c1 %ok %e) (bedrock {op} %c %a))
  (results %c1 %ok %e))"
    ))
}

// ---- registry, wire, shim --------------------------------------------------------------------

#[test]
fn registry_and_wire_codes_are_pinned() {
    assert_eq!(HASH_FORMAT_VERSION, 3);
    assert_eq!(BedrockId::ALL.len(), 238);
    assert!(BedrockId::ALL[..BedrockId::ALL.len() - 3].ends_with(&V030_BEDROCKS));
    let key = || Type::Cap(ResourceId::Key(KeyAlg::MlDsa87));
    let file = || Type::Cap(ResourceId::File);
    let root = || Type::Cap(ResourceId::FsRoot);
    let conn = || Type::Cap(ResourceId::Conn);
    let rows = [
        (
            "blake3",
            "binaric.hash.blake3/1",
            EffectMask::PURE,
            vec![Type::Bytes],
            vec![Type::Bytes],
        ),
        (
            "sign_mldsa87_ctx",
            "binaric.crypto.sign_mldsa87_ctx/1",
            EffectMask::CRYPTO,
            vec![key(), Type::Bytes, Type::Bytes],
            vec![key(), Type::Bool, Type::Bytes, Type::I64],
        ),
        (
            "fs_lock",
            "binaric.fs.lock/1",
            EffectMask::FS,
            vec![file(), Type::I64],
            vec![file(), Type::Bool, Type::I64],
        ),
        (
            "fs_sync_dir",
            "binaric.fs.sync_dir/1",
            EffectMask::FS,
            vec![root(), Type::Bytes],
            vec![root(), Type::Bool, Type::I64],
        ),
        (
            "conn_shutdown",
            "binaric.net.conn_shutdown/1",
            EffectMask::NET,
            vec![conn(), Type::I64],
            vec![conn(), Type::Bool, Type::I64],
        ),
    ];
    for ((code, id), (name, contract, effect, ins, outs)) in (217u8..).zip(V030_BEDROCKS).zip(rows)
    {
        assert_eq!((id.name(), id.contract_id()), (name, contract));
        assert_eq!(BedrockId::from_name(name), Some(id));
        assert_eq!(BedrockId::from_contract_id(contract), Some(id));
        let ext = BedrockExtOp::from_bedrock_id(id).expect("wire op");
        assert_eq!(ext as u8, code);
        assert_eq!(BedrockExtOp::from_u8(code), Some(ext));
        assert_eq!(ext.to_bedrock_id(), id);
        assert_eq!(id.effect(), effect, "{name}");
        assert_eq!(id.input_types(), ins, "{name}");
        assert_eq!(id.output_types(), outs, "{name}");
        assert_eq!(id.cap_law(), CapLaw::Preserve);
        id.verify_cap_law();
        assert!(!id.cnsa2_rejects(), "{name}");
        assert_eq!(is_crypto_bedrock(id), name == "sign_mldsa87_ctx", "{name}");
    }
    assert_eq!(BedrockExtOp::from_u8(225), None);
    assert_eq!(FS_O_EXCL, 32);
    assert_eq!(
        [FS_LOCK_UNLOCK, FS_LOCK_SHARED, FS_LOCK_EX, FS_LOCK_NONBLOCK],
        [0, 1, 2, 4]
    );
    assert_eq!([CONN_SHUT_RD, CONN_SHUT_WR, CONN_SHUT_RDWR], [0, 1, 2]);
    let accepted: Vec<i64> = (-2..70).filter(|m| fs_lock_mode_ok(*m)).collect();
    assert_eq!(accepted, [0, 1, 2, 5, 6]);
}

fn all_programs() -> Vec<(&'static str, String)> {
    vec![
        ("blake3", HASH.to_string()),
        ("hash_file", HASH_FILE.to_string()),
        ("sign_fresh", SIGN_FRESH.to_string()),
        ("sign_slot", SIGN_SLOT.to_string()),
        ("open", OPEN.to_string()),
        ("lock", LOCK.to_string()),
        ("sync_dir", SYNC_DIR.to_string()),
        ("half_close", half_close()),
        ("tls", TLS_SHUTDOWN.to_string()),
    ]
}

#[test]
fn text_and_wire_round_trip() {
    for (name, src) in all_programs() {
        let parsed = parse_program(&src).unwrap_or_else(|e| panic!("{name}: {e}"));
        let prog = commit(&src);
        let again = commit(&print_program(&parsed));
        assert_eq!(again.hash, prog.hash, "{name}: text round trip");
        let image = compile_to_bytecode(&prog);
        let back = binaric::bytecode::BytecodeImage::from_bytes(&image.to_bytes())
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(back.to_bytes(), image.to_bytes(), "{name}: BIRC round trip");
    }
}

#[test]
fn the_shim_is_clean_c99_with_and_without_crypto() {
    let dir = Dir::new("c99");
    let prog = commit(LOCK);
    thread::scope(|s| {
        for crypto in [false, true] {
            let (dir, prog) = (&dir, &prog);
            s.spawn(move || {
                let src = emit_c_runtime_shim_with_crypto(prog, crypto);
                let c = dir.file(&format!("shim_{crypto}.c"), src.as_bytes());
                let out = Command::new("clang")
                    .args(["-c", "-O2", "-std=c99", "-Wall", "-Wextra", "-Werror"])
                    .arg(&c)
                    .arg("-o")
                    .arg(c.with_extension("o"))
                    .output()
                    .expect("invoke clang");
                assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
            });
        }
    });
}

// ---- blake3 ----------------------------------------------------------------------------------

const HASH: &str = "(program [] ((%d bytes)) -> (bytes)
  (%h (bedrock blake3 %d))
  (results %h))";

/// Hashes a file, for inputs too long for an embedded arena or a command line.
const HASH_FILE: &str = r#"(program [fs] ((%r (cap fs_root)) (%p bytes)) -> ((cap fs_root) bytes)
  (%one (const i64 1))
  (%max (const i64 1000000))
  (%eb (const bytes #x""))
  ((%r1 %s) (bedrock fs_open %r %p %one))
  ((%h)
    (match %s
      (arm 0 (%f)
        ((%f1 %ok %d %e) (bedrock fs_read %f %max))
        ((%co %ce) (bedrock fs_close/2 %f1))
        (%h0 (bedrock blake3 %d))
        (results %h0))
      (arm 1 (%e)
        (results %eb))))
  (results %r1 %h))"#;

fn sample(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

#[test]
fn blake3_matches_the_crate_at_every_length_on_every_engine() {
    let dir = Dir::new("blake3");
    let (hash, hash_file) = (commit(HASH), commit(HASH_FILE));
    let elf = dir.elf("hash", &hash);
    let elf_file = dir.elf("hash_file", &hash_file);
    for len in [
        0, 1, 63, 64, 65, 1023, 1024, 1025, 2048, 2049, 3073, 4096, 65_536, 100_000,
    ] {
        let data = sample(len);
        let want = vec![hex(blake3::hash(&data).as_bytes())];
        let args = [bytes(&data)];
        for vm in [false, true] {
            let got = on_std(vm, &hash, &args, &mut RecordingHost::default());
            assert_eq!(got, want, "{len} vm={vm}");
        }
        assert_eq!(hex(&blake3_nostd(&data)), want[0], "{len} no_std");
        if len <= 4096 {
            assert_eq!(
                on_embed(&hash, &[EArg::Bytes(&data)]),
                want,
                "{len} embedded"
            );
            assert_eq!(on_native(&elf, None, &args), want, "{len} native");
        }
        dir.file("data", &data);
        let args = [cap(ResourceId::FsRoot), bytes(b"data")];
        for engine in OS_ENGINES {
            let got = on_disk(engine, &hash_file, &elf_file, &dir.0, &args);
            assert_eq!(got, want, "{len} from a file, {engine}");
        }
    }
}

#[test]
fn blake3_tree_shapes_match_the_crate() {
    // Every chunk count up to 33 folds the subtree stack differently.
    for chunks in 1..=33usize {
        for len in [chunks * 1024 - 1, chunks * 1024, chunks * 1024 + 1] {
            let data = sample(len);
            assert_eq!(
                blake3_nostd(&data),
                *blake3::hash(&data).as_bytes(),
                "{len}"
            );
        }
    }
}

#[test]
fn blake3_charges_fuel_by_length() {
    let prog = commit(HASH);
    let data = vec![7u8; 4096]; // 64 units
    let interp = |fuel| {
        let host = &mut RecordingHost::default();
        exec_with_resolver(&prog, vec![bytes(&data)], host, &EmptyResolver, fuel)
    };
    let vm = |fuel| {
        let host = &mut RecordingHost::default();
        let image = compile_to_bytecode(&prog);
        vm_exec(&image, vec![bytes(&data)], host, &EmptyResolver, fuel).is_ok()
    };
    assert!(matches!(interp(63), Err(InterpError::OutOfFuel)));
    assert!(interp(100).is_ok());
    assert!(!vm(63) && vm(100));
    let embed = |fuel| try_embed(&prog, &[EArg::Bytes(&data)], fuel);
    assert!(matches!(embed(63), Err(EmbedError::OutOfFuel { .. })));
    assert!(embed(100).is_ok());
}

#[test]
fn a_blake3_program_links_no_crypto_library() {
    let dir = Dir::new("nocrypto");
    let module = emit_llvm_module(&commit(HASH), &EmptyResolver).unwrap();
    assert!(!module.uses_crypto);
    let signing = emit_llvm_module(&commit(SIGN_FRESH), &EmptyResolver).unwrap();
    assert!(signing.uses_crypto);
    let image = std::fs::read(dir.elf("hash", &commit(HASH))).unwrap();
    let needle = b"binaric_rt_";
    assert!(
        !image.windows(needle.len()).any(|w| w == needle),
        "the crypto runtime was linked in"
    );
    // Windows executables carry a static C library.
    let limit = if cfg!(windows) { 400_000 } else { 200_000 };
    assert!(image.len() < limit, "{} bytes", image.len());
}

// ---- sign_mldsa87_ctx ------------------------------------------------------------------------

/// Output: public key, ok, signature, errno, and what `verify_mldsa87_ctx` says.
const SIGN_FRESH: &str = r#"(program [crypto] ((%rng (cap key_rng)) (%m bytes) (%ctx bytes)) -> ((cap key_rng) bytes bool bytes i64 bool)
  (%eb (const bytes #x""))
  (%f (const bool false))
  ((%rng1 %s) (bedrock keygen_mldsa87 %rng))
  ((%pk %ok %sig %err %good)
    (match %s
      (arm 0 (%k %pk0)
        ((%k1 %ok0 %sig0 %err0) (bedrock sign_mldsa87_ctx %k %m %ctx))
        (%good0 (bedrock verify_mldsa87_ctx %pk0 %m %ctx %sig0))
        ((%do %de) (bedrock key_destroy_mldsa87/2 %k1))
        (results %pk0 %ok0 %sig0 %err0 %good0))
      (arm 1 (%e)
        (results %eb %f %eb %e %f))))
  (results %rng1 %pk %ok %sig %err %good))"#;

const SIGN_SLOT: &str = r#"(program [crypto] ((%ks (cap keystore)) (%m bytes) (%ctx bytes)) -> ((cap keystore) bytes bool bytes i64 bool)
  (%slot (const str "ml"))
  (%eb (const bytes #x""))
  (%f (const bool false))
  ((%ks1 %s) (bedrock key_open_ml_dsa_87 %ks %slot))
  ((%pk %ok %sig %err %good)
    (match %s
      (arm 0 (%k %pk0)
        ((%k1 %ok0 %sig0 %err0) (bedrock sign_mldsa87_ctx %k %m %ctx))
        (%good0 (bedrock verify_mldsa87_ctx %pk0 %m %ctx %sig0))
        ((%do %de) (bedrock key_release_ml_dsa_87/2 %k1))
        (results %pk0 %ok0 %sig0 %err0 %good0))
      (arm 1 (%e)
        (results %eb %f %eb %e %f))))
  (results %ks1 %pk %ok %sig %err %good))"#;

/// Checks one run's output lines and returns the public key.
fn check_signature(label: &str, out: &[String], msg: &[u8], ctx: &[u8]) -> Vec<u8> {
    let (pk, sig) = (unhex(&out[0]), unhex(&out[2]));
    if ctx.len() > 255 {
        assert_eq!(out[1..], ["false", "#x\"\"", "22", "false"], "{label}");
        return pk;
    }
    assert_eq!(
        (&*out[1], &*out[3], &*out[4]),
        ("true", "0", "true"),
        "{label}"
    );
    assert!(mldsa87_verify(&pk, msg, &sig, ctx), "{label}");
    assert!(!mldsa87_verify(&pk, msg, &sig, b"another"), "{label}");
    assert!(!mldsa87_verify(&pk, b"tampered", &sig, ctx), "{label}");
    pk
}

fn contexts() -> [Vec<u8>; 5] {
    [
        b"".to_vec(),
        b"binaric-msg-v1".to_vec(),
        b"binaric-pkg-record-v1".to_vec(),
        vec![b'c'; 255],
        vec![b'c'; 256],
    ]
}

#[test]
fn fresh_keys_sign_under_any_context_up_to_255_bytes() {
    let dir = Dir::new("fresh");
    let prog = commit(SIGN_FRESH);
    let elf = dir.elf("sign", &prog);
    let msg = b"hello";
    for ctx in contexts() {
        let args = [cap(ResourceId::KeyRng), bytes(msg), bytes(&ctx)];
        let n = ctx.len();
        for vm in [false, true] {
            let out = on_std(vm, &prog, &args, &mut RecordingHost::default());
            check_signature(&format!("recording vm={vm} {n}"), &out, msg, &ctx);
            let out = on_std(vm, &prog, &args, &mut OsHost::new());
            check_signature(&format!("os vm={vm} {n}"), &out, msg, &ctx);
        }
        let out = on_native(&elf, None, &args);
        check_signature(&format!("native {n}"), &out, msg, &ctx);
    }
}

#[test]
fn a_file_slot_key_signs_under_a_context() {
    let dir = Dir::new("slot");
    let seed: [u8; 32] = std::array::from_fn(|i| i as u8 + 0x80);
    let (want_pk, _) = mldsa87_keygen_from_seed(&seed);
    let slot = format!("ml=file://{}", dir.file("ml.key", &seed).display());
    let mut flags = KeyFlags::default();
    flags.add_slot_arg(&slot).unwrap();
    let prog = commit(SIGN_SLOT);
    let elf = dir.elf("sign", &prog);
    let msg = b"record";
    for ctx in contexts() {
        let args = [cap(ResourceId::KeyStore), bytes(msg), bytes(&ctx)];
        for vm in [false, true] {
            let mut host = OsHost::new();
            flags.apply(&mut host.crypto_vault).unwrap();
            let out = on_std(vm, &prog, &args, &mut host);
            assert_eq!(check_signature("os", &out, msg, &ctx), want_pk);
        }
        let mut cmd = Command::new(&elf);
        cmd.arg("--key-slot").arg(&slot).args(native_args(&args));
        let out = stdout_lines(&cmd.output().unwrap());
        assert_eq!(check_signature("native", &out, msg, &ctx), want_pk);
    }
}

#[test]
fn signing_needs_a_live_mldsa87_key() {
    let mut host = OsHost::new();
    let refused = |err| (false, Vec::new(), err);
    assert_eq!(host.crypto_sign_mldsa87_ctx(7, b"m", b"c"), refused(9));
    assert!(host.crypto_keygen_ed25519(0, 8).0);
    assert_eq!(host.crypto_sign_mldsa87_ctx(8, b"m", b"c"), refused(9));
    assert_eq!(
        host.crypto_sign_mldsa87_ctx(8, b"m", &[0; 256]),
        refused(22)
    );
    // `sign_mldsa87` is the same op under the fixed context.
    let (_, pk, _) = host.crypto_keygen_mldsa87(0, 9);
    let (ok, sig, _) = host.crypto_sign_mldsa87(9, b"m");
    assert!(ok && host.crypto_verify_mldsa87_ctx(&pk, b"m", b"binaric-crypto-v1", &sig));
    let (ok, sig, _) = host.crypto_sign_mldsa87_ctx(9, b"m", b"binaric-crypto-v1");
    assert!(ok && host.crypto_verify_mldsa87(&pk, b"m", &sig));
}

#[test]
fn embedded_signing_checks_the_context_then_answers_enosys() {
    let prog = commit(
        "(program [crypto] ((%k (cap key:ml_dsa_87)) (%m bytes) (%c bytes)) -> ((cap key:ml_dsa_87) bool bytes i64)
  ((%k1 %ok %sig %err) (bedrock sign_mldsa87_ctx %k %m %c))
  (results %k1 %ok %sig %err))",
    );
    for (len, err) in [(0, "38"), (255, "38"), (256, "22")] {
        let ctx = vec![1u8; len];
        let args = [
            EArg::Cap(ERes::Key(EKeyAlg::MlDsa87)),
            EArg::Bytes(b"m"),
            EArg::Bytes(&ctx),
        ];
        assert_eq!(on_embed(&prog, &args), ["false", "#x\"\"", err], "{len}");
    }
}

#[test]
fn cnsa2_profile_admits_context_signing() {
    let dir = Dir::new("cnsa");
    let run = |name: &str, src: &str, args: &[&str]| {
        let path = dir.file(name, src.as_bytes());
        Command::new(env!("CARGO_BIN_EXE_binaric"))
            .arg("run")
            .arg(path)
            .args(["--profile", "cnsa-2.0"])
            .args(args)
            .output()
            .unwrap()
    };
    let out = run("sign.sexpr", SIGN_FRESH, &["#x\"61\"", "#x\"62\""]);
    assert!(out.status.success(), "{out:?}");
    let sha256 = "(program [crypto] ((%m bytes)) -> (bytes)
  (%h (bedrock sha256 %m))
  (results %h))";
    let out = run("sha256.sexpr", sha256, &["#x\"61\""]);
    assert!(!out.status.success(), "the profile must be in force");
}

// ---- fs_open exclusive create ----------------------------------------------------------------

/// Opens and closes; the errno, or 0.
const OPEN: &str = r#"(program [fs] ((%r (cap fs_root)) (%p bytes) (%flags i64)) -> ((cap fs_root) i64)
  ((%r1 %s) (bedrock fs_open %r %p %flags))
  ((%err)
    (match %s
      (arm 0 (%f)
        ((%ok %e) (bedrock fs_close/2 %f))
        (results %e))
      (arm 1 (%e)
        (results %e))))
  (results %r1 %err))"#;

/// A root with `old`, `sub/`, and on Unix the symlinks `link` (to `old`), `dangling` and
/// `dirlink` (to `sub`).
fn fixture(dir: &Dir, name: &str) -> PathBuf {
    let root = dir.0.join(name);
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::write(root.join("old"), b"kept").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink("old", root.join("link")).unwrap();
        symlink("nowhere", root.join("dangling")).unwrap();
        symlink("sub", root.join("dirlink")).unwrap();
    }
    root
}

fn recording_fixture() -> RecordingHost {
    let mut host = RecordingHost::default();
    host.vfs_files.insert("old".into(), b"kept".to_vec());
    host.vfs_dirs.insert("sub".into());
    for link in ["link", "dangling", "dirlink"] {
        host.vfs_symlinks.insert(link.into());
    }
    host
}

#[test]
fn exclusive_create_agrees_on_every_engine() {
    let dir = Dir::new("excl");
    let prog = commit(OPEN);
    let elf = dir.elf("open", &prog);
    let cases: &[(&str, i64, i64)] = &[
        ("new", 2 | 4 | 32, 0),
        ("new", 2 | 4 | 32, 17),
        ("new", 2 | 4, 0),
        ("sub/new", 1 | 2 | 4 | 32, 0),
        ("trunc", 2 | 4 | 8 | 32, 0),
        ("append", 2 | 4 | 16 | 32, 0),
        ("old", 1 | 2 | 4 | 32, 17),
        ("old", 2 | 4 | 8 | 32, 17),
        ("sub", 2 | 4 | 32, 17),
        ("absent", 2 | 32, 22),
        ("absent", 1 | 32, 22),
        ("absent", 1 | 4 | 32, 22),
        ("absent", 4 | 32, 22),
        ("absent", 2 | 4 | 32 | 64, 22),
        ("absent", 1, 2),
        ("nodir/new", 2 | 4 | 32, 2),
        ("../new", 2 | 4 | 32, 18),
        #[cfg(unix)]
        ("link", 2 | 4 | 32, 40),
        #[cfg(unix)]
        ("dangling", 2 | 4 | 32, 40),
        #[cfg(unix)]
        ("dirlink/new", 2 | 4 | 32, 40),
    ];
    let mut recordings = [recording_fixture(), recording_fixture()];
    let roots = OS_ENGINES.map(|engine| fixture(&dir, engine));
    for &(path, flags, want) in cases {
        let args = [
            cap(ResourceId::FsRoot),
            bytes(path.as_bytes()),
            HostArg::I64(flags),
        ];
        let want = [want.to_string()];
        for (host, vm) in recordings.iter_mut().zip([false, true]) {
            let got = on_std(vm, &prog, &args, host);
            assert_eq!(got, want, "recording vm={vm}: {path} {flags}");
        }
        for (engine, root) in OS_ENGINES.iter().zip(&roots) {
            let got = on_disk(engine, &prog, &elf, root, &args);
            assert_eq!(got, want, "{engine}: {path} {flags}");
        }
    }
    for root in &roots {
        assert_eq!(std::fs::read(root.join("old")).unwrap(), b"kept");
        assert!(!root.join("nowhere").exists() && !root.join("absent").exists());
    }
    assert_eq!(recordings[0].vfs_files["old"], b"kept");
}

// ---- fs_lock ---------------------------------------------------------------------------------

/// Opens one file twice as A and B. A locks with `m1`, B with `m2`, A with `m3`, B with `m4`;
/// A closes; B locks with `m5`. Output: the five errnos.
const LOCK: &str = r#"(program [fs] ((%r (cap fs_root)) (%p bytes) (%m1 i64) (%m2 i64) (%m3 i64) (%m4 i64) (%m5 i64)) -> ((cap fs_root) i64 i64 i64 i64 i64)
  (%flags (const i64 7))
  (%bad (const i64 -1))
  ((%r1 %sa) (bedrock fs_open %r %p %flags))
  ((%r2 %sb) (bedrock fs_open %r1 %p %flags))
  ((%o1 %o2 %o3 %o4 %o5)
    (match %sa
      (arm 0 (%a)
        ((%n1 %n2 %n3 %n4 %n5)
          (match %sb
            (arm 0 (%b)
              ((%a1 %k1 %e1) (bedrock fs_lock %a %m1))
              ((%t1 %b0) (seq %e1 %b))
              ((%b1 %k2 %e2) (bedrock fs_lock %b0 %m2))
              ((%t2 %a2) (seq %e2 %a1))
              ((%a3 %k3 %e3) (bedrock fs_lock %a2 %m3))
              ((%t3 %b2) (seq %e3 %b1))
              ((%b3 %k4 %e4) (bedrock fs_lock %b2 %m4))
              ((%t4 %a4) (seq %e4 %a3))
              ((%ca %cea) (bedrock fs_close/2 %a4))
              ((%t5 %b4) (seq %cea %b3))
              ((%b5 %k5 %e5) (bedrock fs_lock %b4 %m5))
              ((%cb %ceb) (bedrock fs_close/2 %b5))
              (results %e1 %e2 %e3 %e4 %e5))
            (arm 1 (%e)
              ((%ca %cea) (bedrock fs_close/2 %a))
              (results %bad %bad %bad %bad %e))))
        (results %n1 %n2 %n3 %n4 %n5))
      (arm 1 (%e)
        ((%x1 %x2 %x3 %x4 %x5)
          (match %sb
            (arm 0 (%b)
              ((%cb %ceb) (bedrock fs_close/2 %b))
              (results %bad %bad %bad %bad %e))
            (arm 1 (%e9)
              (results %bad %bad %bad %bad %e9))))
        (results %x1 %x2 %x3 %x4 %x5))))
  (results %r2 %o1 %o2 %o3 %o4 %o5))"#;

fn lock_args(modes: [i64; 5]) -> Vec<HostArg> {
    let mut args = vec![cap(ResourceId::FsRoot), bytes(b"db.lock")];
    args.extend(modes.map(HostArg::I64));
    args
}

#[test]
fn locks_conflict_share_convert_and_release_on_every_engine() {
    let dir = Dir::new("lock");
    let prog = commit(LOCK);
    let elf = dir.elf("lock", &prog);
    let cases = [
        // Exclusive keeps out both kinds; closing A lets B in.
        ([6, 6, 2, 5, 6], [0, 11, 0, 11, 0]),
        // Unlocking lets B in, and then A is the one kept out.
        ([2, 5, 0, 6, 2], [0, 11, 0, 0, 0]),
        ([6, 6, 0, 2, 0], [0, 11, 0, 0, 0]),
        // Shared locks coexist. A's refused upgrade loses its lock, so B's succeeds.
        ([1, 5, 6, 6, 1], [0, 0, 11, 0, 0]),
        ([5, 1, 1, 6, 6], [0, 0, 0, 11, 0]),
        // Downgrading lets another reader in.
        ([6, 5, 1, 5, 2], [0, 11, 0, 0, 0]),
        // Bad modes change nothing: A still holds its lock.
        ([6, 4, 3, 6, 7], [0, 22, 22, 11, 22]),
        ([-1, 8, 9, 10, i64::MIN], [22, 22, 22, 22, 22]),
        // Unlocking without a lock is fine.
        ([0, 0, 0, 0, 0], [0, 0, 0, 0, 0]),
    ];
    for (modes, want) in cases {
        let args = lock_args(modes);
        let want = want.map(|e: i64| e.to_string());
        for vm in [false, true] {
            let mut host = RecordingHost::default();
            let got = on_std(vm, &prog, &args, &mut host);
            assert_eq!(got, want, "recording vm={vm}: {modes:?}");
        }
        for engine in OS_ENGINES {
            let got = on_disk(engine, &prog, &elf, &dir.0, &args);
            assert_eq!(got, want, "{engine}: {modes:?}");
            let file = std::fs::File::open(dir.0.join("db.lock")).unwrap();
            file.try_lock().expect("the run released its locks");
        }
    }
}

#[test]
fn a_wait_that_cannot_end_is_edeadlk_on_the_recording_host() {
    let prog = commit(LOCK);
    for vm in [false, true] {
        for (modes, want) in [
            ([6, 2, 0, 0, 0], ["0", "35", "0", "0", "0"]),
            ([2, 1, 0, 0, 0], ["0", "35", "0", "0", "0"]),
            ([1, 2, 0, 0, 0], ["0", "35", "0", "0", "0"]),
        ] {
            let host = &mut RecordingHost::default();
            assert_eq!(on_std(vm, &prog, &lock_args(modes), host), want);
        }
    }
}

#[test]
fn locks_hold_between_processes_and_waiting_ends_on_release() {
    let dir = Dir::new("lockproc");
    let prog = commit(LOCK);
    let elf = dir.elf("lock", &prog);
    let path = dir.file("db.lock", b"");
    for engine in OS_ENGINES {
        let run = |modes| on_disk(engine, &prog, &elf, &dir.0, &lock_args(modes));
        let held = std::fs::File::open(&path).unwrap();
        held.lock().unwrap();
        assert_eq!(run([6, 5, 0, 0, 0]), ["11", "11", "0", "0", "0"]);
        held.unlock().unwrap();
        held.lock_shared().unwrap();
        assert_eq!(run([5, 6, 0, 0, 0]), ["0", "11", "0", "0", "0"]);
        held.unlock().unwrap();

        held.lock().unwrap();
        thread::scope(|s| {
            s.spawn(|| {
                thread::sleep(Duration::from_millis(400));
                held.unlock().unwrap();
            });
            let t0 = Instant::now();
            assert_eq!(run([2, 0, 0, 0, 0]), ["0"; 5], "{engine}");
            let waited = t0.elapsed();
            assert!(waited >= Duration::from_millis(250), "{engine} {waited:?}");
        });
    }
}

#[test]
fn a_dead_file_is_ebadf_after_the_mode_check() {
    let hosts: [&mut dyn HostEnv; 2] = [&mut RecordingHost::default(), &mut OsHost::new()];
    for host in hosts {
        assert_eq!(host.fs_lock(99, 6), (false, 9));
        assert_eq!(host.fs_lock(99, 3), (false, 22));
    }
}

#[test]
fn embedded_lock_checks_the_mode_then_answers_enosys() {
    let prog = single_op("fs", "file", "i64", "fs_lock");
    for mode in -1..9 {
        let err = if fs_lock_mode_ok(mode) { "38" } else { "22" };
        let args = [EArg::Cap(ERes::File), EArg::I64(mode)];
        assert_eq!(on_embed(&prog, &args), ["false", err], "{mode}");
    }
}

// ---- fs_sync_dir -----------------------------------------------------------------------------

const SYNC_DIR: &str = "(program [fs] ((%r (cap fs_root)) (%p bytes)) -> ((cap fs_root) bool i64)
  ((%r1 %ok %e) (bedrock fs_sync_dir %r %p))
  (results %r1 %ok %e))";

#[test]
fn sync_dir_takes_directories_only_on_every_engine() {
    let dir = Dir::new("syncdir");
    let prog = commit(SYNC_DIR);
    let elf = dir.elf("sync", &prog);
    let root = fixture(&dir, "root");
    let cases: &[(&[u8], i64)] = &[
        (b"", 0),
        (b".", 0),
        (b"sub", 0),
        (b"old", 20),
        (b"absent", 2),
        (b"absent/deeper", 2),
        (b"../root", 18),
        (b"sub/../..", 18),
        (b"/", 18),
        (b"a\0b", 22),
        #[cfg(unix)]
        (b"link", 40),
        #[cfg(unix)]
        (b"dirlink", 40),
        #[cfg(unix)]
        (b"dirlink/x", 40),
    ];
    for &(path, err) in cases {
        let args = [cap(ResourceId::FsRoot), bytes(path)];
        let want = [(err == 0).to_string(), err.to_string()];
        let shown = String::from_utf8_lossy(path);
        for vm in [false, true] {
            let got = on_std(vm, &prog, &args, &mut recording_fixture());
            assert_eq!(got, want, "recording vm={vm}: {shown}");
        }
        for engine in OS_ENGINES {
            let got = on_disk(engine, &prog, &elf, &root, &args);
            assert_eq!(got, want, "{engine}: {shown}");
        }
    }
}

#[test]
fn embedded_sync_dir_is_enosys() {
    let args = [EArg::Cap(ERes::FsRoot), EArg::Bytes(b"sub")];
    assert_eq!(on_embed(&commit(SYNC_DIR), &args), ["false", "38"]);
}

// ---- conn_shutdown ---------------------------------------------------------------------------

/// Reads 16 bytes of the request, answers with 128 KiB, shuts down with `how`, tries one more
/// write, then reads what is left and closes. Output: shutdown errno, the late write's errno,
/// the number of leftover bytes, close errno.
fn half_close() -> String {
    r#"(program [net] ((%n (cap net)) (%port i64) (%how i64)) -> ((cap net) i64 i64 i64 i64)
  (%host (const bytes #x"3132372e302e302e31"))
  (%seed (const bytes #x"0001020304050607"))
  (%late (const bytes #x"ff"))
  (%z (const i64 0))
  (%one (const i64 1))
  (%bad (const i64 -1))
  (%few (const i64 16))
  (%max (const i64 65536))
  (%ms (const i64 20000))
  (%dbl (const i64 14))
  ((%blob %_k)
    (theta ((%b bytes %seed) (%k i64 %z))
      (%b2 (prim bytes_concat %b %b))
      (%k1 (prim add %k %one))
      (%more (prim lt %k1 %dbl))
      (results %more %b2 %k1)))
  ((%n1 %lsum) (bedrock net_listen %n %host %port))
  ((%r1 %r2 %r3 %r4)
    (match %lsum
      (arm 0 (%l %bport)
        ((%l1 %asum) (bedrock net_accept %l))
        ((%a1 %a2 %a3 %a4)
          (match %asum
            (arm 0 (%c)
              ((%c1 %o1 %e1) (bedrock conn_set_deadline %c %ms))
              ((%c2 %o2 %d2 %e2) (bedrock conn_read %c1 %few))
              ((%c3 %o3 %v3) (bedrock conn_write %c2 %blob))
              ((%c4 %o4 %e4) (bedrock conn_shutdown %c3 %how))
              ((%c5 %o5 %v5) (bedrock conn_write %c4 %late))
              ((%c6 %left)
                (theta ((%cc (cap conn) %c5) (%sum i64 %z))
                  ((%cd %od %dd %ed) (bedrock conn_read %cc %max))
                  (%len (prim bytes_len %dd))
                  (%sum1 (prim add %sum %len))
                  (%go (prim lt %z %len))
                  (results %go %cd %sum1)))
              ((%co %ce) (bedrock conn_close/2 %c6))
              (results %e4 %v5 %left %ce))
            (arm 1 (%ae)
              (results %bad %bad %bad %ae))))
        ((%lco %lce) (bedrock listener_close/2 %l1))
        (results %a1 %a2 %a3 %a4))
      (arm 1 (%le)
        (results %bad %bad %bad %le))))
  (results %n1 %r1 %r2 %r3 %r4))"#
        .to_string()
}

fn free_ports() -> [u16; 3] {
    let held = [(); 3].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
    [0, 1, 2].map(|i: usize| held[i].local_addr().unwrap().port())
}

fn connect_with_retry(port: u16) -> TcpStream {
    for _ in 0..400 {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", port)) {
            // Guard against a loopback self-connect onto the not-yet-bound port.
            if s.local_addr().map(|a| a.port()).ok() != Some(port) {
                s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
                return s;
            }
        }
        thread::sleep(Duration::from_millis(15));
    }
    panic!("never connected to 127.0.0.1:{port}");
}

fn on_socket(engine: &str, prog: &CommittedProgram, elf: &Path, args: &[HostArg]) -> Vec<String> {
    if engine == "native" {
        return on_native(elf, None, args);
    }
    on_std(engine == "vm", prog, args, &mut OsHost::new())
}

#[test]
fn half_close_delivers_the_whole_response_without_a_reset() {
    const REQUEST: usize = 96 * 1024;
    let dir = Dir::new("half");
    let prog = commit(&half_close());
    let elf = dir.elf("half", &prog);
    let response: Vec<u8> = (0..8u8).cycle().take(128 * 1024).collect();
    thread::scope(|s| {
        for (engine, port) in OS_ENGINES.into_iter().zip(free_ports()) {
            let (prog, elf, response) = (&prog, &elf, &response);
            s.spawn(move || {
                let args = [
                    cap(ResourceId::Net),
                    HostArg::I64(port.into()),
                    HostArg::I64(CONN_SHUT_WR),
                ];
                let server = s.spawn(move || on_socket(engine, prog, elf, &args));
                let mut client = connect_with_retry(port);
                client.write_all(&vec![9u8; REQUEST]).unwrap();
                let mut got = Vec::new();
                // `read_to_end` fails on a reset, so this is also the clean end of stream.
                client.read_to_end(&mut got).expect(engine);
                assert!(got == *response, "{engine}: {} bytes", got.len());
                // The other direction is still open.
                client.write_all(b"tail").expect(engine);
                drop(client);
                let left = (REQUEST - 16 + 4).to_string();
                assert_eq!(server.join().unwrap(), ["0", "32", &left, "0"], "{engine}");
            });
        }
    });
}

/// Connects, shuts down with `how`, and reports the errno.
const SHUTDOWN: &str = r#"(program [net] ((%n (cap net)) (%port i64) (%how i64)) -> ((cap net) i64)
  (%host (const bytes #x"3132372e302e302e31"))
  ((%n1 %s) (bedrock net_connect %n %host %port))
  ((%err)
    (match %s
      (arm 0 (%c)
        ((%c1 %ok %e) (bedrock conn_shutdown %c %how))
        ((%co %ce) (bedrock conn_close/2 %c1))
        (results %e))
      (arm 1 (%e)
        (results %e))))
  (results %n1 %err))"#;

#[test]
fn shutdown_takes_three_directions_on_every_engine() {
    let dir = Dir::new("how");
    let prog = commit(SHUTDOWN);
    let elf = dir.elf("how", &prog);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    for (how, err) in [(-1, 22), (0, 0), (1, 0), (2, 0), (3, 22), (i64::MAX, 22)] {
        let args = [
            cap(ResourceId::Net),
            HostArg::I64(port.into()),
            HostArg::I64(how),
        ];
        for engine in OS_ENGINES {
            let got = on_socket(engine, &prog, &elf, &args);
            assert_eq!(got, [err.to_string()], "{engine} {how}");
            drop(listener.accept().unwrap());
        }
    }
}

/// Accepts TLS, tries to shut the connection down under the live session, closes the session
/// and shuts it down again. Output: both errnos, then that of an invalid `how` under TLS.
const TLS_SHUTDOWN: &str = r#"(program [net crypto] ((%n (cap net)) (%port i64)) -> ((cap net) i64 i64 i64)
  (%host (const bytes #x"3132372e302e302e31"))
  (%one (const i64 1))
  (%three (const i64 3))
  (%bad (const i64 -1))
  ((%n1 %lsum) (bedrock net_listen %n %host %port))
  ((%r1 %r2 %r3)
    (match %lsum
      (arm 0 (%l %bport)
        ((%l1 %asum) (bedrock net_accept %l))
        ((%a1 %a2 %a3)
          (match %asum
            (arm 0 (%c)
              ((%c1 %tsum) (bedrock tls_accept %c))
              ((%t1 %t2 %t3)
                (match %tsum
                  (arm 0 (%t)
                    ((%c2 %o2 %e2) (bedrock conn_shutdown %c1 %one))
                    ((%c3 %o3 %e3) (bedrock conn_shutdown %c2 %three))
                    ((%s1 %t0) (seq %e3 %t))
                    ((%to %te) (bedrock tls_close/2 %t0))
                    ((%s2 %c4) (seq %to %c3))
                    ((%c5 %o5 %e5) (bedrock conn_shutdown %c4 %one))
                    ((%co %ce) (bedrock conn_close/2 %c5))
                    (results %e2 %e5 %e3))
                  (arm 1 (%te)
                    ((%co %ce) (bedrock conn_close/2 %c1))
                    (results %bad %bad %te))))
              (results %t1 %t2 %t3))
            (arm 1 (%ae)
              (results %bad %bad %ae))))
        ((%lco %lce) (bedrock listener_close/2 %l1))
        (results %a1 %a2 %a3))
      (arm 1 (%le)
        (results %bad %bad %le))))
  (results %n1 %r1 %r2 %r3))"#;

#[test]
fn shutdown_is_ebusy_under_a_live_tls_session() {
    let dir = Dir::new("tls");
    let prog = commit(TLS_SHUTDOWN);
    let elf = dir.elf("tls", &prog);
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let (cert_pem, key_pem) = (cert.cert.pem(), cert.signing_key.serialize_pem());
    let cert_path = dir.file("cert.pem", cert_pem.as_bytes());
    let key_path = dir.file("key.pem", key_pem.as_bytes());
    for (engine, port) in OS_ENGINES.into_iter().zip(free_ports()) {
        let args = [cap(ResourceId::Net), HostArg::I64(port.into())];
        let out = thread::scope(|s| {
            s.spawn(|| {
                let mut tcp = connect_with_retry(port);
                let mut cfg = TlsConfig::new();
                cfg.add_ca_pem(cert_pem.as_bytes()).unwrap();
                let config = cfg.client_config().unwrap();
                let mut session = TlsSession::client(&config, b"localhost").unwrap();
                session.handshake(&mut tcp).expect("handshake");
                let _ = tcp.read_to_end(&mut Vec::new());
            });
            if engine == "native" {
                let mut cmd = Command::new(&elf);
                cmd.arg("--tls-cert").arg(&cert_path);
                cmd.arg("--tls-key").arg(&key_path).args(native_args(&args));
                return stdout_lines(&cmd.output().unwrap());
            }
            let mut host = OsHost::new()
                .with_tls_identity_pem_bytes(cert_pem.as_bytes(), key_pem.as_bytes())
                .unwrap();
            on_std(engine == "vm", &prog, &args, &mut host)
        });
        assert_eq!(out, ["16", "0", "22"], "{engine}");
    }
}

#[test]
fn recording_host_simulates_each_direction() {
    let connected = || {
        let mut h = RecordingHost::default();
        assert!(h.net_listen(0, b"h", 80, 1).0);
        assert!(h.net_connect(0, b"h", 80, 2).0);
        assert!(h.net_accept(1, 3).0);
        assert!(h.conn_write(2, b"ping").0);
        h
    };
    let eof = (true, Vec::new(), 0);
    for (how, reads, writes) in [(0, false, true), (1, true, false), (2, false, false)] {
        let mut h = connected();
        assert_eq!(h.conn_shutdown(3, how), (true, 0));
        let want = if reads {
            (true, b"ping".to_vec(), 0)
        } else {
            eof.clone()
        };
        assert_eq!(h.conn_read(3, 64), want, "{how}");
        let want = if writes { (true, 4) } else { (false, 32) };
        assert_eq!(h.conn_write(3, b"pong"), want, "{how}");
        // The peer's own directions are untouched.
        assert_eq!(h.conn_write(2, b"more"), (true, 4), "{how}");
    }
    // Directions add up.
    let mut h = connected();
    assert_eq!(h.conn_shutdown(3, 1), (true, 0));
    assert_eq!(h.conn_shutdown(3, 0), (true, 0));
    assert_eq!(h.conn_read(3, 64), eof);
    assert_eq!(h.conn_write(3, b"x"), (false, 32));
    for how in [-1, 3] {
        assert_eq!(h.conn_shutdown(3, how), (false, 22));
    }
    assert_eq!(h.conn_shutdown(99, 1), (false, 9));
    assert_eq!(OsHost::new().conn_shutdown(99, 1), (false, 9));
}

#[test]
fn embedded_shutdown_checks_how_then_answers_enosys() {
    let prog = single_op("net", "conn", "i64", "conn_shutdown");
    for (how, err) in [(-1, "22"), (0, "38"), (1, "38"), (2, "38"), (3, "22")] {
        let args = [EArg::Cap(ERes::Conn), EArg::I64(how)];
        assert_eq!(on_embed(&prog, &args), ["false", err], "{how}");
    }
}
