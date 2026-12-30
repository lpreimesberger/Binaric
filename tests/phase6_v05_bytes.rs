use binaric::bytecode::{compile_to_bytecode, vm_exec, BytecodeImage};
use binaric::edit::Editor;
use binaric::hash::canonicalize_and_hash;
use binaric::hello_loop_trace;
use binaric::interp::{exec_with_resolver, EmptyResolver, HostArg, HostResult, RecordingHost};
use binaric::ir::{NodeKind, PrimOp, ResourceId, Type};
use binaric::llvm::{compile_to_native, emit_c_runtime_shim, emit_llvm_module};
use binaric::sexpr::{
    parse_program, parse_program_with_resolver, print_program, CallTargetResolver,
};
use binaric::store::Store;
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EmbedHostArg, HostResult as EmbedHostResult,
    NoResolver, ResourceId as EmbedResourceId, SliceResolver, VmScratch, XipImage, EFFECT_CLOCK,
    EFFECT_IO, EFFECT_KV, EFFECT_PURE, EFFECT_SECRET,
};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("binaric_p6_{name}_{}_{id}", std::process::id()));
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
struct FullEmbedHost {
    kv: BTreeMap<String, i64>,
    secrets: BTreeMap<Vec<u8>, Vec<u8>>,
    mono_ns: i64,
    stdin: Vec<u8>,
    stdin_pos: usize,
    stdout_stream: Vec<u8>,
    stderr_stream: Vec<u8>,
}

impl EmbedHost for FullEmbedHost {
    fn stdout_write(&mut self, _msg: &str) {}

    fn kv_get(&mut self, key: &str) -> i64 {
        self.kv.get(key).copied().unwrap_or(0)
    }

    fn kv_put(&mut self, key: &str, val: i64) {
        self.kv.insert(key.to_string(), val);
    }

    fn clock_now_ms(&mut self) -> i64 {
        self.mono_ns / 1_000_000
    }

    fn kv_lookup(&mut self, key: &str) -> (bool, i64) {
        match self.kv.get(key) {
            Some(&v) => (true, v),
            None => (false, 0),
        }
    }

    fn secret_eq(&mut self, name: &[u8], provided: &[u8]) -> bool {
        let Some(exp) = self.secrets.get(name) else {
            return false;
        };
        let len = exp.len().max(provided.len());
        let mut diff = (exp.len() != provided.len()) as u8;
        for i in 0..len {
            let a = exp.get(i).copied().unwrap_or(0);
            let b = provided.get(i).copied().unwrap_or(0);
            diff |= a ^ b;
        }
        core::hint::black_box(diff) == 0
    }

    fn mono_now_ns(&mut self) -> i64 {
        self.mono_ns
    }

    fn sleep_ms(&mut self, ms: i64) {
        if ms > 0 {
            self.mono_ns = self.mono_ns.saturating_add(ms.saturating_mul(1_000_000));
        }
    }

    fn stream_write(&mut self, data: &[u8]) -> (bool, i64) {
        self.stdout_stream.extend_from_slice(data);
        (true, data.len() as i64)
    }

    fn stderr_write(&mut self, data: &[u8]) -> (bool, i64) {
        self.stderr_stream.extend_from_slice(data);
        (true, data.len() as i64)
    }

    fn stream_read(&mut self, max_len: i64, out: &mut [u8]) -> (bool, usize, i64) {
        if max_len < 0 {
            return (false, 0, 22);
        }
        let avail = self.stdin.len().saturating_sub(self.stdin_pos);
        let want = avail.min(max_len as usize).min(out.len());
        out[..want].copy_from_slice(&self.stdin[self.stdin_pos..self.stdin_pos + want]);
        self.stdin_pos += want;
        (true, want, 0)
    }
}

fn to_embed_res(r: ResourceId) -> EmbedResourceId {
    match r {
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
        ResourceId::KeyStore => EmbedResourceId::KeyStore,
        ResourceId::Window => EmbedResourceId::Window,
        ResourceId::Clipboard => EmbedResourceId::Clipboard,
        ResourceId::Trust => EmbedResourceId::Trust,
        ResourceId::Exit => EmbedResourceId::Exit,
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
        ResourceId::Pin(n) => EmbedResourceId::Pin(u8::try_from(n).expect("embed pins are u8")),
        ResourceId::Pwm(n) => {
            EmbedResourceId::Pwm(u8::try_from(n).expect("embed hw instances are u8"))
        }
        ResourceId::I2c(n) => {
            EmbedResourceId::I2c(u8::try_from(n).expect("embed hw instances are u8"))
        }
        ResourceId::Spi(n) => {
            EmbedResourceId::Spi(u8::try_from(n).expect("embed hw instances are u8"))
        }
        ResourceId::Audio(n) => {
            EmbedResourceId::Audio(u8::try_from(n).expect("embed hw instances are u8"))
        }
        ResourceId::Led(n) => {
            EmbedResourceId::Led(u8::try_from(n).expect("embed hw instances are u8"))
        }
        ResourceId::Touch(n) => {
            EmbedResourceId::Touch(u8::try_from(n).expect("embed hw instances are u8"))
        }
        ResourceId::Display(n) => {
            EmbedResourceId::Display(u8::try_from(n).expect("embed hw instances are u8"))
        }
        ResourceId::Dir(n) => {
            EmbedResourceId::Dir(u8::try_from(n).expect("embed hw instances are u8"))
        }
        ResourceId::TxT(_) | ResourceId::RxT(_) => {
            unreachable!("typed channels are not supported in the embed mirror yet")
        }
    }
}

fn from_embed_res(r: EmbedResourceId) -> ResourceId {
    match r {
        EmbedResourceId::Stdout => ResourceId::Stdout,
        EmbedResourceId::Kv => ResourceId::Kv,
        EmbedResourceId::Secret => ResourceId::Secret,
        EmbedResourceId::Clock => ResourceId::Clock,
        EmbedResourceId::Http => ResourceId::Http,
        EmbedResourceId::Mono => ResourceId::Mono,
        EmbedResourceId::Stdin => ResourceId::Stdin,
        EmbedResourceId::Stderr => ResourceId::Stderr,
        EmbedResourceId::Log => ResourceId::Log,
        EmbedResourceId::FsRoot => ResourceId::FsRoot,
        EmbedResourceId::File => ResourceId::File,
        EmbedResourceId::Dns => ResourceId::Dns,
        EmbedResourceId::Net => ResourceId::Net,
        EmbedResourceId::NetScoped => ResourceId::NetScoped,
        EmbedResourceId::Conn => ResourceId::Conn,
        EmbedResourceId::Listener => ResourceId::Listener,
        EmbedResourceId::PublicRng => ResourceId::PublicRng,
        EmbedResourceId::KeyRng => ResourceId::KeyRng,
        EmbedResourceId::NonceCounter => ResourceId::NonceCounter,
        EmbedResourceId::Ota => ResourceId::Ota,
        EmbedResourceId::Tls => ResourceId::Tls,
        EmbedResourceId::Sched => ResourceId::Sched,
        EmbedResourceId::Tx => ResourceId::Tx,
        EmbedResourceId::Rx => ResourceId::Rx,
        EmbedResourceId::Env => ResourceId::Env,
        EmbedResourceId::Proc => ResourceId::Proc,
        EmbedResourceId::Child => ResourceId::Child,
        EmbedResourceId::Args => ResourceId::Args,
        EmbedResourceId::KeyStore => ResourceId::KeyStore,
        EmbedResourceId::Window => ResourceId::Window,
        EmbedResourceId::Clipboard => ResourceId::Clipboard,
        EmbedResourceId::Trust => ResourceId::Trust,
        EmbedResourceId::Exit => ResourceId::Exit,
        EmbedResourceId::TxOf(c) => ResourceId::TxOf(binaric::ir::Carry::ALL[c as usize]),
        EmbedResourceId::RxOf(c) => ResourceId::RxOf(binaric::ir::Carry::ALL[c as usize]),
        EmbedResourceId::Key(alg) => ResourceId::Key(match alg {
            binaric_embed::KeyAlg::MlDsa87 => binaric::ir::KeyAlg::MlDsa87,
            binaric_embed::KeyAlg::Ed25519 => binaric::ir::KeyAlg::Ed25519,
            binaric_embed::KeyAlg::Aes256Gcm => binaric::ir::KeyAlg::Aes256Gcm,
            binaric_embed::KeyAlg::HmacSha256 => binaric::ir::KeyAlg::HmacSha256,
            binaric_embed::KeyAlg::HmacSha384 => binaric::ir::KeyAlg::HmacSha384,
            binaric_embed::KeyAlg::HmacSha512 => binaric::ir::KeyAlg::HmacSha512,
            binaric_embed::KeyAlg::MlKem1024 => binaric::ir::KeyAlg::MlKem1024,
            binaric_embed::KeyAlg::KdfSecret => binaric::ir::KeyAlg::KdfSecret,
            binaric_embed::KeyAlg::EcdsaP384 => binaric::ir::KeyAlg::EcdsaP384,
        }),
        EmbedResourceId::Pin(n) => ResourceId::Pin(u16::from(n)),
        EmbedResourceId::Pwm(n) => ResourceId::Pwm(u16::from(n)),
        EmbedResourceId::I2c(n) => ResourceId::I2c(u16::from(n)),
        EmbedResourceId::Spi(n) => ResourceId::Spi(u16::from(n)),
        EmbedResourceId::Audio(n) => ResourceId::Audio(u16::from(n)),
        EmbedResourceId::Led(n) => ResourceId::Led(u16::from(n)),
        EmbedResourceId::Touch(n) => ResourceId::Touch(u16::from(n)),
        EmbedResourceId::Display(n) => ResourceId::Display(u16::from(n)),
        EmbedResourceId::Dir(n) => ResourceId::Dir(u16::from(n)),
        EmbedResourceId::TxT(_) | EmbedResourceId::RxT(_) => {
            unreachable!("typed channel ends cannot be converted without an XipImage")
        }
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
        .strip_prefix("#x\"")
        .and_then(|s| s.strip_suffix('"'))
        .expect("expected #x\"...\" literal");
    assert!(hex.len().is_multiple_of(2));
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

fn format_cli_arg(arg: &HostArg) -> String {
    match arg {
        HostArg::I64(v) => v.to_string(),
        HostArg::Bool(b) => b.to_string(),
        HostArg::Str(s) => s.clone(),
        HostArg::Bytes(b) => format!("#x\"{}\"", encode_hex(b)),
        HostArg::Cap(r) => format!("cap:{r:?}").to_ascii_lowercase(),
        HostArg::Sum { .. } => panic!("sum CLI args are not supported in phase6_v05_bytes"),
    }
}

fn parse_cli_outputs(stdout: &str, result_tys: &[Type]) -> Vec<HostResult> {
    let non_cap_tys: Vec<Type> = result_tys
        .iter()
        .filter(|t| !t.is_linear())
        .cloned()
        .collect();
    let raw_lines: Vec<&str> = stdout.split_terminator('\n').collect();
    assert_eq!(
        raw_lines.len(),
        non_cap_tys.len(),
        "line count mismatch reading ELF stdout: {stdout:?} vs {non_cap_tys:?}"
    );
    let mut out = Vec::with_capacity(result_tys.len());
    let mut line_idx = 0usize;
    for ty in result_tys {
        match ty {
            Type::I64 => {
                out.push(HostResult::I64(raw_lines[line_idx].parse().unwrap()));
                line_idx += 1;
            }
            Type::Bool => {
                out.push(HostResult::Bool(match raw_lines[line_idx] {
                    "true" => true,
                    "false" => false,
                    other => panic!("bad bool output '{other}'"),
                }));
                line_idx += 1;
            }
            Type::Buf => unreachable!("Buf cannot be a program result"),
            Type::Str => {
                out.push(HostResult::Str(raw_lines[line_idx].to_string()));
                line_idx += 1;
            }
            Type::Bytes => {
                out.push(HostResult::Bytes(decode_hex_lit(raw_lines[line_idx])));
                line_idx += 1;
            }
            Type::Cap(r) => out.push(HostResult::Cap(r.clone())),
            Type::Sum(_) => panic!("sum CLI outputs not handled in phase6_v05_bytes"),
        }
    }
    out
}

fn assert_pure_four_way(tag: &str, src: &str, cases: &[Vec<HostArg>], fuel: u64) {
    let tmp = TempDir::new(tag);
    let parsed = parse_program(src).expect(tag);
    let prog = canonicalize_and_hash(&parsed).expect(tag);
    let bc = compile_to_bytecode(&prog);
    let exec_bytes = bc.to_exec_bytes();
    let full_bytes = bc.to_bytes();
    assert_eq!(BytecodeImage::from_bytes(&full_bytes).unwrap(), bc);

    let xip = XipImage::validate(&exec_bytes, EFFECT_PURE).unwrap_or_else(|e| {
        panic!("{tag} XIP validation failed (len={}): {e}", bc.code.len());
    });
    assert_eq!(xip.core_hash, prog.hash);

    let elf_path = tmp.path.join(tag);
    compile_to_native(&prog, &EmptyResolver, &elf_path).expect(tag);

    let result_tys = &prog.program.regions[&prog.program.body].results;
    let mut scratch: VmScratch<128, 4096> = VmScratch::new();

    for (case_idx, args) in cases.iter().enumerate() {
        let mut h1 = RecordingHost::default();
        let r1 = exec_with_resolver(&prog, args.clone(), &mut h1, &EmptyResolver, fuel)
            .unwrap_or_else(|e| panic!("{tag}[{case_idx}] interp failed: {e}"));

        let mut h2 = RecordingHost::default();
        let r2 = vm_exec(&bc, args.clone(), &mut h2, &EmptyResolver, fuel)
            .unwrap_or_else(|e| panic!("{tag}[{case_idx}] std VM failed: {e}"));

        let cli_args: Vec<String> = args
            .iter()
            .filter(|a| !matches!(a, HostArg::Cap(_)))
            .map(format_cli_arg)
            .collect();
        let elf_out = Command::new(&elf_path)
            .args(&cli_args)
            .output()
            .expect("run native elf");
        assert!(
            elf_out.status.success(),
            "{tag}[{case_idx}] elf stderr: {}",
            String::from_utf8_lossy(&elf_out.stderr)
        );
        let r3 = parse_cli_outputs(&String::from_utf8_lossy(&elf_out.stdout), result_tys);

        let embed_args: Vec<EmbedHostArg<'_>> = args
            .iter()
            .map(|a| match a {
                HostArg::I64(v) => EmbedHostArg::I64(*v),
                HostArg::Bool(b) => EmbedHostArg::Bool(*b),
                HostArg::Str(s) => EmbedHostArg::Str(s.as_str()),
                HostArg::Bytes(b) => EmbedHostArg::Bytes(b.as_slice()),
                HostArg::Cap(r) => EmbedHostArg::Cap(to_embed_res(r.clone())),
                HostArg::Sum { .. } => unreachable!(),
            })
            .collect();
        let mut h4 = FullEmbedHost::default();
        let r4_raw = embed_vm_exec(&xip, &embed_args, &mut h4, &NoResolver, &mut scratch, fuel)
            .unwrap_or_else(|e| panic!("{tag}[{case_idx}] embed VM failed: {e}"));
        let r4: Vec<HostResult> = r4_raw
            .as_slice()
            .iter()
            .map(|r| match r {
                EmbedHostResult::I64(v) => HostResult::I64(*v),
                EmbedHostResult::Bool(b) => HostResult::Bool(*b),
                EmbedHostResult::Str(s) => HostResult::Str((*s).to_string()),
                EmbedHostResult::Bytes(b) => HostResult::Bytes(b.to_vec()),
                EmbedHostResult::Cap(res) => HostResult::Cap(from_embed_res(*res)),
                EmbedHostResult::Sum { .. } => unreachable!(),
            })
            .collect();

        assert_eq!(r1, r2, "{tag}[{case_idx}] interp != std VM");
        assert_eq!(r1, r3, "{tag}[{case_idx}] interp != LLVM ELF");
        assert_eq!(r1, r4, "{tag}[{case_idx}] interp != embed XIP VM");
    }
}

#[test]
fn multi_port_bytes_at_cse_and_sexpr_roundtrip() {
    let src = r#"(program [] ((%b bytes) (%i i64)) -> (bool i64)
  ((%ok1 %v1) (prim bytes_at %b %i))
  ((%ok2 %v2) (prim bytes_at %b %i))
  (%both_ok (prim and %ok1 %ok2))
  (%sum_v (prim add %v1 %v2))
  (results %both_ok %sum_v))"#;

    let parsed = parse_program(src).unwrap();
    let committed = canonicalize_and_hash(&parsed).unwrap();

    let bytes_at_count = committed
        .program
        .nodes
        .values()
        .filter(|n| matches!(n.kind, NodeKind::PrimOp(PrimOp::BytesAt)))
        .count();
    assert_eq!(
        bytes_at_count, 1,
        "expected CSE to merge duplicate multi-output BytesAt nodes"
    );

    let printed = print_program(&committed.program);
    let reparsed = parse_program(&printed).unwrap();
    let recommitted = canonicalize_and_hash(&reparsed).unwrap();
    assert_eq!(committed.hash, recommitted.hash);

    assert_pure_four_way(
        "cse_bytes_at",
        &printed,
        &[
            vec![HostArg::Bytes(b"abc".to_vec()), HostArg::I64(1)],
            vec![HostArg::Bytes(b"abc".to_vec()), HostArg::I64(-1)],
            vec![HostArg::Bytes(b"abc".to_vec()), HostArg::I64(3)],
        ],
        1_000,
    );
}

#[test]
fn primop_four_way_equivalence_and_edge_cases() {
    // 1. bytes_len, bytes_eq, bytes_concat, bytes_of_u8, bytes_at (including >u32::MAX idx)
    let src_bytes_core = r#"(program [] ((%a bytes) (%b bytes) (%idx i64) (%u i64)) -> (i64 bool bytes bool i64 bytes)
  (%len_a (prim bytes_len %a))
  (%eq_ab (prim bytes_eq %a %b))
  (%cat (prim bytes_concat %a %b))
  ((%at_ok %at_val) (prim bytes_at %cat %idx))
  (%single (prim bytes_of_u8 %u))
  (results %len_a %eq_ab %cat %at_ok %at_val %single))"#;
    assert_pure_four_way(
        "bytes_core",
        src_bytes_core,
        &[
            vec![
                HostArg::Bytes(vec![]),
                HostArg::Bytes(vec![0xab, 0xcd]),
                HostArg::I64(1),
                HostArg::I64(0),
            ],
            vec![
                HostArg::Bytes(vec![0x00, 0xff]),
                HostArg::Bytes(vec![0x00, 0xff]),
                HostArg::I64(-1),
                HostArg::I64(256),
            ],
            vec![
                HostArg::Bytes(vec![0x10, 0x20]),
                HostArg::Bytes(vec![0x30]),
                HostArg::I64(1i64 << 33),
                HostArg::I64(-1),
            ],
            vec![
                HostArg::Bytes(vec![0x41]),
                HostArg::Bytes(vec![0x42]),
                HostArg::I64(2),
                HostArg::I64(255),
            ],
        ],
        1_000,
    );

    // 2. bytes_slice (valid, zero-len at end, negative start/len, start+len overflow, OOB)
    let src_slice = r#"(program [] ((%b bytes) (%start i64) (%len i64)) -> (bool bytes)
  ((%ok %sl) (prim bytes_slice %b %start %len))
  (results %ok %sl))"#;
    assert_pure_four_way(
        "bytes_slice",
        src_slice,
        &[
            vec![
                HostArg::Bytes(b"abcdef".to_vec()),
                HostArg::I64(1),
                HostArg::I64(3),
            ],
            vec![
                HostArg::Bytes(b"abcdef".to_vec()),
                HostArg::I64(6),
                HostArg::I64(0),
            ],
            vec![
                HostArg::Bytes(b"abcdef".to_vec()),
                HostArg::I64(-1),
                HostArg::I64(2),
            ],
            vec![
                HostArg::Bytes(b"abcdef".to_vec()),
                HostArg::I64(2),
                HostArg::I64(-1),
            ],
            vec![
                HostArg::Bytes(b"abcdef".to_vec()),
                HostArg::I64(4),
                HostArg::I64(3),
            ],
            vec![
                HostArg::Bytes(b"abcdef".to_vec()),
                HostArg::I64(i64::MAX - 1),
                HostArg::I64(10),
            ],
        ],
        1_000,
    );

    // 3. str_as_bytes & str_from_bytes (ASCII, multibyte UTF-8, invalid/overlong/surrogate/truncated)
    let src_utf8 = r#"(program [] ((%s str) (%b bytes)) -> (bytes bool str bool)
  (%empty (const bytes #x""))
  (%sb (prim str_as_bytes %s))
  (%eq_empty (prim bytes_eq %sb %empty))
  ((%ok %decoded) (prim str_from_bytes %b))
  (results %sb %ok %decoded %eq_empty))"#;
    assert_pure_four_way(
        "str_utf8",
        src_utf8,
        &[
            vec![
                HostArg::Str("hello".to_string()),
                HostArg::Bytes("héllo".as_bytes().to_vec()),
            ],
            vec![
                HostArg::Str(String::new()),
                HostArg::Bytes(vec![0xff]), // invalid byte
            ],
            vec![
                HostArg::Str("é".to_string()),
                HostArg::Bytes(vec![0xc0, 0x80]), // overlong NUL
            ],
            vec![
                HostArg::Str("ok".to_string()),
                HostArg::Bytes(vec![0xed, 0xa0, 0x80]), // UTF-16 surrogate
            ],
            vec![
                HostArg::Str("ok".to_string()),
                HostArg::Bytes(vec![0xe2, 0x82]), // truncated 3-byte
            ],
        ],
        1_000,
    );

    // 4. Bitwise ops: bitor, bitxor, bitnot, shl, shru, shrs (including & 63 shift masking)
    let src_bits = r#"(program [] ((%x i64) (%y i64) (%s i64)) -> (i64 i64 i64 i64 i64 i64)
  (%bo (prim bitor %x %y))
  (%bx (prim bitxor %x %y))
  (%bn (prim bitnot %x))
  (%sl (prim shl %x %s))
  (%su (prim shr_u %x %s))
  (%ss (prim shr_s %x %s))
  (results %bo %bx %bn %sl %su %ss))"#;
    assert_pure_four_way(
        "bitwise_shifts",
        src_bits,
        &[
            vec![
                HostArg::I64(0x1234_5678),
                HostArg::I64(0x0f0f_f0f0),
                HostArg::I64(0),
            ],
            vec![HostArg::I64(-1), HostArg::I64(0x55aa), HostArg::I64(1)],
            vec![HostArg::I64(-1), HostArg::I64(1), HostArg::I64(63)],
            vec![
                HostArg::I64(0x1234_5678),
                HostArg::I64(-1),
                HostArg::I64(64),
            ], // 64 & 63 == 0
            vec![HostArg::I64(-2), HostArg::I64(0), HostArg::I64(-1)], // -1 & 63 == 63
            vec![HostArg::I64(i64::MIN), HostArg::I64(0), HostArg::I64(65)], // 65 & 63 == 1
        ],
        1_000,
    );
}

fn hex_encode_sexpr() -> &'static str {
    r#"(program [] ((%in bytes)) -> (bytes)
  (%n (prim bytes_len %in))
  (%k0 (const i64 0))
  (%empty (const bytes #x""))
  (%has (prim lt %k0 %n))
  (%res
    (gamma %has ((%g_in bytes %in) (%g_n i64 %n) (%g_i i64 %k0) (%g_acc bytes %empty)) -> (bytes)
      (branch false ((%f_in bytes) (%f_n i64) (%f_i i64) (%f_acc bytes)) -> (bytes)
        (results %f_acc))
      (branch true ((%t_in bytes) (%t_n i64) (%t_i i64) (%t_acc bytes)) -> (bytes)
        ((%l_in %l_n %l_i %l_acc)
          (theta ((%in_v bytes %t_in) (%n_v i64 %t_n) (%i_v i64 %t_i) (%acc_v bytes %t_acc))
            (%k1 (const i64 1))
            (%k4 (const i64 4))
            (%k10 (const i64 10))
            (%k15 (const i64 15))
            (%k48 (const i64 48))
            (%k87 (const i64 87))
            ((%ok %b) (prim bytes_at %in_v %i_v))
            (%hi (prim shr_u %b %k4))
            (%lo (prim bitand %b %k15))
            (%hi_dig (prim lt %hi %k10))
            (%hi_ch
              (if %hi_dig
                (then (%ha (prim add %hi %k48)) (results %ha))
                (else (%hb (prim add %hi %k87)) (results %hb))))
            (%lo_dig (prim lt %lo %k10))
            (%lo_ch
              (if %lo_dig
                (then (%la (prim add %lo %k48)) (results %la))
                (else (%lb (prim add %lo %k87)) (results %lb))))
            (%hi_b (prim bytes_of_u8 %hi_ch))
            (%lo_b (prim bytes_of_u8 %lo_ch))
            (%pair (prim bytes_concat %hi_b %lo_b))
            (%next_acc (prim bytes_concat %acc_v %pair))
            (%next_i (prim add %i_v %k1))
            (%cont (prim lt %next_i %n_v))
            (results %cont %in_v %n_v %next_i %next_acc)))
        (results %l_acc))))
  (results %res))"#
}

fn crc32_ieee_sexpr() -> &'static str {
    r#"(program [] ((%data bytes)) -> (i64)
  (%n (prim bytes_len %data))
  (%k0 (const i64 0))
  (%mask32 (const i64 4294967295))
  (%has (prim lt %k0 %n))
  (%crc
    (gamma %has ((%g_d bytes %data) (%g_n i64 %n) (%g_i i64 %k0) (%g_crc i64 %mask32)) -> (i64)
      (branch false ((%f_d bytes) (%f_n i64) (%f_i i64) (%f_crc i64)) -> (i64)
        (%fk0 (const i64 0))
        (results %fk0))
      (branch true ((%t_d bytes) (%t_n i64) (%t_i i64) (%t_crc i64)) -> (i64)
        ((%r_d %r_n %r_i %r_crc)
          (theta ((%d_v bytes %t_d) (%n_v i64 %t_n) (%i_v i64 %t_i) (%c_v i64 %t_crc))
            (%bk0 (const i64 0))
            (%k1 (const i64 1))
            (%k8 (const i64 8))
            (%poly (const i64 3988292384))
            ((%ok %byte) (prim bytes_at %d_v %i_v))
            (%seeded (prim bitxor %c_v %byte))
            ((%b_end %c_end)
              (theta ((%bit_i i64 %bk0) (%bc_v i64 %seeded))
                (%ik1 (const i64 1))
                (%ik8 (const i64 8))
                (%ipoly (const i64 3988292384))
                (%lsb (prim bitand %bc_v %ik1))
                (%shr (prim shr_u %bc_v %ik1))
                (%odd (prim eq %lsb %ik1))
                (%step
                  (if %odd
                    (then (%xp (prim bitxor %shr %ipoly)) (results %xp))
                    (else (results %shr))))
                (%next_bit (prim add %bit_i %ik1))
                (%b_cont (prim lt %next_bit %ik8))
                (results %b_cont %next_bit %step)))
            (%next_i (prim add %i_v %k1))
            (%cont (prim lt %next_i %n_v))
            (results %cont %d_v %n_v %next_i %c_end)))
        (%t_mask (const i64 4294967295))
        (%final (prim bitxor %r_crc %t_mask))
        (results %final))))
  (results %crc))"#
}

#[test]
fn whitebox_hex_encode_and_crc32_four_way() {
    assert_pure_four_way(
        "hex_encode",
        hex_encode_sexpr(),
        &[
            vec![HostArg::Bytes(vec![])],
            vec![HostArg::Bytes(vec![0x00, 0x09, 0x0a, 0x5f, 0xff, 0xa5])],
        ],
        50_000,
    );

    assert_pure_four_way(
        "crc32_ieee",
        crc32_ieee_sexpr(),
        &[
            vec![HostArg::Bytes(vec![])],
            vec![HostArg::Bytes(b"123456789".to_vec())],
        ],
        100_000,
    );

    // Explicit mathematical check on IEEE CRC-32 test vector "123456789" -> 0xCBF43926 (3421780262)
    let crc_prog = canonicalize_and_hash(&parse_program(crc32_ieee_sexpr()).unwrap()).unwrap();
    let mut h = RecordingHost::default();
    let res = exec_with_resolver(
        &crc_prog,
        vec![HostArg::Bytes(b"123456789".to_vec())],
        &mut h,
        &EmptyResolver,
        100_000,
    )
    .unwrap();
    assert_eq!(res, vec![HostResult::I64(0xCBF4_3926)]);
    assert_eq!(res, vec![HostResult::I64(3_421_780_262)]);
}

#[test]
fn tier0_preserve_bedrocks_and_stdio_pipeline() {
    let tmp = TempDir::new("bedrocks_v05");

    // 1. kv_lookup, secret_eq, mono_now_ns, sleep_ms
    let src_bedrocks = r#"(program [kv secret clock] ((%kv (cap kv)) (%sec (cap secret)) (%m (cap mono)) (%prov bytes)) -> ((cap kv) (cap secret) (cap mono) bool i64 bool i64 bool i64)
  (%k0_str (const str "k_zero"))
  (%kmiss_str (const str "k_miss"))
  (%zero (const i64 0))
  (%kv1 (bedrock kv_put %kv %k0_str %zero))
  ((%kv2 %hit0 %val0) (bedrock kv_lookup %kv1 %k0_str))
  ((%kv3 %hit_miss %val_miss) (bedrock kv_lookup %kv2 %kmiss_str))
  (%sec_name (const bytes #x"4150495f4b4559"))
  ((%sec1 %seq_ok) (bedrock secret_eq %sec %sec_name %prov))
  ((%m1 %t1) (bedrock mono_now_ns %m))
  (%ms5 (const i64 5))
  (%m2 (bedrock sleep_ms %m1 %ms5))
  ((%m3 %t2) (bedrock mono_now_ns %m2))
  (%dt (prim sub %t2 %t1))
  (results %kv3 %sec1 %m3 %hit0 %val0 %hit_miss %val_miss %seq_ok %dt))"#;

    let bedrock_prog = canonicalize_and_hash(&parse_program(src_bedrocks).unwrap()).unwrap();
    let bedrock_bc = compile_to_bytecode(&bedrock_prog);
    let bedrock_exec = bedrock_bc.to_exec_bytes();
    let bedrock_xip =
        XipImage::validate(&bedrock_exec, EFFECT_KV | EFFECT_SECRET | EFFECT_CLOCK).unwrap();
    let bedrock_elf = tmp.path.join("bedrocks_v05");
    compile_to_native(&bedrock_prog, &EmptyResolver, &bedrock_elf).unwrap();

    // Verify LLVM entry alloca hoisting & -std=c99 -Wall -Wextra -Werror on full v0.5 program
    let ll_mod = emit_llvm_module(&bedrock_prog, &EmptyResolver).unwrap();
    let fn_start = ll_mod.ir_text.find("define ").unwrap();
    let body_br = ll_mod.ir_text[fn_start..]
        .find("br label %r0_entry")
        .unwrap();
    for (idx, _) in ll_mod.ir_text[fn_start..].match_indices("alloca ") {
        assert!(
            idx < body_br,
            "alloca after entry branch at offset {idx} in v0.5 bedrock IR"
        );
    }
    let ll_w = tmp.path.join("v05_warn.ll");
    let c_w = tmp.path.join("v05_warn.c");
    let bin_w = tmp.path.join("v05_warn");
    std::fs::write(&ll_w, &ll_mod.ir_text).unwrap();
    std::fs::write(&c_w, emit_c_runtime_shim(&bedrock_prog)).unwrap();
    let w_check = Command::new("clang")
        .args([
            "-O2",
            "-std=c99",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wno-override-module",
        ])
        .arg(&ll_w)
        .arg(&c_w)
        .args(if cfg!(windows) {
            &["-lws2_32"][..]
        } else {
            &[]
        })
        .arg("-o")
        .arg(&bin_w)
        .output()
        .unwrap();
    assert!(
        w_check.status.success() && w_check.stderr.is_empty(),
        "clang -Wall -Wextra -Werror on v0.5 failed: {}",
        String::from_utf8_lossy(&w_check.stderr)
    );

    let mut scratch: VmScratch<128, 2048> = VmScratch::new();
    for (prov, exp_sec_ok) in [
        (b"s3cr3t!".to_vec(), true),
        (b"s3cr3tx".to_vec(), false), // same len, different byte
        (b"s3cr3".to_vec(), false),   // wrong len
    ] {
        let mut h1 = RecordingHost {
            mono_ns: 1_000_000,
            ..Default::default()
        };
        h1.secrets
            .insert("API_KEY".to_string(), "s3cr3t!".to_string());
        let r1 = exec_with_resolver(
            &bedrock_prog,
            vec![
                HostArg::Cap(ResourceId::Kv),
                HostArg::Cap(ResourceId::Secret),
                HostArg::Cap(ResourceId::Mono),
                HostArg::Bytes(prov.clone()),
            ],
            &mut h1,
            &EmptyResolver,
            10_000,
        )
        .unwrap();

        let mut h2 = RecordingHost {
            mono_ns: 1_000_000,
            ..Default::default()
        };
        h2.secrets
            .insert("API_KEY".to_string(), "s3cr3t!".to_string());
        let r2 = vm_exec(
            &bedrock_bc,
            vec![
                HostArg::Cap(ResourceId::Kv),
                HostArg::Cap(ResourceId::Secret),
                HostArg::Cap(ResourceId::Mono),
                HostArg::Bytes(prov.clone()),
            ],
            &mut h2,
            &EmptyResolver,
            10_000,
        )
        .unwrap();

        let elf_out = Command::new(&bedrock_elf)
            .env("BINARIC_SECRET_API_KEY", "s3cr3t!")
            .env("BINARIC_MONO_NS", "1000000")
            .arg(format!("#x\"{}\"", encode_hex(&prov)))
            .output()
            .unwrap();
        assert!(elf_out.status.success());
        let r3 = parse_cli_outputs(
            &String::from_utf8_lossy(&elf_out.stdout),
            &bedrock_prog.program.regions[&bedrock_prog.program.body].results,
        );

        let mut h4 = FullEmbedHost {
            mono_ns: 1_000_000,
            ..Default::default()
        };
        h4.secrets.insert(b"API_KEY".to_vec(), b"s3cr3t!".to_vec());
        let r4_raw = embed_vm_exec(
            &bedrock_xip,
            &[
                EmbedHostArg::Cap(EmbedResourceId::Kv),
                EmbedHostArg::Cap(EmbedResourceId::Secret),
                EmbedHostArg::Cap(EmbedResourceId::Mono),
                EmbedHostArg::Bytes(&prov),
            ],
            &mut h4,
            &NoResolver,
            &mut scratch,
            10_000,
        )
        .unwrap();
        let r4: Vec<HostResult> = r4_raw
            .as_slice()
            .iter()
            .map(|r| match r {
                EmbedHostResult::I64(v) => HostResult::I64(*v),
                EmbedHostResult::Bool(b) => HostResult::Bool(*b),
                EmbedHostResult::Cap(res) => HostResult::Cap(from_embed_res(*res)),
                _ => unreachable!(),
            })
            .collect();

        assert_eq!(
            r1[3..],
            vec![
                HostResult::Bool(true),
                HostResult::I64(0),
                HostResult::Bool(false),
                HostResult::I64(0),
                HostResult::Bool(exp_sec_ok),
                HostResult::I64(5_000_000),
            ]
        );
        assert_eq!(r1, r2);
        assert_eq!(r1, r3);
        assert_eq!(r1, r4);
    }

    // Verify missing secret returns false & real OS monotonic clock advances without BINARIC_MONO_NS
    let real_clk = Command::new(&bedrock_elf)
        .env_remove("BINARIC_SECRET_API_KEY")
        .env_remove("BINARIC_MONO_NS")
        .arg("#x\"73336372337421\"")
        .output()
        .unwrap();
    assert!(real_clk.status.success());
    let real_parsed = parse_cli_outputs(
        &String::from_utf8_lossy(&real_clk.stdout),
        &bedrock_prog.program.regions[&bedrock_prog.program.body].results,
    );
    assert_eq!(real_parsed[7], HostResult::Bool(false)); // missing secret
    let HostResult::I64(dt_real) = real_parsed[8] else {
        panic!("expected i64 dt");
    };
    assert!(dt_real >= 0, "monotonic clock went backwards: {dt_real}");

    // 2. End-to-end store-composed binary stdin -> @hex_encode -> stream_write + stderr_write + negative stream_read
    let store_dir = tmp.path.join("store");
    let store = Store::open(&store_dir).unwrap();
    let hex_prog = canonicalize_and_hash(&parse_program(hex_encode_sexpr()).unwrap()).unwrap();
    let hex_hash = store.put(&hex_prog).unwrap();
    store.bind_name("hex_encode", hex_hash).unwrap();

    let src_pipe = r#"(program [io] ((%in (cap stdin)) (%out (cap stdout)) (%err (cap stderr))) -> ((cap stdin) (cap stdout) (cap stderr))
  (%max64 (const i64 64))
  ((%in1 %r_ok %raw %r_err) (bedrock stream_read %in %max64))
  (%hex (call @hex_encode %raw))
  ((%out1 %w_ok %w_n) (bedrock stream_write %out %hex))
  (%prefix (const bytes #x"6f6b3a"))
  (%w_str (prim i64_to_str %w_n))
  (%w_bytes (prim str_as_bytes %w_str))
  (%diag (prim bytes_concat %prefix %w_bytes))
  ((%err1 %e_ok %e_n) (bedrock stderr_write %err %diag))
  (%neg1 (const i64 -1))
  ((%in2 %neg_ok %neg_data %neg_err) (bedrock stream_read %in1 %neg1))
  (%e_neg_str (prim i64_to_str %neg_err))
  (%e_neg_b (prim str_as_bytes %e_neg_str))
  (%e_neg_pre (const bytes #x"2c653d"))
  (%e_neg_msg (prim bytes_concat %e_neg_pre %e_neg_b))
  ((%err2 %e2_ok %e2_n) (bedrock stderr_write %err1 %e_neg_msg))
  (results %in2 %out1 %err2))"#;

    let resolver_ref = &store as &dyn CallTargetResolver;
    let parsed_pipe = parse_program_with_resolver(src_pipe, Some(resolver_ref)).unwrap();
    let pipe_prog = canonicalize_and_hash(&parsed_pipe).unwrap();
    let pipe_bc = compile_to_bytecode(&pipe_prog);
    let hex_bc = compile_to_bytecode(&hex_prog);
    let pipe_exec = pipe_bc.to_exec_bytes();
    let hex_exec = hex_bc.to_exec_bytes();
    let pipe_xip = XipImage::validate(&pipe_exec, EFFECT_IO).unwrap();
    let hex_xip = XipImage::validate(&hex_exec, EFFECT_PURE).unwrap();

    let pipe_elf = tmp.path.join("stdio_pipe");
    compile_to_native(&pipe_prog, &store, &pipe_elf).unwrap();

    let binary_input = vec![0x00u8, 0x01, 0x7f, 0x80, 0xfe, 0xff];

    // 1. Interp
    let mut hi = RecordingHost {
        stdin_buf: binary_input.clone(),
        ..Default::default()
    };
    let ri = exec_with_resolver(
        &pipe_prog,
        vec![
            HostArg::Cap(ResourceId::Stdin),
            HostArg::Cap(ResourceId::Stdout),
            HostArg::Cap(ResourceId::Stderr),
        ],
        &mut hi,
        &store,
        50_000,
    )
    .unwrap();
    assert_eq!(
        ri,
        vec![
            HostResult::Cap(ResourceId::Stdin),
            HostResult::Cap(ResourceId::Stdout),
            HostResult::Cap(ResourceId::Stderr),
        ]
    );
    assert_eq!(hi.stdout_stream, b"00017f80feff");
    assert_eq!(hi.stderr_stream, b"ok:12,e=22");

    // 2. std BIRC VM
    let mut hv = RecordingHost {
        stdin_buf: binary_input.clone(),
        ..Default::default()
    };
    vm_exec(
        &pipe_bc,
        vec![
            HostArg::Cap(ResourceId::Stdin),
            HostArg::Cap(ResourceId::Stdout),
            HostArg::Cap(ResourceId::Stderr),
        ],
        &mut hv,
        &store,
        50_000,
    )
    .unwrap();
    assert_eq!(hv.stdout_stream, hi.stdout_stream);
    assert_eq!(hv.stderr_stream, hi.stderr_stream);

    // 3. LLVM 18 ELF with real OS binary pipes
    let mut child = Command::new(&pipe_elf)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&binary_input)
        .unwrap();
    let pipe_out = child.wait_with_output().unwrap();
    assert!(pipe_out.status.success());
    assert_eq!(pipe_out.stdout, b"00017f80feff");
    assert_eq!(pipe_out.stderr, b"ok:12,e=22");

    // 4. #![no_std] XIP VM with callee SliceResolver
    let callees = [hex_xip];
    let embed_res = SliceResolver(&callees);
    let mut he = FullEmbedHost {
        stdin: binary_input,
        ..Default::default()
    };
    let mut pipe_scratch: VmScratch<128, 2048> = VmScratch::new();
    embed_vm_exec(
        &pipe_xip,
        &[
            EmbedHostArg::Cap(EmbedResourceId::Stdin),
            EmbedHostArg::Cap(EmbedResourceId::Stdout),
            EmbedHostArg::Cap(EmbedResourceId::Stderr),
        ],
        &mut he,
        &embed_res,
        &mut pipe_scratch,
        50_000,
    )
    .unwrap();
    assert_eq!(he.stdout_stream, b"00017f80feff");
    assert_eq!(he.stderr_stream, b"ok:12,e=22");
}

#[test]
fn v05_backwards_compat_hello_loop_and_flag_bytes_pool() {
    let (_ed, hello_prog) = Editor::replay_trace(&hello_loop_trace()).unwrap();
    assert_eq!(
        binaric::ir::SubgraphHash(hello_prog.hash).to_hex(),
        "a78475f00a4f3c3c60001a0310b92c5079c813d8bba8d4ec29a908d203d4671e"
    );

    let hello_bc = compile_to_bytecode(&hello_prog);
    let exec_bytes = hello_bc.to_exec_bytes();
    let full_bytes = hello_bc.to_bytes();
    // BIRC header: [0..4]="BIRC", [4]=version(1), [5]=flags
    assert_eq!(
        exec_bytes[5] & (1 << 1),
        0,
        "hello_loop must not set FLAG_BYTES_POOL"
    );
    assert_eq!(
        full_bytes[5] & (1 << 1),
        0,
        "hello_loop full must not set FLAG_BYTES_POOL"
    );
    assert_eq!(
        exec_bytes[5] & (1 << 2),
        0,
        "hello_loop must not set FLAG_SUM_TYPES"
    );
    assert_eq!(
        full_bytes[5] & (1 << 2),
        0,
        "hello_loop full must not set FLAG_SUM_TYPES"
    );

    let bytes_lit_src = r#"(program [] () -> (bytes)
  (%b (const bytes #x"deadbeef"))
  (results %b))"#;
    let bytes_prog = canonicalize_and_hash(&parse_program(bytes_lit_src).unwrap()).unwrap();
    let bytes_bc = compile_to_bytecode(&bytes_prog);
    let b_exec = bytes_bc.to_exec_bytes();
    let b_full = bytes_bc.to_bytes();
    assert_ne!(
        b_exec[5] & (1 << 1),
        0,
        "Lit::Bytes image must set FLAG_BYTES_POOL"
    );
    assert_ne!(
        b_full[5] & (1 << 1),
        0,
        "Lit::Bytes full image must set FLAG_BYTES_POOL"
    );
    assert_eq!(BytecodeImage::from_bytes(&b_full).unwrap(), bytes_bc);
    let xip = XipImage::validate(&b_exec, EFFECT_PURE).unwrap();
    assert_eq!(xip.bytes_at(0).unwrap(), &[0xde, 0xad, 0xbe, 0xef]);
}
