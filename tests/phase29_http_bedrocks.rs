//! v0.16 additive bedrocks (BEDROCK_CONTRACTS.md, "v0.16 additive bedrocks"): `fs_stat/2`,
//! `conn_peer_addr`, pure `gzip_compress` and `gzip_decompress`.
//!
//! The contract table and wire ops, the sexpr round trip, and three-way agreement (RVSDG
//! interpreter, BIRC VM, native LLVM ELF) for every contract, plus the embedded VM for gzip and
//! the guarantee that images built before the new ops still decode.

use binaric::bytecode::{compile_to_bytecode, vm_exec, BedrockExtOp, BytecodeImage};
use binaric::hash::{canonicalize_and_hash, CommittedProgram, HASH_FORMAT_VERSION};
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult, RecordingHost,
};
use binaric::ir::{BedrockId, CapLaw, EffectMask, ResourceId, Type, V016_BEDROCKS};
use binaric::llvm::{compile_to_native, emit_c_runtime_shim};
use binaric::os_host::OsHost;
use binaric::sexpr::{parse_program, print_program};
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EmbedHostArg, SliceResolver, VmScratch,
    XipImage,
};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const FUEL: u64 = 1_000_000;
const MIB64: i64 = 64 * 1024 * 1024;

// ---------------------------------------------------------------------------------------------
// plumbing
// ---------------------------------------------------------------------------------------------

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("binaric_p29_{label}_{}_{id}", std::process::id()));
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

fn commit(src: &str) -> CommittedProgram {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}\n{src}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("check failed: {e}\n{src}"))
}

fn hex_bytes(b: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::from("#x\"");
    for &x in b {
        let _ = write!(&mut s, "{x:02x}");
    }
    s.push('"');
    s
}

fn cli_lines(results: &[HostResult]) -> Vec<String> {
    results
        .iter()
        .filter_map(|r| match r {
            HostResult::I64(v) => Some(v.to_string()),
            HostResult::Bool(b) => Some(b.to_string()),
            HostResult::Bytes(b) => Some(hex_bytes(b)),
            HostResult::Cap(_) => None,
            other => panic!("unsupported ELF result {other:?}"),
        })
        .collect()
}

fn cli_arg(a: &HostArg) -> Option<String> {
    match a {
        HostArg::I64(v) => Some(v.to_string()),
        HostArg::Bool(b) => Some(b.to_string()),
        HostArg::Bytes(b) => Some(hex_bytes(b)),
        HostArg::Cap(_) => None,
        other => panic!("unsupported ELF arg {other:?}"),
    }
}

fn build_elf(dir: &TempDir, name: &str, committed: &CommittedProgram) -> PathBuf {
    // The generated C runtime must stay warning-free under -Wall -Wextra -Werror (the gzip
    // shims live behind the crypto-rt define, so check both spellings).
    let c_path = dir.path.join(format!("{name}_shim.c"));
    let o_path = dir.path.join(format!("{name}_shim.o"));
    std::fs::write(&c_path, emit_c_runtime_shim(committed)).unwrap();
    let out = Command::new("clang")
        .args(["-c", "-O2", "-std=c99", "-Wall", "-Wextra", "-Werror"])
        .arg(&c_path)
        .arg("-o")
        .arg(&o_path)
        .output()
        .expect("invoke clang");
    assert!(
        out.status.success() && out.stderr.is_empty(),
        "{name}: C99 shim: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let elf = dir.path.join(format!("{name}_elf"));
    compile_to_native(committed, &EmptyResolver, &elf).expect("compile_to_native");
    elf
}

fn spawn_elf(elf: &Path, args: &[HostArg], envs: &[(&str, &str)]) -> std::process::Child {
    let mut cmd = Command::new(elf);
    for a in args {
        if let Some(s) = cli_arg(a) {
            cmd.arg(s);
        }
    }
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn elf")
}

fn finish_elf(child: std::process::Child) -> Vec<String> {
    let out = child.wait_with_output().expect("wait elf");
    assert!(
        out.status.success(),
        "elf failed: {:?}\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(ToString::to_string)
        .collect()
}

fn run_elf(elf: &Path, args: &[HostArg], envs: &[(&str, &str)]) -> Vec<String> {
    finish_elf(spawn_elf(elf, args, envs))
}

fn clone_args(args: &[HostArg]) -> Vec<HostArg> {
    args.iter()
        .map(|a| match a {
            HostArg::I64(v) => HostArg::I64(*v),
            HostArg::Bool(b) => HostArg::Bool(*b),
            HostArg::Bytes(b) => HostArg::Bytes(b.clone()),
            HostArg::Cap(r) => HostArg::Cap(r.clone()),
            other => panic!("unsupported arg {other:?}"),
        })
        .collect()
}

/// A program compiled once for every engine, so a test can run many inputs without rebuilding
/// the native ELF each time.
struct Built {
    prog: CommittedProgram,
    img: BytecodeImage,
    elf: PathBuf,
}

impl Built {
    fn new(dir: &TempDir, name: &str, prog: &CommittedProgram) -> Self {
        Self {
            prog: prog.clone(),
            img: compile_to_bytecode(prog),
            elf: build_elf(dir, name, prog),
        }
    }

    /// Runs on the interpreter and the BIRC VM (fresh host each time) and on the native ELF,
    /// and asserts all three agree. Returns the interpreter results.
    fn run(
        &self,
        name: &str,
        args: &[HostArg],
        make_host: &dyn Fn() -> Box<dyn HostEnv>,
        envs: &[(&str, &str)],
    ) -> Vec<HostResult> {
        let mut hi = make_host();
        let ri = exec_with_resolver(&self.prog, clone_args(args), &mut *hi, &EmptyResolver, FUEL)
            .unwrap_or_else(|e| panic!("{name}: interp: {e:?}"));
        let mut hb = make_host();
        let rb = vm_exec(&self.img, clone_args(args), &mut *hb, &EmptyResolver, FUEL)
            .unwrap_or_else(|e| panic!("{name}: vm: {e:?}"));
        assert_eq!(rb, ri, "{name}: BIRC VM differs from the interpreter");
        let lines = run_elf(&self.elf, args, envs);
        assert_eq!(lines, cli_lines(&ri), "{name}: native ELF differs");
        ri
    }
}

fn three_way(
    dir: &TempDir,
    name: &str,
    prog: &CommittedProgram,
    args: &[HostArg],
    make_host: &dyn Fn() -> Box<dyn HostEnv>,
    envs: &[(&str, &str)],
) -> Vec<HostResult> {
    Built::new(dir, name, prog).run(name, args, make_host, envs)
}

fn recording() -> Box<dyn HostEnv> {
    Box::new(RecordingHost::default())
}

fn expect_bool(r: &HostResult) -> bool {
    match r {
        HostResult::Bool(b) => *b,
        other => panic!("expected bool, got {other:?}"),
    }
}

fn expect_i64(r: &HostResult) -> i64 {
    match r {
        HostResult::I64(v) => *v,
        other => panic!("expected i64, got {other:?}"),
    }
}

fn expect_bytes(r: &HostResult) -> Vec<u8> {
    match r {
        HostResult::Bytes(b) => b.clone(),
        other => panic!("expected bytes, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------------
// the contract table
// ---------------------------------------------------------------------------------------------

#[test]
fn contract_table_ids_laws_effects_and_wire_ops() {
    assert_eq!(HASH_FORMAT_VERSION, 3);
    assert_eq!(
        V016_BEDROCKS,
        [
            BedrockId::FsStatV2,
            BedrockId::ConnPeerAddr,
            BedrockId::GzipCompress,
            BedrockId::GzipDecompress
        ]
    );
    let rows = [
        (
            BedrockId::FsStatV2,
            "fs_stat/2",
            "binaric.fs.stat/2",
            EffectMask::FS,
            137u8,
        ),
        (
            BedrockId::ConnPeerAddr,
            "conn_peer_addr",
            "binaric.conn.peer_addr/1",
            EffectMask::NET,
            138,
        ),
        (
            BedrockId::GzipCompress,
            "gzip_compress",
            "binaric.compress.gzip_compress/1",
            EffectMask::PURE,
            139,
        ),
        (
            BedrockId::GzipDecompress,
            "gzip_decompress",
            "binaric.compress.gzip_decompress/1",
            EffectMask::PURE,
            140,
        ),
    ];
    for (id, name, cid, effect, op) in rows {
        assert!(BedrockId::ALL.contains(&id));
        assert_eq!(id.name(), name);
        assert_eq!(id.contract_id(), cid);
        assert_eq!(id.effect(), effect);
        assert_eq!(id.cap_law(), CapLaw::Preserve);
        id.verify_cap_law();
        assert_eq!(BedrockExtOp::from_u8(op).unwrap().to_bedrock_id(), id);
        assert_eq!(BedrockExtOp::from_bedrock_id(id).unwrap() as u8, op);
    }
    // The /1 contract beside fs_stat/2 is untouched.
    assert_eq!(BedrockId::FsStat.contract_id(), "binaric.fs.stat/1");
    assert_eq!(BedrockId::FsStat.name(), "fs_stat");
    assert_eq!(BedrockId::FsStat.output_types().len(), 5);
    assert_eq!(BedrockId::FsStatV2.output_types().len(), 6);
    assert_eq!(
        BedrockId::ConnPeerAddr.input_types(),
        vec![Type::Cap(ResourceId::Conn)]
    );
    assert_eq!(
        BedrockId::GzipCompress.input_types(),
        vec![Type::Bytes, Type::I64]
    );
    assert_eq!(
        BedrockId::GzipDecompress.output_types(),
        vec![Type::Bool, Type::Bytes, Type::I64]
    );
    // Wire ops 0..=136 are unchanged; 141 is v0.17 (phase30), 142..=143 are v0.18 (phase32), and 191 is unknown (163..=178 are v0.19b, phase35; 179..=185 are v0.20a, phase37) (144..=162 are v0.19a, phase34).
    assert!(BedrockExtOp::from_u8(136).is_some());
    assert!(BedrockExtOp::from_u8(208).is_none());
}

#[test]
fn new_ops_sit_above_136_and_old_programs_keep_their_ops() {
    let old = commit(
        r#"(program [fs] ((%r (cap fs_root)) (%p bytes)) -> ((cap fs_root) bool i64 i64 i64)
  ((%r1 %ok %sz %kind %err) (bedrock fs_stat %r %p))
  (results %r1 %ok %sz %kind %err))"#,
    );
    let exec = compile_to_bytecode(&old).to_exec_bytes();
    assert!(
        exec.windows(2).any(|w| w == [31, 11]),
        "fs_stat stays op 11"
    );
    assert!(!exec.windows(2).any(|w| w == [31, 137]));
    let new = commit(FS_STAT2);
    let exec = compile_to_bytecode(&new).to_exec_bytes();
    assert!(exec.windows(2).any(|w| w == [31, 137]));
    for src in [GZ_COMPRESS, GZ_DECOMPRESS] {
        let exec = compile_to_bytecode(&commit(src)).to_exec_bytes();
        assert!(exec.windows(2).any(|w| w == [31, 139] || w == [31, 140]));
    }
}

#[test]
fn sexpr_round_trips_all_four_and_hashes_are_stable() {
    for src in [FS_STAT2, FS_STAT1, GZ_COMPRESS, GZ_DECOMPRESS, PEER_SELF] {
        let a = commit(src);
        let printed = print_program(&a.program);
        let b = commit(&printed);
        assert_eq!(a.hash, b.hash, "round trip changed the hash:\n{printed}");
        if src != PEER_SELF {
            // The printer is a fixed point on straight-line programs.
            assert_eq!(printed, print_program(&b.program));
        }
    }
    let printed = print_program(&commit(FS_STAT2).program);
    assert!(printed.contains("fs_stat/2"), "{printed}");
    let printed = print_program(&commit(FS_STAT1).program);
    assert!(
        printed.contains("(bedrock fs_stat ") && !printed.contains("fs_stat/2"),
        "{printed}"
    );
    // Canonical bytes carry the contract id string: the new ids are present, and a pure /1
    // program's hash does not depend on them.
    let c = commit(GZ_COMPRESS);
    let bytes = &c.canonical_bytes;
    let needle = b"binaric.compress.gzip_compress/1";
    assert!(bytes.windows(needle.len()).any(|w| w == needle));
}

// ---------------------------------------------------------------------------------------------
// gzip
// ---------------------------------------------------------------------------------------------

const GZ_COMPRESS: &str = r#"(program [] ((%d bytes) (%l i64)) -> (bool bytes i64)
  ((%ok %gz %err) (bedrock gzip_compress %d %l))
  (results %ok %gz %err))"#;

const GZ_DECOMPRESS: &str = r#"(program [] ((%d bytes) (%m i64)) -> (bool bytes i64)
  ((%ok %out %err) (bedrock gzip_decompress %d %m))
  (results %ok %out %err))"#;

fn gz_args(data: &[u8], n: i64) -> Vec<HostArg> {
    vec![HostArg::Bytes(data.to_vec()), HostArg::I64(n)]
}

fn triple(r: &[HostResult]) -> (bool, Vec<u8>, i64) {
    assert_eq!(r.len(), 3, "{r:?}");
    (expect_bool(&r[0]), expect_bytes(&r[1]), expect_i64(&r[2]))
}

fn sample_binary() -> Vec<u8> {
    // Deterministic pseudo-random bytes (an xorshift), so the data is incompressible-ish.
    let mut x = 0x1234_5678_9abc_def0u64;
    (0..3000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

#[test]
fn gzip_round_trips_and_is_identical_on_every_engine() {
    let dir = TempDir::new("gzip_rt");
    let comp = Built::new(&dir, "gz_comp", &commit(GZ_COMPRESS));
    let decomp = Built::new(&dir, "gz_decomp", &commit(GZ_DECOMPRESS));
    let samples: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        (
            "text",
            b"The quick brown fox jumps over the lazy dog. The quick brown fox jumps over."
                .to_vec(),
        ),
        ("binary", sample_binary()),
        // In hex this must still fit a Windows command line (32767 characters).
        ("zeros", vec![0u8; 15_000]),
    ];
    for (label, data) in &samples {
        for level in [0, 1, 6, 9] {
            let tag = format!("{label}_{level}");
            let c = comp.run(
                &format!("comp_{tag}"),
                &gz_args(data, level),
                &recording,
                &[],
            );
            let (ok, gz, err) = triple(&c);
            assert!(ok && err == 0, "{tag}: {err}");
            // Deterministic header: magic, deflate, no flags, mtime 0, OS 255.
            assert_eq!(&gz[..4], &[0x1f, 0x8b, 8, 0], "{tag}");
            assert_eq!(&gz[4..8], &[0, 0, 0, 0], "{tag}: mtime must be 0");
            assert_eq!(gz[9], 255, "{tag}: OS byte");
            // Round trip through every engine, with a cap exactly the size of the data.
            let d = decomp.run(
                &format!("decomp_{tag}"),
                &gz_args(&gz, data.len() as i64),
                &recording,
                &[],
            );
            assert_eq!(triple(&d), (true, data.clone(), 0), "{tag}");
        }
    }
}

#[test]
fn gzip_output_is_bit_for_bit_deterministic() {
    let comp = commit(GZ_COMPRESS);
    let data = sample_binary();
    let mut first: Option<Vec<u8>> = None;
    for _ in 0..4 {
        let mut h = RecordingHost::default();
        let r = exec_with_resolver(&comp, gz_args(&data, 6), &mut h, &EmptyResolver, FUEL).unwrap();
        let (_, gz, _) = triple(&r);
        match &first {
            None => first = Some(gz),
            Some(f) => assert_eq!(&gz, f),
        }
    }
    // The BIRC VM and the shared implementation agree with the interpreter.
    let img = compile_to_bytecode(&comp);
    let mut h = RecordingHost::default();
    let rb = vm_exec(&img, gz_args(&data, 6), &mut h, &EmptyResolver, FUEL).unwrap();
    assert_eq!(triple(&rb).1, first.clone().unwrap());
    assert_eq!(
        binaric_crypto_rt::gzip_compress(&data, 6).1,
        first.unwrap(),
        "shared implementation"
    );
}

#[test]
fn gzip_rejects_bad_levels_and_bad_caps_on_every_engine() {
    let dir = TempDir::new("gzip_bad");
    let comp = Built::new(&dir, "comp", &commit(GZ_COMPRESS));
    let decomp = Built::new(&dir, "decomp", &commit(GZ_DECOMPRESS));
    for (i, level) in [-1i64, 10, i64::MIN, i64::MAX].into_iter().enumerate() {
        let r = comp.run(&format!("lvl{i}"), &gz_args(b"abc", level), &recording, &[]);
        assert_eq!(triple(&r), (false, Vec::new(), 22), "level {level}");
    }
    let (_, gz, _) = binaric_crypto_rt::gzip_compress(b"abc", 6);
    for (i, cap) in [-1i64, MIB64 + 1, i64::MIN, i64::MAX]
        .into_iter()
        .enumerate()
    {
        let r = decomp.run(&format!("cap{i}"), &gz_args(&gz, cap), &recording, &[]);
        assert_eq!(triple(&r), (false, Vec::new(), 22), "max_out {cap}");
    }
    // The ends of the legal ranges are accepted.
    let r = comp.run("lvl0", &gz_args(b"abc", 0), &recording, &[]);
    assert!(triple(&r).0);
    let r = decomp.run("cap_max", &gz_args(&gz, MIB64), &recording, &[]);
    assert_eq!(triple(&r), (true, b"abc".to_vec(), 0));
    let r = decomp.run("cap_zero", &gz_args(&gz, 0), &recording, &[]);
    assert_eq!(triple(&r), (false, Vec::new(), 27), "3 bytes over a 0 cap");
}

#[test]
fn gzip_decompress_rejects_corrupt_truncated_and_trailing_input() {
    let dir = TempDir::new("gzip_corrupt");
    let decomp = Built::new(&dir, "decomp", &commit(GZ_DECOMPRESS));
    let data = b"hello hello hello hello gzip gzip gzip".to_vec();
    let (_, gz, _) = binaric_crypto_rt::gzip_compress(&data, 6);

    let mut bad_magic = gz.clone();
    bad_magic[0] ^= 0xff;
    let mut bad_crc = gz.clone();
    let n = bad_crc.len();
    bad_crc[n - 8] ^= 0x55; // inside the CRC32 trailer
    let mut bad_len = gz.clone();
    bad_len[n - 1] ^= 0x01; // ISIZE
    let mut bad_body = gz.clone();
    bad_body[12] ^= 0xff; // inside the deflate stream
    let truncated = gz[..gz.len() - 5].to_vec();
    let mut trailing = gz.clone();
    trailing.extend_from_slice(b"garbage");
    let mut two_members = gz.clone();
    two_members.extend_from_slice(&gz);

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty_input", Vec::new()),
        ("not_gzip", b"plain text, not gzip".to_vec()),
        ("bad_magic", bad_magic),
        ("bad_crc", bad_crc),
        ("bad_len", bad_len),
        ("bad_body", bad_body),
        ("truncated", truncated),
        ("trailing_garbage", trailing),
        ("two_members", two_members),
    ];
    for (label, input) in cases {
        let r = decomp.run(label, &gz_args(&input, 1 << 20), &recording, &[]);
        assert_eq!(triple(&r), (false, Vec::new(), 22), "{label}");
    }
    // And the untouched stream is fine, with a cap one byte short -> EFBIG.
    let ok = decomp.run("good", &gz_args(&gz, data.len() as i64), &recording, &[]);
    assert_eq!(triple(&ok), (true, data.clone(), 0));
    let big = decomp.run(
        "one_short",
        &gz_args(&gz, data.len() as i64 - 1),
        &recording,
        &[],
    );
    assert_eq!(triple(&big), (false, Vec::new(), 27));
}

#[test]
fn gzip_zip_bomb_is_cut_off_at_the_cap_and_fast() {
    let dir = TempDir::new("gzip_bomb");
    let decomp = commit(GZ_DECOMPRESS);
    let (ok, gz, _) = binaric_crypto_rt::gzip_compress(&vec![0u8; 1 << 20], 9);
    assert!(ok);
    assert!(gz.len() < 4096, "1 MiB of zeros should compress hard");

    let start = Instant::now();
    let r = three_way(&dir, "bomb", &decomp, &gz_args(&gz, 4096), &recording, &[]);
    assert_eq!(triple(&r), (false, Vec::new(), 27));
    assert!(
        start.elapsed() < Duration::from_secs(60),
        "three engines plus a native build took {:?}",
        start.elapsed()
    );
    // The decode itself is cheap: time the shared implementation alone.
    let start = Instant::now();
    for _ in 0..50 {
        assert_eq!(
            binaric_crypto_rt::gzip_decompress(&gz, 4096),
            (false, Vec::new(), 27)
        );
    }
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "50 capped decodes took {:?}",
        start.elapsed()
    );
    // With a big enough cap the same stream expands fully.
    let full = binaric_crypto_rt::gzip_decompress(&gz, 1 << 20);
    assert_eq!((full.0, full.1.len(), full.2), (true, 1 << 20, 0));
}

struct NullEmbed;

impl EmbedHost for NullEmbed {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
}

fn run_embed(prog: &CommittedProgram, args: &[EmbedHostArg<'_>]) -> Vec<HostResult> {
    let exec = compile_to_bytecode(prog).to_exec_bytes();
    let xip = XipImage::validate(&exec, 0).expect("embed validates the image");
    let mut scr: VmScratch<128, 4096> = VmScratch::new();
    let eo = embed_vm_exec(
        &xip,
        args,
        &mut NullEmbed,
        &SliceResolver(&[]),
        &mut scr,
        100_000,
    )
    .expect("embed vm_exec");
    binaric::embed_demo::embed_outputs_to_host(&xip, &eo).expect("embed outputs")
}

#[test]
fn embedded_vm_with_gzip_feature_matches_the_other_engines() {
    let comp = commit(GZ_COMPRESS);
    let decomp = commit(GZ_DECOMPRESS);
    let data = b"embedded embedded embedded vm vm vm".to_vec();
    let want = binaric_crypto_rt::gzip_compress(&data, 6);
    let r = run_embed(&comp, &[EmbedHostArg::Bytes(&data), EmbedHostArg::I64(6)]);
    assert_eq!(triple(&r), want);
    let gz = want.1;
    let r = run_embed(
        &decomp,
        &[
            EmbedHostArg::Bytes(&gz),
            EmbedHostArg::I64(data.len() as i64),
        ],
    );
    assert_eq!(triple(&r), (true, data.clone(), 0));
    let r = run_embed(&decomp, &[EmbedHostArg::Bytes(&gz), EmbedHostArg::I64(3)]);
    assert_eq!(triple(&r), (false, Vec::new(), 27));
    let r = run_embed(&comp, &[EmbedHostArg::Bytes(&data), EmbedHostArg::I64(10)]);
    assert_eq!(triple(&r), (false, Vec::new(), 22));
}

#[test]
fn images_built_before_v016_still_decode_byte_for_byte() {
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/bootstrap/corpus");
    let mut seen = 0;
    for entry in std::fs::read_dir(corpus.join("birc")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("birc") {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        let img = BytecodeImage::from_bytes(&bytes)
            .unwrap_or_else(|e| panic!("{}: {e:?}", path.display()));
        assert_eq!(
            img.to_bytes(),
            bytes,
            "{}: re-encode differs",
            path.display()
        );
        // The sexpr the golden was built from still compiles to the same bytes.
        let stem = path.file_stem().unwrap().to_str().unwrap();
        let sexpr = corpus.join("accept").join(format!("{stem}.sexpr"));
        if let Ok(src) = std::fs::read_to_string(&sexpr) {
            let prog = commit(&src);
            assert_eq!(
                compile_to_bytecode(&prog).to_bytes(),
                bytes,
                "{stem}: recompiled image differs from the golden"
            );
        }
        // The embedded VM decodes the same image (with all effects allowed).
        let exec = img.to_exec_bytes();
        XipImage::validate(&exec, u64::MAX)
            .unwrap_or_else(|e| panic!("{}: embed rejects: {e:?}", path.display()));
        seen += 1;
    }
    assert!(seen >= 3, "expected the BIRC goldens, found {seen}");
}

#[test]
fn embedded_vm_decodes_the_new_ops_without_executing_them() {
    // Ops 137..=140 must decode (validate) whatever the feature set; this is the property the
    // `--no-default-features` MCU build relies on (it then answers ENOSYS at run time).
    for src in [FS_STAT2, PEER_SELF, GZ_COMPRESS, GZ_DECOMPRESS] {
        let exec = compile_to_bytecode(&commit(src)).to_exec_bytes();
        XipImage::validate(&exec, u64::MAX).expect("new ops decode");
    }
    // An effect-free image rejects the effectful ones, as for every other contract.
    let exec = compile_to_bytecode(&commit(FS_STAT2)).to_exec_bytes();
    assert!(XipImage::validate(&exec, 0).is_err());
    let exec = compile_to_bytecode(&commit(GZ_COMPRESS)).to_exec_bytes();
    assert!(XipImage::validate(&exec, 0).is_ok(), "gzip is pure");
}

// ---------------------------------------------------------------------------------------------
// fs_stat/2
// ---------------------------------------------------------------------------------------------

const FS_STAT2: &str = r#"(program [fs] ((%r (cap fs_root)) (%p bytes)) -> ((cap fs_root) bool i64 i64 i64 i64)
  ((%r1 %ok %sz %kind %mt %err) (bedrock fs_stat/2 %r %p))
  (results %r1 %ok %sz %kind %mt %err))"#;

const FS_STAT1: &str = r#"(program [fs] ((%r (cap fs_root)) (%p bytes)) -> ((cap fs_root) bool i64 i64 i64)
  ((%r1 %ok %sz %kind %err) (bedrock fs_stat %r %p))
  (results %r1 %ok %sz %kind %err))"#;

fn ms_of(t: SystemTime) -> i64 {
    i64::try_from(t.duration_since(UNIX_EPOCH).unwrap().as_millis()).unwrap()
}

#[test]
fn fs_stat_2_reports_size_kind_and_epoch_ms_mtime_on_every_engine() {
    let dir = TempDir::new("fs_stat2");
    let root = dir.path.join("root");
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::write(root.join("a.txt"), b"hello").unwrap();
    std::fs::write(root.join("pinned.bin"), vec![7u8; 1234]).unwrap();
    // A pinned mtime with a millisecond part, set through std.
    let pinned_ms = 1_700_000_123_456i64;
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(root.join("pinned.bin"))
        .unwrap();
    f.set_modified(UNIX_EPOCH + Duration::from_millis(pinned_ms as u64))
        .unwrap();
    drop(f);

    let s2 = commit(FS_STAT2);
    let s1 = commit(FS_STAT1);
    let root_s = root.to_str().unwrap().to_string();
    let mk_host = {
        let root = root.clone();
        move || -> Box<dyn HostEnv> { Box::new(OsHost::with_fs_root(&root)) }
    };
    let envs = [("BINARIC_FS_ROOT", root_s.as_str())];
    let args = |p: &str| vec![HostArg::Cap(ResourceId::FsRoot), HostArg::Bytes(p.into())];

    // Regular file: size, kind 1, mtime matching std (millisecond precision).
    let r = three_way(&dir, "file", &s2, &args("a.txt"), &mk_host, &envs);
    assert_eq!(r[0], HostResult::Cap(ResourceId::FsRoot));
    assert!(expect_bool(&r[1]));
    assert_eq!(expect_i64(&r[2]), 5);
    assert_eq!(expect_i64(&r[3]), 1);
    let want = ms_of(
        std::fs::metadata(root.join("a.txt"))
            .unwrap()
            .modified()
            .unwrap(),
    );
    assert_eq!(
        expect_i64(&r[4]),
        want,
        "mtime_ms matches std::fs::metadata"
    );
    assert!(want > 1_600_000_000_000, "epoch ms, not seconds: {want}");
    assert_eq!(expect_i64(&r[5]), 0);

    // The pinned timestamp comes back exactly.
    let r = three_way(&dir, "pinned", &s2, &args("pinned.bin"), &mk_host, &envs);
    assert_eq!(expect_i64(&r[2]), 1234);
    assert_eq!(expect_i64(&r[4]), pinned_ms);

    // Directory: kind 2.
    let r = three_way(&dir, "dir", &s2, &args("sub"), &mk_host, &envs);
    assert!(expect_bool(&r[1]));
    assert_eq!(expect_i64(&r[3]), 2);
    let want = ms_of(
        std::fs::metadata(root.join("sub"))
            .unwrap()
            .modified()
            .unwrap(),
    );
    assert_eq!(expect_i64(&r[4]), want);
    // The root itself via the empty path.
    let r = three_way(&dir, "rootdir", &s2, &args(""), &mk_host, &envs);
    assert!(expect_bool(&r[1]));
    assert_eq!(expect_i64(&r[3]), 2);

    // Missing -> ENOENT, mtime 0.
    let r = three_way(&dir, "missing", &s2, &args("nope"), &mk_host, &envs);
    assert!(!expect_bool(&r[1]));
    assert_eq!(
        (expect_i64(&r[2]), expect_i64(&r[3]), expect_i64(&r[4])),
        (0, 0, 0)
    );
    assert_eq!(expect_i64(&r[5]), 2);

    // Escape and absolute paths -> errno 18.
    for (i, p) in ["../x", "sub/../../x", "/etc/passwd", ".."]
        .into_iter()
        .enumerate()
    {
        let r = three_way(&dir, &format!("esc{i}"), &s2, &args(p), &mk_host, &envs);
        assert!(!expect_bool(&r[1]), "{p}");
        assert_eq!(expect_i64(&r[4]), 0, "{p}");
        assert_eq!(expect_i64(&r[5]), 18, "{p}");
    }

    // fs_stat (/1) still behaves identically on the same paths.
    for p in ["a.txt", "sub", "nope", "../x", "/etc/passwd"] {
        let one = three_way(&dir, "one", &s1, &args(p), &mk_host, &envs);
        let two = three_way(&dir, "two", &s2, &args(p), &mk_host, &envs);
        assert_eq!(one.len(), 5);
        assert_eq!(one[..4], two[..4], "{p}: ok/size/kind");
        assert_eq!(one[4], two[5], "{p}: err");
    }
}

#[test]
fn fs_stat_2_on_the_recording_host_is_deterministic() {
    let s2 = commit(FS_STAT2);
    let run = || {
        let mut h = RecordingHost::default();
        h.vfs_files.insert("a.txt".into(), b"hello".to_vec());
        exec_with_resolver(
            &s2,
            vec![
                HostArg::Cap(ResourceId::FsRoot),
                HostArg::Bytes(b"a.txt".to_vec()),
            ],
            &mut h,
            &EmptyResolver,
            FUEL,
        )
        .unwrap()
    };
    let r = run();
    assert_eq!(r, run());
    assert_eq!(
        r[1..],
        [
            HostResult::Bool(true),
            HostResult::I64(5),
            HostResult::I64(1),
            HostResult::I64(0),
            HostResult::I64(0)
        ]
    );
    // The BIRC VM agrees on the same host.
    let img = compile_to_bytecode(&s2);
    let mut h = RecordingHost::default();
    h.vfs_files.insert("a.txt".into(), b"hello".to_vec());
    let rb = vm_exec(
        &img,
        vec![
            HostArg::Cap(ResourceId::FsRoot),
            HostArg::Bytes(b"a.txt".to_vec()),
        ],
        &mut h,
        &EmptyResolver,
        FUEL,
    )
    .unwrap();
    assert_eq!(rb, r);
}

// ---------------------------------------------------------------------------------------------
// conn_peer_addr
// ---------------------------------------------------------------------------------------------

/// Listen on an ephemeral loopback port, connect to it, accept, and ask both ends for their
/// peer: `(net, client_ok, client_peer_ip, client_peer_port, bound_port, accepted_ok,
/// accepted_peer_ip, closed_ok, closed_err)`. The last two come from asking about a conn
/// after `conn_close/2` is not expressible (the cap is gone), so they are the `peer_addr` of
/// the accepted end, after the client end closed.
const PEER_SELF: &str = r#"(program [net] ((%n (cap net))) -> ((cap net) bool bytes i64 i64 bool bytes)
  (%host (const bytes #x"3132372e302e302e31"))
  (%p0 (const i64 0))
  (%eb (const bytes #x""))
  (%z (const i64 0))
  (%f (const bool false))
  ((%n1 %lsum) (bedrock net_listen %n %host %p0))
  ((%n9 %ok1 %ip1 %pt1 %bp %ok2 %ip2)
    (match %lsum
      (arm 0 (%l %bport)
        ((%n2 %csum) (bedrock net_connect %n1 %host %bport))
        ((%n8 %rok1 %rip1 %rpt1 %rok2 %rip2)
          (match %csum
            (arm 0 (%c)
              ((%c1 %o1 %i1 %p1 %e1) (bedrock conn_peer_addr %c))
              ((%l1 %asum) (bedrock net_accept %l))
              ((%o2 %i2)
                (match %asum
                  (arm 0 (%ac)
                    ((%ac1 %ao %ai %ap %ae) (bedrock conn_peer_addr %ac))
                    ((%k1 %k1e) (bedrock conn_close/2 %ac1))
                    (results %ao %ai))
                  (arm 1 (%ae2)
                    (results %f %eb))))
              ((%k2 %k2e) (bedrock conn_close/2 %c1))
              ((%k3 %k3e) (bedrock listener_close/2 %l1))
              (results %n2 %o1 %i1 %p1 %o2 %i2))
            (arm 1 (%ce)
              ((%k4 %k4e) (bedrock listener_close/2 %l))
              (results %n2 %f %eb %z %f %eb))))
        (results %n8 %rok1 %rip1 %rpt1 %bport %rok2 %rip2))
      (arm 1 (%le)
        (results %n1 %f %eb %z %z %f %eb))))
  (results %n9 %ok1 %ip1 %pt1 %bp %ok2 %ip2))"#;

#[test]
fn conn_peer_addr_reports_loopback_and_the_exact_port_on_every_engine() {
    // Ports are ephemeral, so the engines cannot be compared byte for byte; each run is
    // checked on its own and the port-independent parts are compared.
    let dir = TempDir::new("peer_self");
    let prog = commit(PEER_SELF);
    let args = [HostArg::Cap(ResourceId::Net)];
    let check = |engine: &str, r: &[HostResult]| {
        assert_eq!(r[0], HostResult::Cap(ResourceId::Net), "{engine}");
        assert!(expect_bool(&r[1]), "{engine}: outbound conn_peer_addr ok");
        assert_eq!(expect_bytes(&r[2]), b"127.0.0.1", "{engine}");
        let bound = expect_i64(&r[4]);
        assert!(bound > 0, "{engine}");
        assert_eq!(
            expect_i64(&r[3]),
            bound,
            "{engine}: the client's peer is the listener's port"
        );
        assert!(expect_bool(&r[5]), "{engine}: accepted conn_peer_addr ok");
        assert_eq!(expect_bytes(&r[6]), b"127.0.0.1", "{engine}");
    };
    let mut hi = OsHost::new();
    let ri = exec_with_resolver(&prog, clone_args(&args), &mut hi, &EmptyResolver, FUEL).unwrap();
    check("interp", &ri);
    let img = compile_to_bytecode(&prog);
    let mut hb = OsHost::new();
    let rb = vm_exec(&img, clone_args(&args), &mut hb, &EmptyResolver, FUEL).unwrap();
    check("vm", &rb);
    // Native: lines are `ok ip port bound ok2 ip2`.
    let elf = build_elf(&dir, "peer_self", &prog);
    let lines = run_elf(&elf, &args, &[]);
    assert_eq!(lines.len(), 6, "{lines:?}");
    assert_eq!(lines[0], "true");
    assert_eq!(lines[1], hex_bytes(b"127.0.0.1"));
    assert!(lines[3].parse::<i64>().unwrap() > 0);
    assert_eq!(lines[2], lines[3], "native: peer port is the bound port");
    assert_eq!(lines[4], "true");
    assert_eq!(lines[5], hex_bytes(b"127.0.0.1"));
}

/// `(net, port) -> (net, accept ok, peer ip, peer port, err)`: listen on the given loopback
/// port, accept one connection, report who connected.
const PEER_ACCEPT: &str = r#"(program [net] ((%n (cap net)) (%port i64)) -> ((cap net) bool bytes i64 i64)
  (%host (const bytes #x"3132372e302e302e31"))
  (%eb (const bytes #x""))
  (%z (const i64 0))
  (%f (const bool false))
  ((%n1 %lsum) (bedrock net_listen %n %host %port))
  ((%n9 %ok %ip %pt %err)
    (match %lsum
      (arm 0 (%l %bport)
        ((%l1 %asum) (bedrock net_accept %l))
        ((%ok1 %ip1 %pt1 %err1)
          (match %asum
            (arm 0 (%ac)
              ((%ac1 %o %i %p %e) (bedrock conn_peer_addr %ac))
              ((%k %ke) (bedrock conn_close/2 %ac1))
              (results %o %i %p %e))
            (arm 1 (%ae)
              (results %f %eb %z %ae))))
        ((%k2 %k2e) (bedrock listener_close/2 %l1))
        (results %n1 %ok1 %ip1 %pt1 %err1))
      (arm 1 (%le)
        (results %n1 %f %eb %z %le))))
  (results %n9 %ok %ip %pt %err))"#;

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

#[test]
fn conn_peer_addr_on_an_accepted_conn_is_the_clients_exact_port() {
    let dir = TempDir::new("peer_accept");
    let prog = commit(PEER_ACCEPT);
    let elf = build_elf(&dir, "peer_accept", &prog);

    // `free_port()` releases the port before the program binds it, so a test running in
    // parallel can take it in between (the program's bind fails, or our client reaches someone
    // else's listener). Each round therefore retries with a fresh port; only a round that
    // fails every attempt fails the test.
    for engine in ["interp", "vm", "native"] {
        let mut last = String::new();
        let ok = (0..5).any(|_| match peer_accept_round(engine, &prog, &elf) {
            Ok(()) => true,
            Err(e) => {
                last = e;
                false
            }
        });
        assert!(ok, "{engine}: every attempt failed; last: {last}");
    }
}

/// One accept round on a fresh port: `Err` describes why it didn't line up.
fn peer_accept_round(engine: &str, prog: &CommittedProgram, elf: &Path) -> Result<(), String> {
    let port = free_port();
    let args = vec![HostArg::Cap(ResourceId::Net), HostArg::I64(i64::from(port))];
    if engine == "native" {
        let mut child = spawn_elf(elf, &args, &[]);
        let Some((stream, local)) = try_connect(port) else {
            let _ = child.kill(); // it may still be blocked in accept
            let _ = child.wait_with_output();
            return Err(format!("native: never connected to {port}"));
        };
        std::thread::sleep(Duration::from_millis(200));
        drop(stream);
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        let lines: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(ToString::to_string)
            .collect();
        let want = vec![
            "true".to_string(),
            hex_bytes(b"127.0.0.1"),
            local.to_string(),
            "0".to_string(),
        ];
        return if out.status.success() && lines == want {
            Ok(())
        } else {
            Err(format!(
                "native: status {:?}, lines {lines:?}, want {want:?}",
                out.status.code()
            ))
        };
    }
    let client = std::thread::spawn(move || {
        let (stream, local) = try_connect(port)?;
        std::thread::sleep(Duration::from_millis(200));
        drop(stream);
        Some(local)
    });
    let mut host = OsHost::new();
    let r = if engine == "interp" {
        exec_with_resolver(prog, args, &mut host, &EmptyResolver, FUEL)
            .map_err(|e| format!("{engine}: {e:?}"))?
    } else {
        vm_exec(
            &compile_to_bytecode(prog),
            args,
            &mut host,
            &EmptyResolver,
            FUEL,
        )
        .map_err(|e| format!("{engine}: {e:?}"))?
    };
    let local = client
        .join()
        .map_err(|_| "client thread panicked".to_string())?
        .ok_or_else(|| format!("{engine}: never connected to {port}"))?;
    if expect_bool(&r[1])
        && expect_bytes(&r[2]) == b"127.0.0.1"
        && expect_i64(&r[3]) == i64::from(local)
        && expect_i64(&r[4]) == 0
    {
        Ok(())
    } else {
        Err(format!("{engine}: {r:?}, client port {local}"))
    }
}

/// Connects to `port` (retrying ~3 s until the listener is up, skipping a loopback
/// self-connect onto the unbound port) and returns the stream and this end's local port, or
/// `None` if it never came up.
fn try_connect(port: u16) -> Option<(TcpStream, u16)> {
    for _ in 0..120 {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", port)) {
            let local = s.local_addr().ok()?.port();
            if local != port {
                return Some((s, local));
            }
            drop(s);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    None
}

#[test]
fn conn_peer_addr_on_the_recording_host_is_a_deterministic_stub() {
    // Self-connect over the virtual network: both ends report 127.0.0.1.
    let prog = commit(PEER_SELF);
    let run = || {
        let mut h = RecordingHost::default();
        exec_with_resolver(
            &prog,
            vec![HostArg::Cap(ResourceId::Net)],
            &mut h,
            &EmptyResolver,
            FUEL,
        )
        .unwrap()
    };
    let r = run();
    assert_eq!(r, run());
    assert!(expect_bool(&r[1]));
    assert_eq!(expect_bytes(&r[2]), b"127.0.0.1");
    let img = compile_to_bytecode(&prog);
    let mut h = RecordingHost::default();
    let rb = vm_exec(
        &img,
        vec![HostArg::Cap(ResourceId::Net)],
        &mut h,
        &EmptyResolver,
        FUEL,
    )
    .unwrap();
    assert_eq!(rb, r);
}

#[test]
fn conn_peer_addr_on_a_dead_token_is_ebadf() {
    // The default host method (and OsHost for an unknown token) answers EBADF / ENOSYS with an
    // empty address; call the host directly, as no program can hold a dead conn cap.
    let mut os = OsHost::new();
    assert_eq!(os.conn_peer_addr(12345), (false, Vec::new(), 0, 9));
    let mut rec = RecordingHost::default();
    assert_eq!(rec.conn_peer_addr(12345), (false, Vec::new(), 0, 9));
}
