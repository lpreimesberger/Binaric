//! v0.26 `conn_set_deadline` (`binaric.conn.set_deadline/1`, wire op 212): one time limit over every
//! later operation on a connection, on the interpreter, the BIRC VM and native ELF. The peers here
//! keep each socket call inside its timeout, which `conn_set_timeouts` cannot stop.

use binaric::bytecode::{compile_to_bytecode, vm_exec, BedrockExtOp};
use binaric::hash::{canonicalize_and_hash, CommittedProgram, HASH_FORMAT_VERSION};
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult, RecordingHost,
};
use binaric::ir::{
    BedrockId, CapLaw, EffectMask, ResourceId, Type, MAX_CONN_TIMEOUT_MS, V026_BEDROCKS,
};
use binaric::llvm::{compile_to_native, emit_c_runtime_shim};
use binaric::os_host::OsHost;
use binaric::sexpr::{parse_program, print_program};
use binaric_crypto_rt::tls::{TlsConfig, TlsSession};
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EmbedHostArg, ResourceId as EmbedRes,
    SliceResolver, VmScratch, XipImage,
};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const FUEL: u64 = 1_000_000_000;
const ENGINES: [&str; 3] = ["interp", "vm", "native"];
const EBADF: i64 = 9;
const EINVAL: i64 = 22;
const ENOSYS: i64 = 38;
const ETIMEDOUT: i64 = 110;
/// How long the trickling peers keep going: far above the deadlines they are cut off by.
const PEER_LIFE: Duration = Duration::from_secs(30);
/// A run that ended before its peer gave up.
const CUT_OFF: Duration = Duration::from_secs(20);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("binaric_p50_{label}_{}_{id}", std::process::id()));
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

fn connect_with_retry(port: u16) -> TcpStream {
    for _ in 0..400 {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", port)) {
            // Guard against a loopback TCP self-connect onto the not-yet-bound port.
            if s.local_addr().map(|a| a.port()).ok() != Some(port) {
                return s;
            }
            drop(s);
        }
        thread::sleep(Duration::from_millis(15));
    }
    panic!("never connected to 127.0.0.1:{port}");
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

fn build_elf(dir: &TempDir, name: &str, committed: &CommittedProgram) -> PathBuf {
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
        "{name}: C99 shim warning/error: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let elf = dir.path.join(format!("{name}_elf"));
    compile_to_native(committed, &EmptyResolver, &elf).expect("compile_to_native");
    elf
}

struct Pki {
    ca_pem: String,
    cert_pem: String,
    key_pem: String,
}

fn pki(name: &str) -> Pki {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "binaric test ca");
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec![name.to_string()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    Pki {
        ca_pem: ca.pem(),
        cert_pem: leaf.pem(),
        key_pem: leaf_key.serialize_pem(),
    }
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

/// The engine's outputs after the leading `net` cap, as ELF-style text lines.
fn run(
    engine: &str,
    prog: &CommittedProgram,
    elf: &Path,
    pki: Option<&(Pki, PathBuf, PathBuf)>,
    port: u16,
    ints: &[i64],
) -> Vec<String> {
    let mut args = vec![HostArg::Cap(ResourceId::Net), HostArg::I64(i64::from(port))];
    args.extend(ints.iter().map(|v| HostArg::I64(*v)));
    if engine == "native" {
        let mut cmd = Command::new(elf);
        cmd.arg(port.to_string());
        cmd.args(ints.iter().map(i64::to_string));
        if let Some((_, cert, key)) = pki {
            cmd.env("BINARIC_TLS_CERT", cert)
                .env("BINARIC_TLS_KEY", key);
        }
        let out = cmd.output().expect("run elf");
        assert!(
            out.status.success(),
            "elf: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        return String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
    }
    let mut h = OsHost::new();
    if let Some((p, _, _)) = pki {
        h = h
            .with_tls_identity_pem_bytes(p.cert_pem.as_bytes(), p.key_pem.as_bytes())
            .unwrap();
    }
    let r = if engine == "interp" {
        exec_with_resolver(prog, args, &mut h, &EmptyResolver, FUEL).unwrap()
    } else {
        let image = compile_to_bytecode(prog);
        vm_exec(&image, args, &mut h, &EmptyResolver, FUEL).unwrap()
    };
    let handles = h.live_handles();
    assert_eq!((handles.conns, handles.tls_sessions), (0, 0), "{engine}");
    r[1..]
        .iter()
        .map(|v| match v {
            HostResult::I64(v) => v.to_string(),
            HostResult::Bool(v) => v.to_string(),
            HostResult::Bytes(b) => hex_bytes(b),
            other => panic!("unexpected output {other:?}"),
        })
        .collect()
}

/// Runs `peer` against the program on every engine at once, telling it when the program is done;
/// returns `(engine, outputs, elapsed)`.
fn on_every_engine(
    label: &str,
    src: &str,
    pki: Option<&(Pki, PathBuf, PathBuf)>,
    ints: &[i64],
    peer: impl Fn(TcpStream, &AtomicBool) + Sync,
) -> Vec<(&'static str, Vec<String>, Duration)> {
    let dir = TempDir::new(label);
    let prog = commit(src);
    let elf = build_elf(&dir, label, &prog);
    let ports = free_ports();
    let done = [(); 3].map(|()| AtomicBool::new(false));
    thread::scope(|s| {
        let runs: Vec<_> = ENGINES
            .into_iter()
            .zip(ports)
            .zip(&done)
            .map(|((engine, port), done)| {
                let (prog, elf, peer) = (&prog, &elf, &peer);
                s.spawn(move || peer(connect_with_retry(port), done));
                s.spawn(move || {
                    let t0 = Instant::now();
                    let out = run(engine, prog, elf, pki, port, ints);
                    done.store(true, Ordering::Relaxed);
                    (engine, out, t0.elapsed())
                })
            })
            .collect();
        runs.into_iter().map(|r| r.join().unwrap()).collect()
    })
}

/// Three distinct free ports: all are held until the last one is picked.
fn free_ports() -> [u16; 3] {
    let held = [(); 3].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
    [0, 1, 2].map(|i: usize| held[i].local_addr().unwrap().port())
}

/// One byte per read, so the sender keeps making progress but never finishes. Leaving early
/// resets the connection, which the sender would not report as `ETIMEDOUT`.
fn read_slowly(mut s: TcpStream, done: &AtomicBool) {
    let t0 = Instant::now();
    while !done.load(Ordering::Relaxed)
        && t0.elapsed() < PEER_LIFE
        && matches!(s.read(&mut [0u8; 1]), Ok(1))
    {
        thread::sleep(Duration::from_millis(20));
    }
}

/// `%blob` = `2^%dbl` KiB.
const BLOB: &str = r#"
  (%kib (const i64 1024))
  (%one (const i64 1))
  ((%blob0 %_bn)
    (theta ((%b bytes %seed) (%k i64 %z))
      (%b2 (prim bytes_concat %b %b))
      (%k1 (prim add %k %one))
      (%more (prim lt %k1 %dbl))
      (results %more %b2 %k1)))"#;

/// accept; set `ms1` then `ms2`; read; write 2^dbl * 8 bytes; close.
fn raw_server() -> String {
    format!(
        r#"(program [net] ((%n (cap net)) (%port i64) (%ms1 i64) (%ms2 i64) (%dbl i64)) -> ((cap net) i64 i64 bytes i64 bool i64 i64)
  (%host (const bytes #x"3132372e302e302e31"))
  (%eb (const bytes #x""))
  (%seed (const bytes #x"0001020304050607"))
  (%z (const i64 0))
  (%f (const bool false))
  (%max (const i64 64)){BLOB}
  ((%n1 %lsum) (bedrock net_listen %n %host %port))
  ((%r1 %r2 %r3 %r4 %r5 %r6 %r7)
    (match %lsum
      (arm 0 (%l %bport)
        ((%l1 %asum) (bedrock net_accept %l))
        ((%a1 %a2 %a3 %a4 %a5 %a6 %a7)
          (match %asum
            (arm 0 (%c)
              ((%c1 %o1 %e1) (bedrock conn_set_deadline %c %ms1))
              ((%c2 %o2 %e2) (bedrock conn_set_deadline %c1 %ms2))
              ((%c3 %ro %d %re) (bedrock conn_read %c2 %max))
              ((%c4 %wo %wv) (bedrock conn_write %c3 %blob0))
              ((%co %ce) (bedrock conn_close/2 %c4))
              (results %e1 %e2 %d %re %wo %wv %ce))
            (arm 1 (%ae)
              (results %ae %z %eb %z %f %z %z))))
        ((%lco %lce) (bedrock listener_close/2 %l1))
        (results %a1 %a2 %a3 %a4 %a5 %a6 %a7))
      (arm 1 (%le)
        (results %le %z %eb %z %f %z %z))))
  (results %n1 %r1 %r2 %r3 %r4 %r5 %r6 %r7))"#
    )
}

/// accept; deadline `hs`; tls_accept; deadline `live` with the session up; read; write
/// 2^dbl * 8 bytes; tls_close; conn_close.
fn tls_server() -> String {
    format!(
        r#"(program [net crypto] ((%n (cap net)) (%port i64) (%hs i64) (%live i64) (%dbl i64)) -> ((cap net) i64 i64 bytes i64 bool i64 i64)
  (%host (const bytes #x"3132372e302e302e31"))
  (%eb (const bytes #x""))
  (%seed (const bytes #x"0001020304050607"))
  (%z (const i64 0))
  (%f (const bool false))
  (%max (const i64 64)){BLOB}
  ((%n1 %lsum) (bedrock net_listen %n %host %port))
  ((%r1 %r2 %r3 %r4 %r5 %r6 %r7)
    (match %lsum
      (arm 0 (%l %bport)
        ((%l1 %asum) (bedrock net_accept %l))
        ((%a1 %a2 %a3 %a4 %a5 %a6 %a7)
          (match %asum
            (arm 0 (%c)
              ((%c1 %o1 %e1) (bedrock conn_set_deadline %c %hs))
              ((%c2 %tsum) (bedrock tls_accept %c1))
              ((%t1 %t2 %t3 %t4 %t5 %t6 %t7)
                (match %tsum
                  (arm 0 (%t)
                    ((%c3 %o2 %e2) (bedrock conn_set_deadline %c2 %live))
                    ((%o2s %t0) (seq %o2 %t))
                    ((%ta %ro %d %re) (bedrock tls_read %t0 %max))
                    ((%tb %wo %wv) (bedrock tls_write %ta %blob0))
                    ((%tco %tce) (bedrock tls_close/2 %tb))
                    ((%tcs %c4) (seq %tco %c3))
                    ((%co %ce) (bedrock conn_close/2 %c4))
                    (results %z %e2 %d %re %wo %wv %ce))
                  (arm 1 (%te)
                    ((%co2 %ce2) (bedrock conn_close/2 %c2))
                    (results %te %z %eb %z %f %z %ce2))))
              (results %t1 %t2 %t3 %t4 %t5 %t6 %t7))
            (arm 1 (%ae)
              (results %ae %z %eb %z %f %z %z))))
        ((%lco %lce) (bedrock listener_close/2 %l1))
        (results %a1 %a2 %a3 %a4 %a5 %a6 %a7))
      (arm 1 (%le)
        (results %le %z %eb %z %f %z %z))))
  (results %n1 %r1 %r2 %r3 %r4 %r5 %r6 %r7))"#
    )
}

fn tls_identity(dir: &TempDir) -> (Pki, PathBuf, PathBuf) {
    let p = pki("localhost");
    let (cert, key) = (dir.path.join("cert.pem"), dir.path.join("key.pem"));
    std::fs::write(&cert, &p.cert_pem).unwrap();
    std::fs::write(&key, &p.key_pem).unwrap();
    (p, cert, key)
}

fn tls_client(ca_pem: &str, s: &mut TcpStream) -> TlsSession {
    let mut cfg = TlsConfig::new();
    cfg.add_ca_pem(ca_pem.as_bytes()).unwrap();
    let mut sess = TlsSession::client(&cfg.client_config().unwrap(), b"localhost").unwrap();
    sess.handshake(s).unwrap();
    sess
}

#[test]
fn metadata_wire_op_and_text_round_trip() {
    let id = V026_BEDROCKS[0];
    assert_eq!(id, BedrockId::ConnSetDeadline);
    assert_eq!(BedrockId::ALL.last(), Some(&id));
    assert_eq!(id.name(), "conn_set_deadline");
    assert_eq!(id.contract_id(), "binaric.conn.set_deadline/1");
    assert_eq!(id.cap_law(), CapLaw::Preserve);
    assert_eq!(id.effect(), EffectMask::NET);
    let conn = || Type::Cap(ResourceId::Conn);
    assert_eq!(id.input_types(), vec![conn(), Type::I64]);
    assert_eq!(id.output_types(), vec![conn(), Type::Bool, Type::I64]);
    assert_eq!(
        BedrockExtOp::from_u8(212),
        Some(BedrockExtOp::ConnSetDeadline)
    );
    assert_eq!(
        BedrockExtOp::from_bedrock_id(id),
        BedrockExtOp::from_u8(212)
    );
    assert_eq!(BedrockExtOp::ConnSetDeadline.to_bedrock_id(), id);
    assert_eq!(BedrockExtOp::from_u8(213), None);
    assert_eq!(HASH_FORMAT_VERSION, 3);
    let prog = commit(SET_ONLY);
    let again = commit(&print_program(&prog.program));
    assert_eq!(prog.hash, again.hash);
}

const SET_ONLY: &str = r#"(program [net] ((%c (cap conn)) (%ms i64)) -> ((cap conn) bool i64)
  ((%c1 %ok %err) (bedrock conn_set_deadline %c %ms))
  (results %c1 %ok %err))"#;

#[test]
fn a_trickled_client_hello_is_cut_off_at_the_deadline() {
    let dir = TempDir::new("hs");
    let id = tls_identity(&dir);
    // A record header promising 512 bytes, then a byte at a time.
    let peer = |mut s: TcpStream, _: &AtomicBool| {
        let _ = s.write_all(&[0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc]);
        let t0 = Instant::now();
        while t0.elapsed() < PEER_LIFE && s.write_all(&[0]).is_ok() {
            thread::sleep(Duration::from_millis(40));
        }
    };
    for (engine, out, took) in on_every_engine("hs", &tls_server(), Some(&id), &[600, 0, 1], peer) {
        assert_eq!(out[0], ETIMEDOUT.to_string(), "{engine}: {out:?}");
        assert_eq!(out[6], "0", "{engine} conn_close: {out:?}");
        assert!(took >= Duration::from_millis(600), "{engine}: {took:?}");
        assert!(took < CUT_OFF, "{engine}: {took:?}");
    }
}

#[test]
fn a_slowly_read_conn_write_is_cut_off_at_the_deadline() {
    let peer = |mut s: TcpStream, done: &AtomicBool| {
        s.write_all(b"go").unwrap();
        read_slowly(s, done);
    };
    // 32 MiB: more than loopback socket buffers hold.
    for (engine, out, took) in on_every_engine("cw", &raw_server(), None, &[600, 600, 22], peer) {
        assert_eq!(out[2], hex_bytes(b"go"), "{engine}: {out:?}");
        assert_eq!(out[4], "false", "{engine}: {out:?}");
        assert_eq!(out[5], ETIMEDOUT.to_string(), "{engine}: {out:?}");
        assert!(took < CUT_OFF, "{engine}: {took:?}");
    }
}

#[test]
fn a_slowly_read_tls_write_and_its_close_are_cut_off_at_the_deadline() {
    let dir = TempDir::new("tw");
    let id = tls_identity(&dir);
    let peer = |mut s: TcpStream, done: &AtomicBool| {
        let mut sess = tls_client(&id.0.ca_pem, &mut s);
        sess.write(&mut s, b"go").unwrap();
        read_slowly(s, done);
    };
    // The live deadline replaces the handshake's, so it is what ends the write.
    for (engine, out, took) in
        on_every_engine("tw", &tls_server(), Some(&id), &[5_000, 700, 22], peer)
    {
        assert_eq!(out[..2], ["0", "0"], "{engine}: {out:?}");
        assert_eq!(out[2], hex_bytes(b"go"), "{engine}: {out:?}");
        assert_eq!(out[4], "false", "{engine}: {out:?}");
        assert_eq!(out[5], ETIMEDOUT.to_string(), "{engine}: {out:?}");
        assert_eq!(out[6], "0", "{engine} conn_close: {out:?}");
        assert!(took < CUT_OFF, "{engine}: {took:?}");
    }
}

#[test]
fn a_large_tls_write_completes_with_and_without_a_deadline() {
    let dir = TempDir::new("big");
    let id = tls_identity(&dir);
    let peer = |mut s: TcpStream, _: &AtomicBool| {
        let mut sess = tls_client(&id.0.ca_pem, &mut s);
        sess.write(&mut s, b"go").unwrap();
        let mut got = Vec::new();
        loop {
            let b = sess.read(&mut s, 1 << 16).unwrap();
            if b.is_empty() {
                break;
            }
            got.extend(b);
        }
        assert_eq!(got.len(), 8 << 17);
        assert!(got.chunks(8).all(|c| c == [0, 1, 2, 3, 4, 5, 6, 7]));
    };
    for deadline in [0, 60_000] {
        for (engine, out, _) in on_every_engine(
            "big",
            &tls_server(),
            Some(&id),
            &[deadline, deadline, 17],
            peer,
        ) {
            assert_eq!(out[4], "true", "{engine}: {out:?}");
            assert_eq!(out[5], (8 << 17).to_string(), "{engine}: {out:?}");
        }
    }
}

#[test]
fn deadlines_expire_clear_extend_and_validate() {
    let late = |mut s: TcpStream, _: &AtomicBool| {
        thread::sleep(Duration::from_millis(400));
        let _ = s.write_all(b"hi");
        let _ = s.read(&mut [0u8; 64]);
    };
    let silent = |mut s: TcpStream, _: &AtomicBool| {
        let _ = s.read(&mut [0u8; 64]);
    };
    let (e22, e110, hi, none) = (
        EINVAL.to_string(),
        ETIMEDOUT.to_string(),
        hex_bytes(b"hi"),
        hex_bytes(b""),
    );
    // (ms1, ms2) -> (err2, data, read err, write ok). Every later call fails too.
    for (ms, want) in [
        ([150, 150], ["0", &none, &e110, "false"]),
        ([150, 0], ["0", &hi, "0", "true"]),
        ([150, 60_000], ["0", &hi, "0", "true"]),
        // A refused value leaves the first deadline in place.
        ([150, -1], [e22.as_str(), &none, &e110, "false"]),
        (
            [150, MAX_CONN_TIMEOUT_MS + 1],
            [&e22, &none, &e110, "false"],
        ),
    ] {
        let ints = [ms[0], ms[1], 1];
        let runs = if want[1] == hi {
            on_every_engine("rd", &raw_server(), None, &ints, late)
        } else {
            on_every_engine("rd", &raw_server(), None, &ints, silent)
        };
        for (engine, out, _) in runs {
            assert_eq!(out[0], "0", "{engine} {ms:?}: {out:?}");
            assert_eq!(out[1..5], want, "{engine} {ms:?}: {out:?}");
            if want[3] == "false" {
                assert_eq!(out[5], e110, "{engine} {ms:?}: {out:?}");
            }
        }
    }
}

#[test]
fn the_deadline_follows_the_conn_into_a_par_child_and_back() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = i64::from(l.local_addr().unwrap().port());
    let mut h = OsHost::new();
    assert_eq!(h.conn_set_deadline(7, 100), (false, EBADF));
    assert_eq!(h.net_connect(1, b"127.0.0.1", port, 7), (true, 0));
    let (_peer, _) = l.accept().unwrap();
    assert_eq!(h.conn_set_deadline(7, 100), (true, 0));
    let mut child = h.par_fork(&[(ResourceId::Conn, 7)]).unwrap();
    assert_eq!(child.conn_read(7, 8), (false, Vec::new(), ETIMEDOUT));
    h.par_join(child);
    assert_eq!(h.conn_read(7, 8), (false, Vec::new(), ETIMEDOUT));
    assert_eq!(h.conn_read(7, 0), (false, Vec::new(), ETIMEDOUT));
}

#[test]
fn recording_host_runs_the_deadline_on_virtual_time() {
    let mut h = RecordingHost::default();
    assert_eq!(h.conn_set_deadline(9, 5), (false, EBADF));
    assert_eq!(h.conn_set_deadline(9, -1), (false, EINVAL));
    assert!(h.net_listen(1, b"localhost", 80, 2).0);
    assert_eq!(h.net_connect(1, b"localhost", 80, 3), (true, 0));
    assert_eq!(h.conn_set_deadline(3, 5), (true, 0));
    h.mono_ns += 4_999_999;
    assert_eq!(h.conn_write(3, b"a"), (true, 1));
    h.mono_ns += 1;
    assert_eq!(h.conn_write(3, b"a"), (false, ETIMEDOUT));
    assert_eq!(h.conn_read(3, 1), (false, Vec::new(), ETIMEDOUT));
    assert_eq!(h.conn_set_deadline(3, 0), (true, 0));
    assert_eq!(h.conn_write(3, b"a"), (true, 1));
}

#[test]
fn embedded_vm_decodes_op_212_and_answers_enosys() {
    let exec = compile_to_bytecode(&commit(SET_ONLY)).to_exec_bytes();
    assert!(XipImage::validate(&exec, 0).is_err(), "requires NET effect");
    let xip = XipImage::validate(&exec, EffectMask::NET.bits()).expect("op 212 decodes");
    let mut scr: VmScratch<128, 4096> = VmScratch::new();
    let eo = embed_vm_exec(
        &xip,
        &[EmbedHostArg::Cap(EmbedRes::Conn), EmbedHostArg::I64(100)],
        &mut NullEmbed,
        &SliceResolver(&[]),
        &mut scr,
        100_000,
    )
    .expect("embed vm_exec");
    let out = binaric::embed_demo::embed_outputs_to_host(&xip, &eo).expect("embed outputs");
    assert!(matches!(out[1], HostResult::Bool(false)), "{out:?}");
    assert!(matches!(out[2], HostResult::I64(ENOSYS)), "{out:?}");
}
