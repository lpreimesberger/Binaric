//! v0.17 additive bedrock (`BEDROCK_CONTRACTS.md`, "§ v0.17 additive bedrock: `conn_set_timeouts`"):
//! `binaric.conn.set_timeouts/1` (wire op `141`) plus uniform `ETIMEDOUT` (`110`) mapping across
//! plain TCP, TLS, `interp`, BIRC VM, native LLVM ELF, and `binaric-embed`.

use binaric::bytecode::{compile_to_bytecode, vm_exec, BedrockExtOp};
use binaric::hash::{canonicalize_and_hash, CommittedProgram, HASH_FORMAT_VERSION};
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult, RecordingHost,
};
use binaric::ir::{
    BedrockId, CapLaw, EffectMask, ResourceId, Type, MAX_CONN_TIMEOUT_MS, V017_BEDROCKS,
};
use binaric::llvm::{compile_to_native, emit_c_runtime_shim};
use binaric::os_host::OsHost;
use binaric::sexpr::{parse_program, print_program};
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EmbedHostArg, ResourceId as EmbedRes,
    SliceResolver, VmScratch, XipImage,
};
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const FUEL: u64 = 1_000_000;
const EBADF: i64 = 9;
const EINVAL: i64 = 22;
const ENOSYS: i64 = 38;
const ETIMEDOUT: i64 = 110;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("binaric_p30_{label}_{}_{id}", std::process::id()));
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

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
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

fn spawn_elf(elf: &Path, args: &[HostArg]) -> std::process::Child {
    let mut cmd = Command::new(elf);
    for a in args {
        if let Some(s) = cli_arg(a) {
            cmd.arg(s);
        }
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

fn expect_bool(r: &HostResult) -> bool {
    match r {
        HostResult::Bool(b) => *b,
        other => panic!("expected Bool, got {other:?}"),
    }
}

fn expect_i64(r: &HostResult) -> i64 {
    match r {
        HostResult::I64(v) => *v,
        other => panic!("expected I64, got {other:?}"),
    }
}

fn expect_bytes(r: &HostResult) -> &[u8] {
    match r {
        HostResult::Bytes(b) => b,
        other => panic!("expected Bytes, got {other:?}"),
    }
}

const SET_TIMEOUTS_DIRECT: &str = r#"(program [net] ((%c (cap conn)) (%r i64) (%w i64)) -> ((cap conn) bool i64)
  ((%c1 %ok %err) (bedrock conn_set_timeouts %c %r %w))
  (results %c1 %ok %err))"#;

const LISTEN_SET_AND_READ: &str = r#"(program [net] ((%n (cap net)) (%port i64) (%r1_ms i64) (%w1_ms i64) (%r2_ms i64) (%w2_ms i64)) -> ((cap net) bool i64 bool i64 bool bytes i64 bool i64)
  (%host (const bytes #x"3132372e302e302e31"))
  (%eb (const bytes #x""))
  (%z (const i64 0))
  (%f (const bool false))
  (%max (const i64 64))
  ((%n1 %lsum) (bedrock net_listen %n %host %port))
  ((%n9 %t1ok %t1err %t2ok %t2err %rok %data %rerr %cok %cerr)
    (match %lsum
      (arm 0 (%l %bport)
        ((%l1 %asum) (bedrock net_accept %l))
        ((%o1 %e1 %o2 %e2 %ro %d %re %co %ce)
          (match %asum
            (arm 0 (%c)
              ((%c1 %ok1 %er1) (bedrock conn_set_timeouts %c %r1_ms %w1_ms))
              ((%c2 %ok2 %er2) (bedrock conn_set_timeouts %c1 %r2_ms %w2_ms))
              ((%c3 %ro1 %d1 %re1) (bedrock conn_read %c2 %max))
              ((%co1 %ce1) (bedrock conn_close/2 %c3))
              (results %ok1 %er1 %ok2 %er2 %ro1 %d1 %re1 %co1 %ce1))
            (arm 1 (%ae)
              (results %f %ae %f %z %f %eb %z %f %z))))
        ((%lo %le) (bedrock listener_close/2 %l1))
        (results %n1 %o1 %e1 %o2 %e2 %ro %d %re %co %ce))
      (arm 1 (%le)
        (results %n1 %f %le %f %z %f %eb %z %f %z))))
  (results %n9 %t1ok %t1err %t2ok %t2err %rok %data %rerr %cok %cerr))"#;

#[test]
fn contract_table_and_sexpr_roundtrip() {
    assert_eq!(HASH_FORMAT_VERSION, 3);
    assert_eq!(V017_BEDROCKS, [BedrockId::ConnSetTimeouts]);
    let id = BedrockId::ConnSetTimeouts;
    assert!(BedrockId::ALL.contains(&id));
    assert_eq!(id.name(), "conn_set_timeouts");
    assert_eq!(id.contract_id(), "binaric.conn.set_timeouts/1");
    assert_eq!(id.effect(), EffectMask::NET);
    assert_eq!(id.cap_law(), CapLaw::Preserve);
    id.verify_cap_law();
    assert_eq!(
        id.input_types(),
        vec![Type::Cap(ResourceId::Conn), Type::I64, Type::I64]
    );
    assert_eq!(
        id.output_types(),
        vec![Type::Cap(ResourceId::Conn), Type::Bool, Type::I64]
    );
    assert_eq!(
        BedrockExtOp::from_u8(141).unwrap().to_bedrock_id(),
        BedrockId::ConnSetTimeouts
    );
    assert_eq!(
        BedrockExtOp::from_bedrock_id(BedrockId::ConnSetTimeouts).unwrap() as u8,
        141
    );
    assert!(BedrockExtOp::from_u8(191).is_none());

    let c1 = commit(SET_TIMEOUTS_DIRECT);
    let printed = print_program(&c1.program);
    assert!(printed.contains("conn_set_timeouts"), "{printed}");
    let c2 = commit(&printed);
    assert_eq!(c1.hash, c2.hash);
}

#[test]
fn validation_and_recording_host_are_deterministic() {
    let mut rec = RecordingHost::default();
    assert_eq!(rec.conn_set_timeouts(999, 100, 100), (false, EBADF));
    assert_eq!(rec.conn_set_timeouts(999, -1, 100), (false, EINVAL));
    assert_eq!(
        rec.conn_set_timeouts(999, 0, MAX_CONN_TIMEOUT_MS + 1),
        (false, EINVAL)
    );

    let mut host = OsHost::new();
    assert_eq!(host.conn_set_timeouts(999, 100, 100), (false, EBADF));
    assert_eq!(host.conn_set_timeouts(999, -1, 0), (false, EINVAL));
    assert_eq!(
        host.conn_set_timeouts(999, MAX_CONN_TIMEOUT_MS + 1, 0),
        (false, EINVAL)
    );

    // Atomicity check on live TCP socket: valid (80, 80) followed by invalid (500, -1) must keep
    // read_ms = 80 intact so conn_read still times out quickly with ETIMEDOUT.
    let dir = TempDir::new("validate_atomic");
    let prog = commit(LISTEN_SET_AND_READ);
    let elf = build_elf(&dir, "set_read", &prog);

    for engine in ["interp", "vm", "native"] {
        let port = free_port();
        let peer = thread::spawn(move || {
            let s = connect_with_retry(port);
            thread::sleep(Duration::from_millis(400));
            drop(s);
        });
        let args = vec![
            HostArg::Cap(ResourceId::Net),
            HostArg::I64(i64::from(port)),
            HostArg::I64(80),
            HostArg::I64(80),
            HostArg::I64(500),
            HostArg::I64(-1),
        ];
        let t0 = Instant::now();
        if engine == "native" {
            let child = spawn_elf(&elf, &args);
            let lines = finish_elf(child);
            peer.join().unwrap();
            assert_eq!(lines[0], "true", "native t1ok: {lines:?}");
            assert_eq!(lines[1], "0", "native t1err: {lines:?}");
            assert_eq!(lines[2], "false", "native t2ok: {lines:?}");
            assert_eq!(lines[3], EINVAL.to_string(), "native t2err: {lines:?}");
            assert_eq!(lines[4], "false", "native rok: {lines:?}");
            assert_eq!(lines[5], hex_bytes(b""), "native data: {lines:?}");
            assert_eq!(lines[6], ETIMEDOUT.to_string(), "native rerr: {lines:?}");
            assert_eq!(lines[7], "true", "native cok: {lines:?}");
            assert_eq!(lines[8], "0", "native cerr: {lines:?}");
        } else {
            let mut h = OsHost::new();
            let r = if engine == "interp" {
                exec_with_resolver(&prog, args, &mut h, &EmptyResolver, FUEL).unwrap()
            } else {
                vm_exec(
                    &compile_to_bytecode(&prog),
                    args,
                    &mut h,
                    &EmptyResolver,
                    FUEL,
                )
                .unwrap()
            };
            peer.join().unwrap();
            assert!(expect_bool(&r[1]), "{engine}: {r:?}");
            assert_eq!(expect_i64(&r[2]), 0);
            assert!(!expect_bool(&r[3]), "{engine}: {r:?}");
            assert_eq!(expect_i64(&r[4]), EINVAL);
            assert!(!expect_bool(&r[5]), "{engine}: {r:?}");
            assert_eq!(expect_bytes(&r[6]), b"");
            assert_eq!(expect_i64(&r[7]), ETIMEDOUT);
            assert!(expect_bool(&r[8]));
            assert_eq!(expect_i64(&r[9]), 0);
        }
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "{engine} took too long: {:?}",
            t0.elapsed()
        );
    }
}

#[test]
fn tcp_read_timeout_returns_etimedout_and_allows_clean_close_on_every_engine() {
    let dir = TempDir::new("tcp_timeout");
    let prog = commit(LISTEN_SET_AND_READ);
    let elf = build_elf(&dir, "tcp_to", &prog);

    for engine in ["interp", "vm", "native"] {
        let port = free_port();
        let peer = thread::spawn(move || {
            let s = connect_with_retry(port);
            thread::sleep(Duration::from_millis(600));
            drop(s);
        });
        let args = vec![
            HostArg::Cap(ResourceId::Net),
            HostArg::I64(i64::from(port)),
            HostArg::I64(100),
            HostArg::I64(100),
            HostArg::I64(100),
            HostArg::I64(100),
        ];
        let t0 = Instant::now();
        if engine == "native" {
            let lines = finish_elf(spawn_elf(&elf, &args));
            peer.join().unwrap();
            assert_eq!(lines[0], "true");
            assert_eq!(lines[4], "false");
            assert_eq!(lines[5], hex_bytes(b""));
            assert_eq!(lines[6], ETIMEDOUT.to_string(), "native: {lines:?}");
            assert_eq!(lines[7], "true");
            assert_eq!(lines[8], "0");
        } else {
            let mut h = OsHost::new();
            let r = if engine == "interp" {
                exec_with_resolver(&prog, args, &mut h, &EmptyResolver, FUEL).unwrap()
            } else {
                vm_exec(
                    &compile_to_bytecode(&prog),
                    args,
                    &mut h,
                    &EmptyResolver,
                    FUEL,
                )
                .unwrap()
            };
            peer.join().unwrap();
            assert!(expect_bool(&r[1]));
            assert!(!expect_bool(&r[5]));
            assert_eq!(expect_bytes(&r[6]), b"");
            assert_eq!(expect_i64(&r[7]), ETIMEDOUT, "{engine}: {r:?}");
            assert!(expect_bool(&r[8]));
            assert_eq!(expect_i64(&r[9]), 0);
        }
        assert!(t0.elapsed() < Duration::from_secs(2));
    }
}

#[test]
fn zero_timeout_restores_blocking_behavior() {
    let dir = TempDir::new("zero_timeout");
    let prog = commit(LISTEN_SET_AND_READ);
    let elf = build_elf(&dir, "zero_to", &prog);

    for engine in ["interp", "vm", "native"] {
        let port = free_port();
        let peer = thread::spawn(move || {
            let mut s = connect_with_retry(port);
            thread::sleep(Duration::from_millis(160));
            let _ = s.write_all(b"hi");
            let _ = s.flush();
            thread::sleep(Duration::from_millis(50));
        });
        let args = vec![
            HostArg::Cap(ResourceId::Net),
            HostArg::I64(i64::from(port)),
            HostArg::I64(50),
            HostArg::I64(50),
            HostArg::I64(0),
            HostArg::I64(0),
        ];
        if engine == "native" {
            let lines = finish_elf(spawn_elf(&elf, &args));
            peer.join().unwrap();
            assert_eq!(lines[2], "true");
            assert_eq!(lines[4], "true");
            assert_eq!(lines[5], hex_bytes(b"hi"));
            assert_eq!(lines[6], "0");
            assert_eq!(lines[7], "true");
        } else {
            let mut h = OsHost::new();
            let r = if engine == "interp" {
                exec_with_resolver(&prog, args, &mut h, &EmptyResolver, FUEL).unwrap()
            } else {
                vm_exec(
                    &compile_to_bytecode(&prog),
                    args,
                    &mut h,
                    &EmptyResolver,
                    FUEL,
                )
                .unwrap()
            };
            peer.join().unwrap();
            assert!(expect_bool(&r[3]));
            assert!(expect_bool(&r[5]));
            assert_eq!(expect_bytes(&r[6]), b"hi");
            assert_eq!(expect_i64(&r[7]), 0);
            assert!(expect_bool(&r[8]));
        }
    }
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

/// Listen, accept, set `(pre_ms, pre_ms)` before `tls_accept`, and if handshake succeeds call
/// `conn_set_timeouts(conn, live_ms, live_ms)` while the TLS session is live, then `tls_read`,
/// `tls_close/2`, and `conn_close/2` (ordered via `seq`).
const TLS_TIMEOUT_SERVER: &str = r#"(program [net crypto] ((%n (cap net)) (%port i64) (%pre_ms i64) (%live_ms i64)) -> ((cap net) bool i64 bool i64 bool bytes i64 bool i64)
  (%host (const bytes #x"3132372e302e302e31"))
  (%eb (const bytes #x""))
  (%z (const i64 0))
  (%f (const bool false))
  (%tr (const bool true))
  (%max (const i64 64))
  ((%n1 %lsum) (bedrock net_listen %n %host %port))
  ((%n9 %accept_ok %accept_err %live_ok %live_err %rok %data %rerr %cok %cerr)
    (match %lsum
      (arm 0 (%l %bport)
        ((%l1 %asum) (bedrock net_accept %l))
        ((%ao %ae %lo %le %ro %d %re %co %ce)
          (match %asum
            (arm 0 (%c)
              ((%c1 %po %pe) (bedrock conn_set_timeouts %c %pre_ms %pre_ms))
              ((%c2 %tsum) (bedrock tls_accept %c1))
              ((%ao1 %ae1 %lo1 %le1 %ro1 %d1 %re1 %co1 %ce1)
                (match %tsum
                  (arm 0 (%t)
                    ((%c3 %lk %ler) (bedrock conn_set_timeouts %c2 %live_ms %live_ms))
                    ((%lk_s %t0) (seq %lk %t))
                    ((%t1 %rk %rd %rer) (bedrock tls_read %t0 %max))
                    ((%tcok %tcer) (bedrock tls_close/2 %t1))
                    ((%tco_s %c4) (seq %tcok %c3))
                    ((%ccok %ccer) (bedrock conn_close/2 %c4))
                    (results %tr %z %lk %ler %rk %rd %rer %ccok %ccer))
                  (arm 1 (%te)
                    ((%ccok2 %ccer2) (bedrock conn_close/2 %c2))
                    (results %f %te %f %z %f %eb %z %ccok2 %ccer2))))
              (results %ao1 %ae1 %lo1 %le1 %ro1 %d1 %re1 %co1 %ce1))
            (arm 1 (%ae2)
              (results %f %ae2 %f %z %f %eb %z %f %z))))
        ((%lco %lce) (bedrock listener_close/2 %l1))
        (results %n1 %ao %ae %lo %le %ro %d %re %co %ce))
      (arm 1 (%le2)
        (results %n1 %f %le2 %f %z %f %eb %z %f %z))))
  (results %n9 %accept_ok %accept_err %live_ok %live_err %rok %data %rerr %cok %cerr))"#;

#[test]
fn tls_accept_and_tls_read_timeout_and_live_tls_reconfigure() {
    let p = pki("localhost");
    let prog = commit(TLS_TIMEOUT_SERVER);

    // 1. Silent peer never sends ClientHello -> tls_accept returns ETIMEDOUT (110) and conn closes.
    for engine in ["interp", "vm"] {
        let port = free_port();
        let peer = thread::spawn(move || {
            let s = connect_with_retry(port);
            thread::sleep(Duration::from_millis(500));
            drop(s);
        });
        let mut h = OsHost::new()
            .with_tls_identity_pem_bytes(p.cert_pem.as_bytes(), p.key_pem.as_bytes())
            .unwrap();
        let args = vec![
            HostArg::Cap(ResourceId::Net),
            HostArg::I64(i64::from(port)),
            HostArg::I64(100),
            HostArg::I64(100),
        ];
        let t0 = Instant::now();
        let r = if engine == "interp" {
            exec_with_resolver(&prog, args, &mut h, &EmptyResolver, FUEL).unwrap()
        } else {
            vm_exec(
                &compile_to_bytecode(&prog),
                args,
                &mut h,
                &EmptyResolver,
                FUEL,
            )
            .unwrap()
        };
        peer.join().unwrap();
        assert!(t0.elapsed() < Duration::from_secs(2));
        assert!(!expect_bool(&r[1]), "{engine}: {r:?}");
        assert_eq!(expect_i64(&r[2]), ETIMEDOUT, "{engine}: {r:?}");
        assert!(
            expect_bool(&r[8]),
            "{engine}: conn_close/2 after tls_accept timeout"
        );
        assert_eq!(expect_i64(&r[9]), 0);
    }

    // 2. Established TLS session reconfigures timeout while Tls is live (ok, NOT EBUSY),
    //    then silent client triggers tls_read ETIMEDOUT (110), followed by clean close.
    for engine in ["interp", "vm"] {
        let port = free_port();
        let ca_pem = p.ca_pem.clone();
        let client = thread::spawn(move || {
            let mut s = connect_with_retry(port);
            let mut cfg = binaric_crypto_rt::tls::TlsConfig::new();
            cfg.add_ca_pem(ca_pem.as_bytes()).unwrap();
            let cc = cfg.client_config().unwrap();
            let mut sess = binaric_crypto_rt::tls::TlsSession::client(&cc, b"localhost").unwrap();
            sess.handshake(&mut s).unwrap();
            thread::sleep(Duration::from_millis(500));
            drop(sess);
            drop(s);
        });
        let mut h = OsHost::new()
            .with_tls_identity_pem_bytes(p.cert_pem.as_bytes(), p.key_pem.as_bytes())
            .unwrap();
        let args = vec![
            HostArg::Cap(ResourceId::Net),
            HostArg::I64(i64::from(port)),
            HostArg::I64(5000),
            HostArg::I64(100),
        ];
        let t0 = Instant::now();
        let r = if engine == "interp" {
            exec_with_resolver(&prog, args, &mut h, &EmptyResolver, FUEL).unwrap()
        } else {
            vm_exec(
                &compile_to_bytecode(&prog),
                args,
                &mut h,
                &EmptyResolver,
                FUEL,
            )
            .unwrap()
        };
        client.join().unwrap();
        assert!(t0.elapsed() < Duration::from_secs(2));
        assert!(expect_bool(&r[1]), "{engine} accept failed: {r:?}");
        assert!(
            expect_bool(&r[3]),
            "{engine} live conn_set_timeouts must succeed (not EBUSY): {r:?}"
        );
        assert_eq!(expect_i64(&r[4]), 0);
        assert!(
            !expect_bool(&r[5]),
            "{engine} tls_read should time out: {r:?}"
        );
        assert_eq!(expect_bytes(&r[6]), b"");
        assert_eq!(expect_i64(&r[7]), ETIMEDOUT, "{engine}: {r:?}");
        assert!(expect_bool(&r[8]));
        assert_eq!(expect_i64(&r[9]), 0);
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

#[test]
fn embedded_vm_decodes_op_141_and_answers_enosys() {
    let prog = commit(SET_TIMEOUTS_DIRECT);
    let exec = compile_to_bytecode(&prog).to_exec_bytes();
    assert!(XipImage::validate(&exec, 0).is_err(), "requires NET effect");
    let xip = XipImage::validate(&exec, EffectMask::NET.bits()).expect("op 141 decodes");
    let mut scr: VmScratch<128, 4096> = VmScratch::new();
    let eo = embed_vm_exec(
        &xip,
        &[
            EmbedHostArg::Cap(EmbedRes::Conn),
            EmbedHostArg::I64(100),
            EmbedHostArg::I64(100),
        ],
        &mut NullEmbed,
        &SliceResolver(&[]),
        &mut scr,
        100_000,
    )
    .expect("embed vm_exec");
    let out = binaric::embed_demo::embed_outputs_to_host(&xip, &eo).expect("embed outputs");
    assert!(!expect_bool(&out[1]));
    assert_eq!(expect_i64(&out[2]), ENOSYS);
}
