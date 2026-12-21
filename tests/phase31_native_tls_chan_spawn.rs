//! Native LLVM ELF lowering for sealed TLS (`tls_*`, `tls_close/2`), bytes channels
//! (`chan_new`, `tx_dup`, `rx_dup`, `chan_send`, `chan_recv`, `tx_close`, `tx_close/2`,
//! `rx_close`, `rx_close/2`), and detached `spawn` tasks (`Cap<Sched>`).

use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::interp::{EmptyResolver, InterpError, SubgraphResolver};
use binaric::ir::SubgraphHash;
use binaric::llvm::{compile_to_native, emit_c_runtime_shim, emit_c_runtime_shim_with_crypto};
use binaric::sexpr::parse_program;
use binaric_crypto_rt::tls::{TlsConfig, TlsSession};
use std::collections::BTreeMap;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("binaric_p31_{label}_{}_{id}", std::process::id()));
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
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
        self.map.get(&hash).cloned().ok_or_else(|| {
            InterpError::RuntimeError(format!("unresolved subgraph call #{}", hash.to_hex()))
        })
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

struct Pki {
    ca_path: PathBuf,
    cert_path: PathBuf,
    key_path: PathBuf,
    ca_pem: String,
}

fn write_test_pki(dir: &TempDir, san: &str) -> Pki {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "binaric p31 ca");
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec![san.to_string()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    let ca_pem = ca.pem();
    let ca_path = dir.path.join("ca.pem");
    let cert_path = dir.path.join("cert.pem");
    let key_path = dir.path.join("key.pem");
    std::fs::write(&ca_path, &ca_pem).unwrap();
    std::fs::write(&cert_path, leaf.pem()).unwrap();
    std::fs::write(&key_path, leaf_key.serialize_pem()).unwrap();
    Pki {
        ca_path,
        cert_path,
        key_path,
        ca_pem,
    }
}

#[test]
fn shim_compiles_cleanly_under_strict_c99_with_and_without_crypto() {
    let dir = TempDir::new("c99");
    let prog = commit(r#"(program [] ((%x i64)) -> (i64) (results %x))"#);
    for (name, crypto) in [("nocrypto", false), ("crypto", true)] {
        let shim = if crypto {
            emit_c_runtime_shim_with_crypto(&prog, true)
        } else {
            emit_c_runtime_shim(&prog)
        };
        let c_path = dir.path.join(format!("{name}.c"));
        let o_path = dir.path.join(format!("{name}.o"));
        std::fs::write(&c_path, shim).unwrap();
        let out = Command::new("clang")
            .args(["-c", "-O2", "-std=c99", "-Wall", "-Wextra", "-Werror", "-o"])
            .arg(&o_path)
            .arg(&c_path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "clang strict C99 failed for {name}:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn native_bytes_channels_roundtrip_epipe_enobufs_and_deadlock() {
    let dir = TempDir::new("chan");
    let prog_src = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) bool bytes bool i64 bool i64 bool i64 bool i64)
  ((%s1 %ch) (bedrock chan_new %s))
  (%f (const bool false))
  (%t (const bool true))
  (%z (const i64 0))
  (%empty (const bytes #x""))
  ((%o1 %d1 %o2 %e2 %o3 %e3 %o4 %e4 %o5 %e5)
    (match %ch
      (arm 0 (%tx %rx)
        ((%tx1 %dsum) (bedrock tx_dup %tx))
        ((%r1 %rd1 %r2 %re2 %r3 %re3 %r4 %re4 %r5 %re5)
          (match %dsum
            (arm 0 (%tx2)
              ((%rx1 %rsum) (bedrock rx_dup %rx))
              ((%q1 %qd1 %q2 %qe2 %q3 %qe3 %q4 %qe4 %q5 %qe5)
                (match %rsum
                  (arm 0 (%rx2)
                    (%m1 (const bytes #x"6162"))
                    (%m2 (const bytes #x"6364"))
                    (%m3 (const bytes #x"6566"))
                    ((%tx1a %_s1 %_se1) (bedrock chan_send %tx1 %m1))
                    ((%tx1a_s %tx2_s) (seq %tx1a %tx2))
                    ((%tx2a %_s2 %_se2) (bedrock chan_send %tx2_s %m2))
                    ((%tx2a_s %tx1a_s2) (seq %tx2a %tx1a_s))
                    ((%tx1b %enobufs_ok %enobufs_err) (bedrock chan_send %tx1a_s2 %m3))
                    ((%tx1b_s %rx1_s) (seq %tx1b %rx1))
                    ((%rx1a %r1ok %d1 %_re1) (bedrock chan_recv %rx1_s))
                    ((%rx1a_s %rx2_s) (seq %rx1a %rx2))
                    ((%rx2a %_r2ok %_d2 %_re2) (bedrock chan_recv %rx2_s))
                    ((%rx2a_s %rx1a_s2) (seq %rx2a %rx1a_s))
                    ((%rx1b %dead_ok %_d3 %dead_err) (bedrock chan_recv %rx1a_s2))
                    ((%rx1b_s %tx1b_s2 %tx2a_s2) (seq %rx1b %tx1b_s %tx2a_s))
                    ((%tc1_ok %_tce1) (bedrock tx_close/2 %tx1b_s2))
                    ((%_sq_tc1 %tx2a_s3) (seq %tc1_ok %tx2a_s2))
                    (%tc2_sum (bedrock tx_close %tx2a_s3))
                    (%tc2_ok
                      (match %tc2_sum
                        (arm 0 () (results %t))
                        (arm 1 (%left %_e)
                          ((%_a %_b) (bedrock tx_close/2 %left))
                          (results %f))))
                    ((%_sq_tc2 %rx1c) (seq %tc2_ok %rx1b_s))
                    ((%rx1d %eof_ok %_d4 %eof_err) (bedrock chan_recv %rx1c))
                    (%rc1_sum (bedrock rx_close %rx1d))
                    (%rc1_ok
                      (match %rc1_sum
                        (arm 0 () (results %t))
                        (arm 1 (%left %_e)
                          ((%_a %_b) (bedrock rx_close/2 %left))
                          (results %f))))
                    ((%_sq_rc1 %rx2b) (seq %rc1_ok %rx2a_s))
                    ((%_rc2ok %rc2err) (bedrock rx_close/2 %rx2b))
                    (results %r1ok %d1 %enobufs_ok %enobufs_err %dead_ok %dead_err %eof_ok %eof_err %rc1_ok %rc2err))
                  (arm 1 (%_re)
                    ((%_a %_b) (bedrock tx_close/2 %tx1))
                    ((%_c %_d) (bedrock tx_close/2 %tx2))
                    ((%_e %_f) (bedrock rx_close/2 %rx1))
                    (results %f %empty %f %z %f %z %f %z %f %z))))
              (results %q1 %qd1 %q2 %qe2 %q3 %qe3 %q4 %qe4 %q5 %qe5))
            (arm 1 (%_te)
              ((%_a %_b) (bedrock tx_close/2 %tx1))
              ((%_c %_d) (bedrock rx_close/2 %rx))
              (results %f %empty %f %z %f %z %f %z %f %z))))
        (results %r1 %rd1 %r2 %re2 %r3 %re3 %r4 %re4 %r5 %re5))
      (arm 1 (%_e)
        (results %f %empty %f %z %f %z %f %z %f %z))))
  (results %s1 %o1 %d1 %o2 %e2 %o3 %e3 %o4 %e4 %o5 %e5))"#;

    let prog = commit(prog_src);
    let bin = dir.path.join("chan_test");
    compile_to_native(&prog, &EmptyResolver, &bin).expect("compile chan_test");
    let out = Command::new(&bin)
        .env("BINARIC_CHAN_MAX_MSGS", "2")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "chan_test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
    assert_eq!(
        lines,
        vec![
            "true",
            "#x\"6162\"",
            "false",
            "105",
            "false",
            "35",
            "false",
            "32",
            "true",
            "0"
        ]
    );

    // Also verify EPIPE (32) when sending after last rx_close.
    let epipe_send_src = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) bool i64)
  ((%s1 %ch) (bedrock chan_new %s))
  (%f (const bool false))
  (%msg (const bytes #x"78"))
  ((%ok %err)
    (match %ch
      (arm 0 (%tx %rx)
        ((%rcok %_rce) (bedrock rx_close/2 %rx))
        ((%_seq %tx1) (seq %rcok %tx))
        ((%tx2 %sok %serr) (bedrock chan_send %tx1 %msg))
        ((%_tcok %_tce) (bedrock tx_close/2 %tx2))
        (results %sok %serr))
      (arm 1 (%e) (results %f %e))))
  (results %s1 %ok %err))"#;
    let epipe_prog = commit(epipe_send_src);
    let epipe_bin = dir.path.join("chan_epipe_send");
    compile_to_native(&epipe_prog, &EmptyResolver, &epipe_bin).expect("compile epipe_send");
    let out = Command::new(&epipe_bin).output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::str::from_utf8(&out.stdout)
            .unwrap()
            .lines()
            .collect::<Vec<_>>(),
        vec!["false", "32"]
    );
}

#[test]
fn native_spawn_concurrent_fanin_deep_clone_reclaim_and_eagain() {
    let dir = TempDir::new("spawn");
    let mut resolver = MapResolver::default();

    // Worker receives (Cap<Tx>, Bytes, Str, Sum[(I64, Bytes), ()]), sends the concatenated bytes,
    // and intentionally RETURNS Cap<Tx> inside a Sum so the trampoline must reclaim it.
    let worker_src = r#"(program [sched] ((%tx (cap tx)) (%tag bytes) (%label str) (%opt (sum (i64 bytes) ()))) -> ((sum ((cap tx)) ()))
  (%lb (prim str_as_bytes %label))
  (%empty (const bytes #x""))
  (%extra
    (match %opt
      (arm 0 (%_n %b) (results %b))
      (arm 1 () (results %empty))))
  (%p1 (prim bytes_concat %tag %lb))
  (%msg (prim bytes_concat %p1 %extra))
  ((%tx1 %_ok %_err) (bedrock chan_send %tx %msg))
  (%ret (inject (sum ((cap tx)) ()) 0 %tx1))
  (results %ret))"#;
    let worker = commit(worker_src);
    let worker_h = resolver.insert(&worker);

    // Deadlock worker receives (Cap<Tx>, Cap<Rx>) and blocks on chan_recv while holding both ends;
    // when main finishes and calls root_done_and_wait(), deadlock declaration wakes it with EDEADLK.
    let dl_worker_src = r#"(program [sched] ((%tx (cap tx)) (%rx (cap rx))) -> ((cap tx) bool i64)
  ((%rx1 %ok %_d %err) (bedrock chan_recv %rx))
  ((%_rc %_rce) (bedrock rx_close/2 %rx1))
  (results %tx %ok %err))"#;
    let dl_worker = commit(dl_worker_src);
    let dl_h = resolver.insert(&dl_worker);

    let root_src = format!(
        r#"(program [sched] ((%s (cap sched))) -> ((cap sched) bool bool bytes bytes)
  ((%s1 %ch) (bedrock chan_new %s))
  (%t (const bool true))
  (%f (const bool false))
  (%empty (const bytes #x""))
  (%ba (const bytes #x"41"))
  (%bb (const bytes #x"42"))
  (%colon (const bytes #x"3a"))
  (%bang (const bytes #x"21"))
  (%sw (const str "w"))
  (%s1s (const str "1"))
  (%s2s (const str "2"))
  (%seven (const i64 7))
  ((%s_out %ok1 %ok2 %b1 %b2)
    (match %ch
      (arm 0 (%tx %rx)
        ((%tx1 %dsum) (bedrock tx_dup %tx))
        ((%s_o %o1 %o2 %m1o %m2o)
          (match %dsum
            (arm 0 (%tx2)
              (%t1 (prim bytes_concat %ba %colon))
              (%l1 (prim str_concat %sw %s1s))
              (%opt1 (inject (sum (i64 bytes) ()) 0 %seven %bang))
              ((%s2 %sp1) (spawn #{worker_h} [sched] ((cap tx) bytes str (sum (i64 bytes) ())) %s1 %tx1 %t1 %l1 %opt1))
              (%ok1
                (match %sp1
                  (arm 0 () (results %t))
                  (arm 1 (%_a %_b %_c %_d %_e)
                    ((%_x %_y) (bedrock tx_close/2 %_a))
                    (results %f))))
              (%t2 (prim bytes_concat %bb %colon))
              (%l2 (prim str_concat %sw %s2s))
              (%opt2 (inject (sum (i64 bytes) ()) 1))
              ((%s3 %sp2) (spawn #{worker_h} [sched] ((cap tx) bytes str (sum (i64 bytes) ())) %s2 %tx2 %t2 %l2 %opt2))
              (%ok2
                (match %sp2
                  (arm 0 () (results %t))
                  (arm 1 (%_a %_b %_c %_d %_e)
                    ((%_x %_y) (bedrock tx_close/2 %_a))
                    (results %f))))
              ((%_sq %rx_s) (seq %ok2 %rx))
              ((%rx1 %_r1 %m1 %_e1) (bedrock chan_recv %rx_s))
              ((%rx2 %_r2 %m2 %_e2) (bedrock chan_recv %rx1))
              ((%_rc %_rce) (bedrock rx_close/2 %rx2))
              (results %s3 %ok1 %ok2 %m1 %m2))
            (arm 1 (%_e)
              ((%_a %_b) (bedrock tx_close/2 %tx1))
              ((%_c %_d) (bedrock rx_close/2 %rx))
              (results %s1 %f %f %empty %empty))))
        (results %s_o %o1 %o2 %m1o %m2o))
      (arm 1 (%_e)
        (results %s1 %f %f %empty %empty))))
  (results %s_out %ok1 %ok2 %b1 %b2))"#,
        worker_h = worker_h.to_hex()
    );
    let root = commit(&root_src);
    let bin = dir.path.join("spawn_fanin");
    compile_to_native(&root, &resolver, &bin).expect("compile spawn_fanin");

    let out = Command::new(&bin).output().unwrap();
    assert!(
        out.status.success(),
        "spawn_fanin failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
    assert_eq!(lines[0], "true");
    assert_eq!(lines[1], "true");
    let mut msgs = [lines[2], lines[3]];
    msgs.sort_unstable();
    // "A:w1!" = 413a773121, "B:w2" = 423a7732
    assert_eq!(msgs, ["#x\"413a773121\"", "#x\"423a7732\""]);

    // Refusal run with BINARIC_MAX_TASKS=0 -> EAGAIN (11) returns linear Cap<Tx> cleanly!
    let eagain_src = format!(
        r#"(program [sched] ((%s (cap sched))) -> ((cap sched) bool i64)
  ((%s1 %ch) (bedrock chan_new %s))
  (%t_true (const bool true))
  (%f (const bool false))
  (%z (const i64 0))
  (%bt (const bytes #x"41"))
  (%ls (const str "x"))
  ((%s_out %was_ok %err)
    (match %ch
      (arm 0 (%tx %rx)
        (%opt (inject (sum (i64 bytes) ()) 1))
        ((%s2 %sp) (spawn #{worker_h} [sched] ((cap tx) bytes str (sum (i64 bytes) ())) %s1 %tx %bt %ls %opt))
        ((%wo %er)
          (match %sp
            (arm 0 () (results %t_true %z))
            (arm 1 (%ret_tx %_bt %_ls %_op %e)
              ((%_tc %_tce) (bedrock tx_close/2 %ret_tx))
              (results %f %e))))
        ((%_rc %_rce) (bedrock rx_close/2 %rx))
        (results %s2 %wo %er))
      (arm 1 (%e) (results %s1 %f %e))))
  (results %s_out %was_ok %err))"#,
        worker_h = worker_h.to_hex()
    );
    let eagain_prog = commit(&eagain_src);
    let eagain_bin = dir.path.join("spawn_eagain");
    compile_to_native(&eagain_prog, &resolver, &eagain_bin).expect("compile spawn_eagain");
    let out = Command::new(&eagain_bin)
        .env("BINARIC_MAX_TASKS", "0")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "spawn_eagain failed:\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::str::from_utf8(&out.stdout)
            .unwrap()
            .lines()
            .collect::<Vec<_>>(),
        vec!["false", "11"]
    );

    // Multi-task deadlock detection: worker blocks on chan_recv while holding the only Tx;
    // main finishes and enters root_done_and_wait(), triggering deadlock release + clean exit.
    let dl_root_src = format!(
        r#"(program [sched] ((%s (cap sched))) -> ((cap sched) bool)
  ((%s1 %ch) (bedrock chan_new %s))
  (%t (const bool true))
  (%f (const bool false))
  ((%s_out %ok)
    (match %ch
      (arm 0 (%tx %rx)
        ((%s2 %sp) (spawn #{dl_h} [sched] ((cap tx) (cap rx)) %s1 %tx %rx))
        (%ok1
          (match %sp
            (arm 0 () (results %t))
            (arm 1 (%a %b %_e)
              ((%_x %_y) (bedrock tx_close/2 %a))
              ((%_u %_v) (bedrock rx_close/2 %b))
              (results %f))))
        (results %s2 %ok1))
      (arm 1 (%_e) (results %s1 %f))))
  (results %s_out %ok))"#,
        dl_h = dl_h.to_hex()
    );
    let dl_root = commit(&dl_root_src);
    let dl_bin = dir.path.join("spawn_deadlock");
    compile_to_native(&dl_root, &resolver, &dl_bin).expect("compile spawn_deadlock");
    let t0 = Instant::now();
    let out = Command::new(&dl_bin).output().unwrap();
    assert!(t0.elapsed() < Duration::from_secs(5), "deadlock test hung");
    assert!(
        out.status.success(),
        "spawn_deadlock failed:\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::str::from_utf8(&out.stdout).unwrap().trim(), "true");
}

#[test]
fn native_tls_loopback_busy_errors_and_timeouts() {
    let dir = TempDir::new("tls");
    let pki = write_test_pki(&dir, "localhost");
    let mut resolver = MapResolver::default();

    let ping_srv_src = r#"(program [crypto net sched] ((%l (cap listener)) (%tx (cap tx))) -> ((cap listener) (cap tx))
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
    let ping_srv = commit(ping_srv_src);
    let ping_srv_h = resolver.insert(&ping_srv);

    let loopback_src = format!(
        r#"(program [crypto net sched] ((%n (cap net)) (%s (cap sched))) -> ((cap net) (cap sched) bool bytes bool bytes i64 i64 i64 i64 i64 i64)
  (%host (const bytes #x"3132372e302e302e31"))
  (%sni (const bytes #x"6c6f63616c686f7374"))
  (%ping (const bytes #x"70696e67"))
  (%bx (const bytes #x"78"))
  (%empty (const bytes #x""))
  (%f (const bool false))
  (%z (const i64 0))
  (%n4 (const i64 4))
  (%n16 (const i64 16))
  ((%n1 %lsum) (bedrock net_listen %n %host %z))
  ((%n_o %s_o %ok_w %got_srv %ok_r %got_cli %eb1 %eb2 %eb3 %dc_err %epipe_r %epipe_w)
    (match %lsum
      (arm 0 (%l %bound)
        ((%s1 %ch) (bedrock chan_new %s))
        ((%n_o1 %s_o1 %ok_w1 %got_srv1 %ok_r1 %got_cli1 %eb1_1 %eb2_1 %eb3_1 %dc_err1 %epipe_r1 %epipe_w1)
          (match %ch
            (arm 0 (%tx %rx)
              ((%s2 %sp) (spawn #{ping_srv_h} [crypto net sched] ((cap listener) (cap tx)) %s1 %l %tx))
              ((%n_o2 %s_o2 %ok_w2 %got_srv2 %ok_r2 %got_cli2 %eb1_2 %eb2_2 %eb3_2 %dc_err2 %epipe_r2 %epipe_w2)
                (match %sp
                  (arm 0 ()
                    ((%n2 %csum) (bedrock net_connect %n1 %host %bound))
                    ((%ok_w3 %got_srv3 %ok_r3 %got_cli3 %eb1_3 %eb2_3 %eb3_3 %dc_err3 %epipe_r3 %epipe_w3)
                      (match %csum
                        (arm 0 (%c)
                          ((%c1 %tsum) (bedrock tls_connect %c %sni))
                          ((%ok_w4 %got_srv4 %ok_r4 %got_cli4 %eb1_4 %eb2_4 %eb3_4 %dc_err4 %epipe_r4 %epipe_w4)
                            (match %tsum
                              (arm 0 (%t)
                                ((%c2 %_rbo %_rbd %eb1) (bedrock conn_read %c1 %n4))
                                ((%c3 %_wbo %eb2) (bedrock conn_write %c2 %bx))
                                ((%c3s %ts0) (seq %c3 %t))
                                ((%t1 %ok_w %_wn) (bedrock tls_write %ts0 %ping))
                                ((%t2 %ok_r %got_cli %_re) (bedrock tls_read %t1 %n16))
                                ((%t2s %c3s2) (seq %t2 %c3s))
                                (%cc_try (bedrock conn_close %c3s2))
                                ((%eb3 %dc_err %epipe_r %epipe_w)
                                  (match %cc_try
                                    (arm 0 ()
                                      ((%_tc %_tce) (bedrock tls_close/2 %t2s))
                                      (results %z %z %z %z))
                                    (arm 1 (%cl %e3)
                                      ((%dc_ok %dc_err) (bedrock conn_close/2 %cl))
                                      ((%_sq %t2s2) (seq %dc_ok %t2s))
                                      ((%t3 %_drok %_drd %epipe_r) (bedrock tls_read %t2s2 %n16))
                                      ((%t4 %_dwok %epipe_w) (bedrock tls_write %t3 %bx))
                                      ((%_tc %_tce) (bedrock tls_close/2 %t4))
                                      (results %e3 %dc_err %epipe_r %epipe_w))))
                                ((%_sq_rx %rxs) (seq %epipe_w %rx))
                                ((%rx1 %_rok %got_srv %_rerr) (bedrock chan_recv %rxs))
                                ((%_rx_ok %_rx_e) (bedrock rx_close/2 %rx1))
                                (results %ok_w %got_srv %ok_r %got_cli %eb1 %eb2 %eb3 %dc_err %epipe_r %epipe_w))
                              (arm 1 (%te)
                                ((%_cc %_cce) (bedrock conn_close/2 %c1))
                                ((%_rx_ok %_rx_e) (bedrock rx_close/2 %rx))
                                (results %f %empty %f %empty %te %z %z %z %z %z))))
                          (results %ok_w4 %got_srv4 %ok_r4 %got_cli4 %eb1_4 %eb2_4 %eb3_4 %dc_err4 %epipe_r4 %epipe_w4))
                        (arm 1 (%ce)
                          ((%_rx_ok %_rx_e) (bedrock rx_close/2 %rx))
                          (results %f %empty %f %empty %ce %z %z %z %z %z))))
                    (results %n2 %s2 %ok_w3 %got_srv3 %ok_r3 %got_cli3 %eb1_3 %eb2_3 %eb3_3 %dc_err3 %epipe_r3 %epipe_w3))
                  (arm 1 (%ll %tt %sp_err)
                    ((%_a %_b) (bedrock listener_close/2 %ll))
                    ((%_c %_d) (bedrock tx_close/2 %tt))
                    ((%_e %_f) (bedrock rx_close/2 %rx))
                    (results %n1 %s2 %f %empty %f %empty %sp_err %z %z %z %z %z))))
              (results %n_o2 %s_o2 %ok_w2 %got_srv2 %ok_r2 %got_cli2 %eb1_2 %eb2_2 %eb3_2 %dc_err2 %epipe_r2 %epipe_w2))
            (arm 1 (%_e)
              ((%_lc %_lce) (bedrock listener_close/2 %l))
              (results %n1 %s1 %f %empty %f %empty %z %z %z %z %z %z))))
        (results %n_o1 %s_o1 %ok_w1 %got_srv1 %ok_r1 %got_cli1 %eb1_1 %eb2_1 %eb3_1 %dc_err1 %epipe_r1 %epipe_w1))
      (arm 1 (%_e)
        (results %n1 %s %f %empty %f %empty %z %z %z %z %z %z))))
  (results %n_o %s_o %ok_w %got_srv %ok_r %got_cli %eb1 %eb2 %eb3 %dc_err %epipe_r %epipe_w))"#,
        ping_srv_h = ping_srv_h.to_hex()
    );
    let loopback_prog = commit(&loopback_src);
    let loopback_bin = dir.path.join("tls_loopback");
    compile_to_native(&loopback_prog, &resolver, &loopback_bin).expect("compile tls_loopback");

    let out = Command::new(&loopback_bin)
        .env("BINARIC_TLS_CERT", &pki.cert_path)
        .env("BINARIC_TLS_KEY", &pki.key_path)
        .env("BINARIC_TLS_CA", &pki.ca_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "tls_loopback failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::str::from_utf8(&out.stdout)
            .unwrap()
            .lines()
            .collect::<Vec<_>>(),
        vec![
            "true",
            "#x\"70696e67\"",
            "true",
            "#x\"706f6e67\"",
            "16",
            "16",
            "16",
            "16",
            "32",
            "32"
        ]
    );

    // Timeout & missing-identity server binary.
    let timeout_srv_src = r#"(program [crypto net] ((%n (cap net)) (%port i64) (%hs_ms i64) (%rd_ms i64)) -> ((cap net) bool i64 bool i64 bool i64)
  (%host (const bytes #x"3132372e302e302e31"))
  (%tr (const bool true))
  (%f (const bool false))
  (%z (const i64 0))
  (%n16 (const i64 16))
  ((%n1 %lsum) (bedrock net_listen %n %host %port))
  ((%ok_a %e_a %ok_to %e_to %ok_r %e_r)
    (match %lsum
      (arm 0 (%l %_bound)
        ((%l1 %asum) (bedrock net_accept %l))
        ((%oa %ea %ot %et %orr %er)
          (match %asum
            (arm 0 (%c)
              ((%c1 %_so %_se) (bedrock conn_set_timeouts %c %hs_ms %hs_ms))
              ((%c2 %tsum) (bedrock tls_accept %c1))
              ((%oa2 %ea2 %ot2 %et2 %or2 %er2)
                (match %tsum
                  (arm 0 (%t)
                    ((%c3 %ok_to %e_to) (bedrock conn_set_timeouts %c2 %rd_ms %rd_ms))
                    ((%_sq %t1) (seq %ok_to %t))
                    ((%t2 %ok_r %_d %e_r) (bedrock tls_read %t1 %n16))
                    ((%tc_ok %_tce) (bedrock tls_close/2 %t2))
                    ((%_sq2 %c3s) (seq %tc_ok %c3))
                    ((%_cc %_cce) (bedrock conn_close/2 %c3s))
                    (results %tr %z %ok_to %e_to %ok_r %e_r))
                  (arm 1 (%te)
                    ((%_cc %_cce) (bedrock conn_close/2 %c2))
                    (results %f %te %f %z %f %z))))
              (results %oa2 %ea2 %ot2 %et2 %or2 %er2))
            (arm 1 (%ae)
              (results %f %ae %f %z %f %z))))
        ((%_lc %_lce) (bedrock listener_close/2 %l1))
        (results %oa %ea %ot %et %orr %er))
      (arm 1 (%le)
        (results %f %le %f %z %f %z))))
  (results %n1 %ok_a %e_a %ok_to %e_to %ok_r %e_r))"#;
    let timeout_prog = commit(timeout_srv_src);
    let timeout_bin = dir.path.join("tls_timeout_srv");
    compile_to_native(&timeout_prog, &EmptyResolver, &timeout_bin)
        .expect("compile tls_timeout_srv");

    // 1. Missing BINARIC_TLS_CERT/KEY -> ENOENT (2).
    {
        let port = free_port();
        let cli = thread::spawn(move || {
            let _s = connect_with_retry(port);
            thread::sleep(Duration::from_millis(200));
        });
        let out = Command::new(&timeout_bin)
            .env_remove("BINARIC_TLS_CERT")
            .env_remove("BINARIC_TLS_KEY")
            .args([port.to_string(), "500".into(), "100".into()])
            .output()
            .unwrap();
        cli.join().unwrap();
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let lines: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
        assert_eq!(&lines[..2], &["false", "2"]);
    }

    // 2. Silent client triggers tls_accept ETIMEDOUT (110).
    {
        let port = free_port();
        let cli = thread::spawn(move || {
            let _s = connect_with_retry(port);
            thread::sleep(Duration::from_millis(500));
        });
        let t0 = Instant::now();
        let out = Command::new(&timeout_bin)
            .env("BINARIC_TLS_CERT", &pki.cert_path)
            .env("BINARIC_TLS_KEY", &pki.key_path)
            .args([port.to_string(), "100".into(), "100".into()])
            .output()
            .unwrap();
        cli.join().unwrap();
        assert!(t0.elapsed() < Duration::from_secs(3));
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let lines: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
        assert_eq!(&lines[..2], &["false", "110"]);
    }

    // 3. Mid-session conn_set_timeouts succeeds while TLS is live, then silent TLS peer hits ETIMEDOUT (110).
    {
        let port = free_port();
        let ca_pem = pki.ca_pem.clone();
        let cli = thread::spawn(move || {
            let mut s = connect_with_retry(port);
            let mut cfg = TlsConfig::new();
            cfg.add_ca_pem(ca_pem.as_bytes()).unwrap();
            let cc = cfg.client_config().unwrap();
            let mut sess = TlsSession::client(&cc, b"localhost").unwrap();
            sess.handshake(&mut s).unwrap();
            thread::sleep(Duration::from_millis(500));
            drop(sess);
            drop(s);
        });
        let t0 = Instant::now();
        let out = Command::new(&timeout_bin)
            .env("BINARIC_TLS_CERT", &pki.cert_path)
            .env("BINARIC_TLS_KEY", &pki.key_path)
            .args([port.to_string(), "5000".into(), "100".into()])
            .output()
            .unwrap();
        cli.join().unwrap();
        assert!(t0.elapsed() < Duration::from_secs(3));
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            std::str::from_utf8(&out.stdout)
                .unwrap()
                .lines()
                .collect::<Vec<_>>(),
            vec!["true", "0", "true", "0", "false", "110"]
        );
    }
}

#[test]
fn native_concurrent_https_server_with_channel_logger() {
    let dir = TempDir::new("https_srv");
    let pki = write_test_pki(&dir, "localhost");
    let mut resolver = MapResolver::default();

    // Logger task drains channel until all duplicated Tx ends close, writing each entry to stdout.
    let logger_src = r#"(program [io sched] ((%out (cap stdout)) (%rx (cap rx))) -> ((cap stdout) (cap rx))
  (%f (const bool false))
  (%z (const i64 0))
  ((%out_f %rx_f)
    (theta ((%lo (cap stdout) %out) (%lr (cap rx) %rx))
      ((%lr1 %ok %msg %_err) (bedrock chan_recv %lr))
      ((%lo1 %_wok %_wn)
        (if %ok
          (then
            ((%lo2 %wok %wn) (bedrock stream_write %lo %msg))
            (results %lo2 %wok %wn))
          (else
            (results %lo %f %z))))
      (results %ok %lo1 %lr1)))
  (results %out_f %rx_f))"#;
    let logger = commit(logger_src);
    let logger_h = resolver.insert(&logger);

    // Worker task handles one connection: set timeout, TLS handshake, read, write response, log to channel.
    let worker_src = r#"(program [crypto net sched] ((%c (cap conn)) (%tx (cap tx))) -> ((cap tx))
  (%t300 (const i64 300))
  (%n1024 (const i64 1024))
  (%resp (const bytes #x"485454502f312e3120323030204f4b0d0a0d0a6f6b"))
  (%logline (const bytes #x"6f6b0a"))
  ((%c1 %_so %_se) (bedrock conn_set_timeouts %c %t300 %t300))
  ((%c2 %tsum) (bedrock tls_accept %c1))
  (%tx_out
    (match %tsum
      (arm 0 (%t)
        ((%t1 %rok %_req %_rerr) (bedrock tls_read %t %n1024))
        ((%tc_done %tx_o)
          (if %rok
            (then
              ((%t2 %_wok %_wn) (bedrock tls_write %t1 %resp))
              ((%tc_ok %_tce) (bedrock tls_close/2 %t2))
              ((%tx1 %_lok %_le) (bedrock chan_send %tx %logline))
              (results %tc_ok %tx1))
            (else
              ((%tc_ok %_tce) (bedrock tls_close/2 %t1))
              (results %tc_ok %tx))))
        ((%_sq %c2s) (seq %tc_done %c2))
        ((%_cc %_cce) (bedrock conn_close/2 %c2s))
        (results %tx_o))
      (arm 1 (%_te)
        ((%_cc %_cce) (bedrock conn_close/2 %c2))
        (results %tx))))
  (results %tx_out))"#;
    let worker = commit(worker_src);
    let worker_h = resolver.insert(&worker);

    // Accept loop serves `max_reqs` connections (1 stalled + 4 valid TLS clients).
    let srv_src = format!(
        r#"(program [crypto net io sched] ((%n (cap net)) (%out (cap stdout)) (%s (cap sched)) (%port i64) (%max_reqs i64)) -> ((cap net) (cap sched) i64)
  (%host (const bytes #x"3132372e302e302e31"))
  (%z (const i64 0))
  (%one (const i64 1))
  ((%n1 %lsum) (bedrock net_listen %n %host %port))
  ((%s_out %spawned)
    (match %lsum
      (arm 0 (%l %_bound)
        ((%s1 %ch) (bedrock chan_new %s))
        ((%s_o %cnt_o)
          (match %ch
            (arm 0 (%tx %rx)
              ((%s2 %lsp) (spawn #{logger_h} [io sched] ((cap stdout) (cap rx)) %s1 %out %rx))
              ((%s3 %tx0)
                (match %lsp
                  (arm 0 () (results %s2 %tx))
                  (arm 1 (%oo %rr %_e)
                    ((%_a %_b) (bedrock stream_close/2 %oo))
                    ((%_c %_d) (bedrock rx_close/2 %rr))
                    (results %s2 %tx))))
              ((%l_f %s_f %tx_f %sp_cnt)
                (theta ((%ll (cap listener) %l) (%ls (cap sched) %s3) (%lt (cap tx) %tx0) (%lc i64 %z))
                  ((%ll1 %asum) (bedrock net_accept %ll))
                  ((%ls_n %lt_n %lc_n)
                    (match %asum
                      (arm 0 (%c)
                        ((%lt1 %dsum) (bedrock tx_dup %lt))
                        ((%ls_n2 %lc_n2)
                          (match %dsum
                            (arm 0 (%tx_w)
                              ((%ls_n3 %wsp) (spawn #{worker_h} [crypto net sched] ((cap conn) (cap tx)) %ls %c %tx_w))
                              (%inc
                                (match %wsp
                                  (arm 0 () (results %one))
                                  (arm 1 (%cc %tt %_e)
                                    ((%_a %_b) (bedrock conn_close/2 %cc))
                                    ((%_c %_d) (bedrock tx_close/2 %tt))
                                    (results %z))))
                              (%nc (prim add %lc %inc))
                              (results %ls_n3 %nc))
                            (arm 1 (%_e)
                              ((%_a %_b) (bedrock conn_close/2 %c))
                              (results %ls %lc))))
                        (results %ls_n2 %lt1 %lc_n2))
                      (arm 1 (%_ae) (results %ls %lt %lc))))
                  (%more (prim lt %lc_n %max_reqs))
                  (results %more %ll1 %ls_n %lt_n %lc_n)))
              ((%_lc %_lce) (bedrock listener_close/2 %l_f))
              ((%_tc %_tce) (bedrock tx_close/2 %tx_f))
              (results %s_f %sp_cnt))
            (arm 1 (%_e)
              ((%_lc %_lce) (bedrock listener_close/2 %l))
              ((%_oc %_oce) (bedrock stream_close/2 %out))
              (results %s1 %z))))
        (results %s_o %cnt_o))
      (arm 1 (%_e)
        ((%_oc %_oce) (bedrock stream_close/2 %out))
        (results %s %z))))
  (results %n1 %s_out %spawned))"#,
        logger_h = logger_h.to_hex(),
        worker_h = worker_h.to_hex()
    );
    let srv = commit(&srv_src);
    let bin = dir.path.join("https_srv");
    compile_to_native(&srv, &resolver, &bin).expect("compile https_srv");

    let port = free_port();
    let child = Command::new(&bin)
        .env("BINARIC_TLS_CERT", &pki.cert_path)
        .env("BINARIC_TLS_KEY", &pki.key_path)
        .args([port.to_string(), "5".into()])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    // 1 silent stalled TCP client that sends nothing (must time out in ~300ms without blocking others).
    let stalled = thread::spawn(move || {
        let _s = connect_with_retry(port);
        thread::sleep(Duration::from_millis(700));
    });

    // Wait briefly so stalled client occupies a worker slot first.
    thread::sleep(Duration::from_millis(80));

    // 4 concurrent real HTTPS clients.
    let mut handles = Vec::new();
    for _ in 0..4 {
        let ca_pem = pki.ca_pem.clone();
        handles.push(thread::spawn(move || {
            let mut s = connect_with_retry(port);
            let mut cfg = TlsConfig::new();
            cfg.add_ca_pem(ca_pem.as_bytes()).unwrap();
            let cc = cfg.client_config().unwrap();
            let mut sess = TlsSession::client(&cc, b"localhost").unwrap();
            sess.handshake(&mut s).unwrap();
            sess.write(&mut s, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .unwrap();
            let resp = sess.read(&mut s, 128).unwrap();
            sess.close(&mut s);
            resp
        }));
    }

    for h in handles {
        let resp = h.join().unwrap();
        assert_eq!(resp, b"HTTP/1.1 200 OK\r\n\r\nok");
    }
    stalled.join().unwrap();

    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "https_srv failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = std::str::from_utf8(&out.stdout).unwrap();
    let ok_logs = stdout.lines().filter(|l| *l == "ok").count();
    assert_eq!(ok_logs, 4, "stdout was: {stdout:?}");
    assert_eq!(stdout.lines().last(), Some("5"));
}

#[test]
fn native_str_preserves_embedded_nul_and_roundtrips_through_spawn() {
    let dir = TempDir::new("str_nul");
    let mut resolver = MapResolver::default();

    let worker_src = r#"(program [sched] ((%tx (cap tx)) (%s str)) -> ((cap tx))
  (%b (prim str_as_bytes %s))
  ((%tx1 %_ok %_err) (bedrock chan_send %tx %b))
  (results %tx1))"#;
    let worker = commit(worker_src);
    let worker_h = resolver.insert(&worker);

    let root_src = format!(
        r#"(program [sched] ((%sc (cap sched))) -> ((cap sched) bool bytes bool bytes)
  (%nul_b (const bytes #x"00"))
  (%empty (const str ""))
  (%sa (const str "a"))
  (%sb (const str "b"))
  (%f (const bool false))
  (%eb (const bytes #x""))
  ((%nul_ok %nul_s) (prim str_from_bytes %nul_b))
  (%nul_round (prim str_as_bytes %nul_s))
  (%eq_empty (prim str_eq %nul_s %empty))
  (%ab0 (prim str_concat %sa %nul_s))
  (%anb (prim str_concat %ab0 %sb))
  ((%sc1 %ch) (bedrock chan_new %sc))
  ((%sc_o %got_b)
    (match %ch
      (arm 0 (%tx %rx)
        ((%sc2 %sp) (spawn #{worker_h} [sched] ((cap tx) str) %sc1 %tx %anb))
        (%sp_ok
          (match %sp
            (arm 0 () (%t (const bool true)) (results %t))
            (arm 1 (%tx_l %_sl %_e)
              ((%_tc %_tce) (bedrock tx_close/2 %tx_l))
              (results %f))))
        ((%_sq %rx_s) (seq %sp_ok %rx))
        ((%rx1 %_rok %data %_rerr) (bedrock chan_recv %rx_s))
        ((%_rc %_rce) (bedrock rx_close/2 %rx1))
        (results %sc2 %data))
      (arm 1 (%_e) (results %sc1 %eb))))
  (results %sc_o %nul_ok %nul_round %eq_empty %got_b))"#,
        worker_h = worker_h.to_hex()
    );
    let root = commit(&root_src);
    let bin = dir.path.join("str_nul");
    compile_to_native(&root, &resolver, &bin).expect("compile str_nul");

    let out = Command::new(&bin).output().unwrap();
    assert!(
        out.status.success(),
        "str_nul failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::str::from_utf8(&out.stdout)
            .unwrap()
            .lines()
            .collect::<Vec<_>>(),
        vec!["true", "#x\"00\"", "false", "#x\"610062\""]
    );
}
