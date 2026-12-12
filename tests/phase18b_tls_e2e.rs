//! v0.8b sealed TLS, end to end on real loopback sockets: a server graph and a
//! client graph complete a handshake (hybrid X25519MLKEM768) and trade ping/pong,
//! across interp and BIRC on `OsHost`. Also: an untrusted certificate and a wrong
//! server name fail with `EPROTO` while the `Conn` still comes back and closes, and
//! the `Conn` is busy (`EBUSY`) while its `Tls` lives.

use binaric::bytecode::{compile_to_bytecode, vm_exec};
use binaric::hash::canonicalize_and_hash;
use binaric::interp::{exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult};
use binaric::ir::ResourceId;
use binaric::os_host::OsHost;
use binaric::sexpr::parse_program;
use binaric_crypto_rt::tls::{TlsConfig, TlsSession};
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

const EPROTO: i64 = 71;
const EBUSY: i64 = 16;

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

fn hex(s: &str) -> String {
    s.bytes().map(|b| format!("{b:02x}")).collect()
}

/// Connect, handshake for `sni`, write "ping", read the reply, close TLS, close the conn.
/// Returns (net, code, reply, tls-close sum, conn-close sum); `code` is 0 on success,
/// else the failing contract's errno.
fn client_src(sni: &str) -> String {
    format!(
        r#"(program [net crypto] ((%n (cap net)) (%port i64)) -> ((cap net) i64 bytes (sum () ((cap tls) i64)) (sum () ((cap conn) i64)))
  (%host (const bytes #x"{host}"))
  (%sni (const bytes #x"{sni}"))
  ((%n1 %csum) (bedrock net_connect %n %host %port))
  ((%code %reply %tcs %ccs)
    (match %csum
      (arm 0 (%c)
        ((%c1 %tsum) (bedrock tls_connect %c %sni))
        ((%c2 %code2 %reply2 %tcs2)
          (match %tsum
            (arm 0 (%t)
              (%ping (const bytes #x"70696e67"))
              ((%t1 %wok %wn) (bedrock tls_write %t %ping))
              (%m (const i64 64))
              ((%t2 %rok %got %rerr) (bedrock tls_read %t1 %m))
              (%tc (bedrock tls_close %t2))
              (results %c1 %rerr %got %tc))
            (arm 1 (%e)
              (%emp (const bytes #x""))
              (%notls (inject (sum () ((cap tls) i64)) 0))
              (results %c1 %e %emp %notls))))
        (%cc (bedrock conn_close %c2))
        (results %code2 %reply2 %tcs2 %cc))
      (arm 1 (%ce)
        (%emp2 (const bytes #x""))
        (%notls2 (inject (sum () ((cap tls) i64)) 0))
        (%noconn (inject (sum () ((cap conn) i64)) 0))
        (results %ce %emp2 %notls2 %noconn))))
  (results %n1 %code %reply %tcs %ccs))"#,
        host = hex("127.0.0.1"),
        sni = hex(sni),
    )
}

/// Listen on `port`, accept one conn, TLS-accept, read, answer "pong", close all.
const SERVER: &str = r#"(program [net crypto] ((%n (cap net)) (%port i64)) -> ((cap net) i64 bytes (sum () ((cap tls) i64)) (sum () ((cap conn) i64)) (sum () ((cap listener) i64)))
  (%host (const bytes #x"3132372e302e302e31"))
  ((%n1 %lsum) (bedrock net_listen %n %host %port))
  ((%code %got %tcs %ccs %lcs)
    (match %lsum
      (arm 0 (%l %bport)
        ((%l1 %asum) (bedrock net_accept %l))
        ((%code2 %got2 %tcs2 %ccs2)
          (match %asum
            (arm 0 (%c)
              ((%c1 %tsum) (bedrock tls_accept %c))
              ((%c2 %code3 %got3 %tcs3)
                (match %tsum
                  (arm 0 (%t)
                    (%m (const i64 64))
                    ((%t1 %rok %g %rerr) (bedrock tls_read %t %m))
                    (%pong (const bytes #x"706f6e67"))
                    ((%t2 %wok %wn) (bedrock tls_write %t1 %pong))
                    (%tc (bedrock tls_close %t2))
                    (results %c1 %rerr %g %tc))
                  (arm 1 (%e)
                    (%emp (const bytes #x""))
                    (%notls (inject (sum () ((cap tls) i64)) 0))
                    (results %c1 %e %emp %notls))))
              (%cc (bedrock conn_close %c2))
              (results %code3 %got3 %tcs3 %cc))
            (arm 1 (%ae)
              (%emp2 (const bytes #x""))
              (%notls2 (inject (sum () ((cap tls) i64)) 0))
              (%noconn2 (inject (sum () ((cap conn) i64)) 0))
              (results %ae %emp2 %notls2 %noconn2))))
        (%lc (bedrock listener_close %l1))
        (results %code2 %got2 %tcs2 %ccs2 %lc))
      (arm 1 (%le)
        (%emp3 (const bytes #x""))
        (%notls3 (inject (sum () ((cap tls) i64)) 0))
        (%noconn3 (inject (sum () ((cap conn) i64)) 0))
        (%nolis3 (inject (sum () ((cap listener) i64)) 0))
        (results %le %emp3 %notls3 %noconn3 %nolis3))))
  (results %n1 %code %got %tcs %ccs %lcs))"#;

#[derive(Clone, Copy)]
enum Engine {
    Interp,
    Birc,
}

fn run(src: &str, engine: Engine, host: &mut OsHost, port: u16) -> Vec<HostResult> {
    let prog = canonicalize_and_hash(&parse_program(src).unwrap()).unwrap();
    let args = vec![HostArg::Cap(ResourceId::Net), HostArg::I64(i64::from(port))];
    match engine {
        Engine::Interp => exec_with_resolver(&prog, args, host, &EmptyResolver, 100_000).unwrap(),
        Engine::Birc => vm_exec(
            &compile_to_bytecode(&prog),
            args,
            host,
            &EmptyResolver,
            100_000,
        )
        .unwrap(),
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn code(r: &[HostResult]) -> i64 {
    match r[1] {
        HostResult::I64(v) => v,
        ref o => panic!("code {o:?}"),
    }
}

fn bytes(r: &[HostResult]) -> Vec<u8> {
    match &r[2] {
        HostResult::Bytes(v) => v.clone(),
        o => panic!("bytes {o:?}"),
    }
}

/// Every close sum in the results took arm 0 (closed cleanly).
fn all_closed(r: &[HostResult]) -> bool {
    r[3..]
        .iter()
        .all(|x| matches!(x, HostResult::Sum { tag: 0, .. }))
}

/// Runs the server graph in a thread and the client graph here, retrying the client
/// until the server is listening. Returns (server results, client results).
fn session(
    server_engine: Engine,
    client_engine: Engine,
    server_pki: &Pki,
    client_ca: Option<&str>,
    sni: &str,
) -> (Vec<HostResult>, Vec<HostResult>) {
    let port = free_port();
    let (cert, key) = (server_pki.cert_pem.clone(), server_pki.key_pem.clone());
    let server = thread::spawn(move || {
        let mut host = OsHost::new()
            .with_tls_identity_pem_bytes(cert.as_bytes(), key.as_bytes())
            .unwrap();
        run(SERVER, server_engine, &mut host, port)
    });
    let client = client_src(sni);
    let mut out = None;
    for _ in 0..200 {
        let mut host = OsHost::new();
        if let Some(ca) = client_ca {
            host = host.with_tls_ca_pem_bytes(ca.as_bytes()).unwrap();
        }
        let r = run(&client, client_engine, &mut host, port);
        if code(&r) == 111 {
            // ECONNREFUSED: the server graph is not listening yet.
            thread::sleep(Duration::from_millis(10));
            continue;
        }
        out = Some(r);
        break;
    }
    let client = out.expect("server never listened");
    (server.join().unwrap(), client)
}

#[test]
fn graph_to_graph_tls_on_interp_and_birc() {
    let p = pki("localhost");
    for (se, ce) in [
        (Engine::Interp, Engine::Birc),
        (Engine::Birc, Engine::Interp),
        (Engine::Interp, Engine::Interp),
    ] {
        let (s, c) = session(se, ce, &p, Some(&p.ca_pem), "localhost");
        assert_eq!(code(&c), 0, "client {c:?}");
        assert_eq!(bytes(&c), b"pong");
        assert!(all_closed(&c), "client closes {c:?}");
        assert_eq!(code(&s), 0, "server {s:?}");
        assert_eq!(bytes(&s), b"ping");
        assert!(all_closed(&s), "server closes {s:?}");
    }
}

#[test]
fn untrusted_cert_and_wrong_name_fail_and_the_conn_comes_back() {
    let p = pki("localhost");
    // Only Mozilla's roots: our test CA is not trusted.
    let (s, c) = session(Engine::Interp, Engine::Birc, &p, None, "localhost");
    assert_eq!(code(&c), EPROTO);
    assert!(bytes(&c).is_empty());
    assert!(all_closed(&c), "the Conn still closes cleanly: {c:?}");
    assert_ne!(code(&s), 0, "the server saw the handshake fail: {s:?}");
    assert!(all_closed(&s), "server closes {s:?}");

    // Trusted CA, but the certificate is for `localhost`.
    let (s, c) = session(
        Engine::Birc,
        Engine::Interp,
        &p,
        Some(&p.ca_pem),
        "evil.example",
    );
    assert_eq!(code(&c), EPROTO);
    assert!(all_closed(&c), "{c:?}");
    assert_ne!(code(&s), 0, "{s:?}");
    assert!(all_closed(&s), "{s:?}");
}

#[test]
fn conn_is_busy_while_its_tls_lives() {
    let p = pki("localhost");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (cert, key) = (p.cert_pem.clone(), p.key_pem.clone());
    let server = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut cfg = TlsConfig::new();
        cfg.set_identity_pem(cert.as_bytes(), key.as_bytes())
            .unwrap();
        let mut s = TlsSession::server(&cfg.server_config().unwrap()).unwrap();
        s.handshake(&mut sock).unwrap();
        let got = s.read(&mut sock, 64).unwrap();
        s.write(&mut sock, b"pong").unwrap();
        s.close(&mut sock);
        got
    });

    let mut host = OsHost::new()
        .with_tls_ca_pem_bytes(p.ca_pem.as_bytes())
        .unwrap();
    let (net, conn, tls) = (1u64, 2u64, 3u64);
    assert_eq!(
        host.net_connect(net, b"127.0.0.1", i64::from(port), conn),
        (true, 0)
    );
    assert_eq!(host.tls_connect(conn, b"localhost", tls), (true, 0));
    // Plaintext can't be interleaved, and the Conn can't be closed under the session.
    assert_eq!(host.conn_write(conn, b"x"), (false, EBUSY));
    assert_eq!(host.conn_read(conn, 8).2, EBUSY);
    assert_eq!(host.cap_close(ResourceId::Conn, conn), (false, EBUSY));
    // A second session on the same Conn is refused too.
    assert_eq!(host.tls_connect(conn, b"localhost", 4), (false, EBUSY));

    assert_eq!(host.tls_write(tls, b"ping"), (true, 4));
    let (ok, got, _) = host.tls_read(tls, 64);
    assert!(ok);
    assert_eq!(got, b"pong");
    assert_eq!(host.cap_close(ResourceId::Tls, tls), (true, 0));
    // After tls_close the Conn is the program's again.
    assert_eq!(host.cap_close(ResourceId::Conn, conn), (true, 0));
    assert_eq!(server.join().unwrap(), b"ping");
}

/// v0.9a: the same handshake, but server and client are two `par` branches of ONE program
/// on one `OsHost`. Each branch gets a forked child host (the listener and its accepted
/// conn and TLS session on one side, the dialled conn and its session on the other), so
/// both handshakes progress at once; on a sequential schedule this deadlocks.
/// Results: net, server code, server got, client code, client got, then five close sums
/// (server tls, server conn, listener, client tls, client conn).
fn par_session_src(sni: &str) -> String {
    format!(
        r#"(program [net crypto] ((%n (cap net)) (%lport i64)) -> ((cap net) i64 bytes i64 bytes (sum () ((cap tls) i64)) (sum () ((cap conn) i64)) (sum () ((cap listener) i64)) (sum () ((cap tls) i64)) (sum () ((cap conn) i64)))
  (%host (const bytes #x"{host}"))
  (%sni (const bytes #x"{sni}"))
  ((%n1 %lsum) (bedrock net_listen %n %host %lport))
  ((%nf %sc %sg %cc %cg %stc %scc %lc %ctc %ccc)
    (match %lsum
      (arm 0 (%l %port)
        ((%sc0 %sg0 %stc0 %scc0 %lc0 %n2 %cc0 %cg0 %ctc0 %ccc0)
          (par
            (branch
              ((%l1 %asum) (bedrock net_accept %l))
              ((%sc1 %sg1 %stc1 %scc1)
                (match %asum
                  (arm 0 (%c)
                    ((%c1 %tsum) (bedrock tls_accept %c))
                    ((%c2 %sc2 %sg2 %stc2)
                      (match %tsum
                        (arm 0 (%t)
                          (%m (const i64 64))
                          ((%t1 %rok %g %rerr) (bedrock tls_read %t %m))
                          (%pong (const bytes #x"706f6e67"))
                          ((%t2 %wok %wn) (bedrock tls_write %t1 %pong))
                          (%tc (bedrock tls_close %t2))
                          (results %c1 %rerr %g %tc))
                        (arm 1 (%e)
                          (%emp (const bytes #x""))
                          (%notls (inject (sum () ((cap tls) i64)) 0))
                          (results %c1 %e %emp %notls))))
                    (%cl (bedrock conn_close %c2))
                    (results %sc2 %sg2 %stc2 %cl))
                  (arm 1 (%ae)
                    (%emp2 (const bytes #x""))
                    (%notls2 (inject (sum () ((cap tls) i64)) 0))
                    (%noconn2 (inject (sum () ((cap conn) i64)) 0))
                    (results %ae %emp2 %notls2 %noconn2))))
              (%lcl (bedrock listener_close %l1))
              (results %sc1 %sg1 %stc1 %scc1 %lcl))
            (branch
              ((%n3 %csum) (bedrock net_connect %n1 %host %port))
              ((%cc1 %cg1 %ctc1 %ccc1)
                (match %csum
                  (arm 0 (%k)
                    ((%k1 %ksum) (bedrock tls_connect %k %sni))
                    ((%k2 %cc2 %cg2 %ctc2)
                      (match %ksum
                        (arm 0 (%u)
                          (%ping (const bytes #x"70696e67"))
                          ((%u1 %wok2 %wn2) (bedrock tls_write %u %ping))
                          (%m2 (const i64 64))
                          ((%u2 %rok2 %g2 %rerr2) (bedrock tls_read %u1 %m2))
                          (%uc (bedrock tls_close %u2))
                          (results %k1 %rerr2 %g2 %uc))
                        (arm 1 (%e2)
                          (%emp3 (const bytes #x""))
                          (%notls3 (inject (sum () ((cap tls) i64)) 0))
                          (results %k1 %e2 %emp3 %notls3))))
                    (%kl (bedrock conn_close %k2))
                    (results %cc2 %cg2 %ctc2 %kl))
                  (arm 1 (%ce)
                    (%emp4 (const bytes #x""))
                    (%notls4 (inject (sum () ((cap tls) i64)) 0))
                    (%noconn4 (inject (sum () ((cap conn) i64)) 0))
                    (results %ce %emp4 %notls4 %noconn4))))
              (results %n3 %cc1 %cg1 %ctc1 %ccc1))))
        (results %n2 %sc0 %sg0 %cc0 %cg0 %stc0 %scc0 %lc0 %ctc0 %ccc0))
      (arm 1 (%le)
        (%emp5 (const bytes #x""))
        (%nt1 (inject (sum () ((cap tls) i64)) 0))
        (%nc1 (inject (sum () ((cap conn) i64)) 0))
        (%nl1 (inject (sum () ((cap listener) i64)) 0))
        (%nt2 (inject (sum () ((cap tls) i64)) 0))
        (%nc2 (inject (sum () ((cap conn) i64)) 0))
        (results %n1 %le %emp5 %le %emp5 %nt1 %nc1 %nl1 %nt2 %nc2))))
  (results %nf %sc %sg %cc %cg %stc %scc %lc %ctc %ccc))"#,
        host = hex("127.0.0.1"),
        sni = hex(sni),
    )
}

#[test]
fn tls_server_and_client_as_par_branches_of_one_program() {
    let p = pki("localhost");
    for engine in [Engine::Interp, Engine::Birc] {
        let (ca, cert, key) = (p.ca_pem.clone(), p.cert_pem.clone(), p.key_pem.clone());
        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let mut host = OsHost::new()
                .with_tls_ca_pem_bytes(ca.as_bytes())
                .unwrap()
                .with_tls_identity_pem_bytes(cert.as_bytes(), key.as_bytes())
                .unwrap();
            // Port 0: the server branch listens on whatever the OS gives it.
            let _ = tx.send(run(&par_session_src("localhost"), engine, &mut host, 0));
        });
        let r = rx
            .recv_timeout(Duration::from_secs(30))
            .expect("par TLS session hung (branches not concurrent?)");
        assert_eq!(r[1], HostResult::I64(0), "server code");
        assert_eq!(r[2], HostResult::Bytes(b"ping".to_vec()));
        assert_eq!(r[3], HostResult::I64(0), "client code");
        assert_eq!(r[4], HostResult::Bytes(b"pong".to_vec()));
        assert!(
            r[5..]
                .iter()
                .all(|x| matches!(x, HostResult::Sum { tag: 0, .. })),
            "every close succeeded: {r:?}"
        );
    }
}
