//! v0.9a `par`, host side: `OsHost::par_fork` hands each branch a child host owning exactly
//! the state behind its caps, and `par_join` merges it back. Exercised directly through
//! `HostEnv`: two children doing a real loopback accept/connect on two threads at once
//! (which would deadlock behind one lock), output and KV merging, tokens not handed over,
//! and a TLS session travelling with its conn.

use binaric::bytecode::BytecodeImage;
use binaric::hash::CommittedProgram;
use binaric::interp::{
    HostArg, HostEnv, HostResult, ParHost, SubgraphResolver, TokenTracker, Value,
};
use binaric::ir::{KeyAlg, ResourceId};
use binaric::os_host::OsHost;
use binaric_crypto_rt::tls::{TlsConfig, TlsSession};
use std::net::TcpListener;
use std::thread;

const EBADF: i64 = 9;
const EBUSY: i64 = 16;

fn _assert_send<T: Send + ?Sized>() {}
fn _assert_sync<T: Sync + ?Sized>() {}

#[test]
fn engine_values_and_hosts_cross_threads() {
    // interp and the bytecode VM share `interp::Value`.
    _assert_send::<Value>();
    _assert_send::<HostArg>();
    _assert_send::<HostResult>();
    _assert_send::<TokenTracker>();
    _assert_send::<OsHost>();
    _assert_send::<Box<dyn ParHost>>();
    _assert_sync::<dyn SubgraphResolver>();
    _assert_send::<CommittedProgram>();
    _assert_sync::<CommittedProgram>();
    _assert_sync::<BytecodeImage>();
}

#[test]
fn loopback_accept_and_connect_run_concurrently_in_two_children() {
    let mut host = OsHost::new();
    let (net, listener, srv_conn, cli_conn) = (1u64, 10u64, 20u64, 30u64);
    let (ok, port, err) = host.net_listen(net, b"127.0.0.1", 0, listener);
    assert!(ok, "listen errno {err}");

    let mut server = host
        .par_fork(&[(ResourceId::Listener, listener)])
        .expect("OsHost forks");
    let mut client = host.par_fork(&[(ResourceId::Net, net)]).expect("forks");

    // Neither child can reach the other's token: the host's normal unknown-token error.
    assert_eq!(client.net_accept(listener, 99), (false, EBADF));

    // The server blocks in accept until the client connects: serialized, this deadlocks.
    let server = thread::spawn(move || {
        assert_eq!(server.net_accept(listener, srv_conn), (true, 0));
        let (ok, got, _) = server.conn_read(srv_conn, 64);
        assert!(ok);
        assert_eq!(got, b"ping");
        assert_eq!(server.conn_write(srv_conn, b"pong"), (true, 4));
        server
    });
    let client = thread::spawn(move || {
        assert_eq!(
            client.net_connect(net, b"127.0.0.1", port, cli_conn),
            (true, 0)
        );
        assert_eq!(client.conn_write(cli_conn, b"ping"), (true, 4));
        let (ok, got, _) = client.conn_read(cli_conn, 64);
        assert!(ok);
        assert_eq!(got, b"pong");
        client
    });
    let server = server.join().unwrap();
    let client = client.join().unwrap();
    host.par_join(server);
    host.par_join(client);

    // Caps minted in the children (both conns) and the listener are the parent's again.
    assert_eq!(host.conn_write(cli_conn, b"x"), (true, 1));
    let (ok, got, _) = host.conn_read(srv_conn, 8);
    assert!(ok);
    assert_eq!(got, b"x");
    assert_eq!(host.cap_close(ResourceId::Conn, srv_conn), (true, 0));
    assert_eq!(host.cap_close(ResourceId::Conn, cli_conn), (true, 0));
    assert_eq!(host.cap_close(ResourceId::Listener, listener), (true, 0));
    assert_eq!(host.conn_read(srv_conn, 8).2, EBADF);
}

#[test]
fn stdout_lines_from_children_append_in_join_order() {
    let mut host = OsHost::new();
    host.stdout_write("before");
    let mut a = host.par_fork(&[(ResourceId::Stdout, 1)]).unwrap();
    let mut b = host.par_fork(&[(ResourceId::Stdout, 2)]).unwrap();
    b.stdout_write("from b");
    a.stdout_write("from a 1");
    a.stdout_write("from a 2");
    host.par_join(a);
    host.par_join(b);
    host.stdout_write("after");
    assert_eq!(
        host.lines,
        ["before", "from a 1", "from a 2", "from b", "after"]
    );
}

#[test]
fn kv_moves_to_the_child_and_back() {
    let mut host = OsHost::new();
    host.kv_put("x", 1);
    let mut child = host.par_fork(&[(ResourceId::Kv, 1)]).unwrap();
    assert_eq!(child.kv_get("x"), 1);
    child.kv_put("y", 2);
    // A second `Cap<Kv>` aliases the same map: no fork, the engine runs sequentially.
    assert!(host.par_fork(&[(ResourceId::Kv, 2)]).is_none());
    host.par_join(child);
    assert_eq!(host.kv_get("x"), 1);
    assert_eq!(host.kv_lookup("y"), (true, 2));
    // Lent and returned: it can be lent again.
    let again = host.par_fork(&[(ResourceId::Kv, 2)]).unwrap();
    host.par_join(again);
    assert_eq!(host.kv_get("y"), 2);
}

#[test]
fn token_not_handed_over_is_unknown_in_child_and_fine_in_parent() {
    let mut host = OsHost::new();
    let (ok, port, _) = host.net_listen(1, b"127.0.0.1", 0, 2);
    assert!(ok);
    assert_eq!(host.net_connect(1, b"127.0.0.1", port, 3), (true, 0));
    assert_eq!(host.net_accept(2, 4), (true, 0));

    let mut child = host.par_fork(&[(ResourceId::Conn, 4)]).unwrap();
    assert_eq!(child.conn_write(3, b"nope"), (false, EBADF));
    assert_eq!(child.conn_read(3, 8).2, EBADF);
    assert_eq!(child.net_accept(2, 5), (false, EBADF));
    assert_eq!(child.conn_write(4, b"hi"), (true, 2));
    host.par_join(child);

    let (ok, got, _) = host.conn_read(3, 8);
    assert!(ok);
    assert_eq!(got, b"hi");
    for (r, t) in [
        (ResourceId::Conn, 3),
        (ResourceId::Conn, 4),
        (ResourceId::Listener, 2),
    ] {
        assert_eq!(host.cap_close(r, t), (true, 0));
    }
}

#[test]
fn keys_minted_in_a_child_are_the_parents_after_join() {
    let mut host = OsHost::new();
    let mut child = host.par_fork(&[(ResourceId::KeyRng, 1)]).unwrap();
    let (ok, pk, _) = child.crypto_keygen_ed25519(1, 7);
    assert!(ok);
    host.par_join(child);
    let (ok, sig, _) = host.crypto_sign_ed25519(7, b"m");
    assert!(ok);
    assert!(host.crypto_verify_ed25519(&pk, b"m", &sig));
    // Handed to a child, the key leaves the parent until the join.
    let mut child = host
        .par_fork(&[(ResourceId::Key(KeyAlg::Ed25519), 7)])
        .unwrap();
    assert_eq!(host.crypto_sign_ed25519(7, b"m").2, EBADF);
    assert!(child.crypto_sign_ed25519(7, b"m").0);
    host.par_join(child);
    assert_eq!(
        host.cap_close(ResourceId::Key(KeyAlg::Ed25519), 7),
        (true, 0)
    );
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

#[test]
fn tls_session_travels_with_its_conn() {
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

    // The session goes to one branch, the (busy) Conn cap to another.
    let mut t = host.par_fork(&[(ResourceId::Tls, tls)]).unwrap();
    let mut c = host.par_fork(&[(ResourceId::Conn, conn)]).unwrap();
    // Busy everywhere: in the conn's branch, in the session's branch, and in the parent.
    assert_eq!(c.conn_write(conn, b"x"), (false, EBUSY));
    assert_eq!(c.conn_read(conn, 8).2, EBUSY);
    assert_eq!(c.cap_close(ResourceId::Conn, conn), (false, EBUSY));
    assert_eq!(c.tls_write(tls, b"x"), (false, EBADF));
    assert_eq!(t.conn_write(conn, b"x"), (false, EBUSY));
    assert_eq!(host.conn_write(conn, b"x"), (false, EBUSY));
    assert_eq!(host.tls_write(tls, b"x"), (false, EBADF));

    let t = thread::spawn(move || {
        assert_eq!(t.tls_write(tls, b"ping"), (true, 4));
        let (ok, got, _) = t.tls_read(tls, 64);
        assert!(ok);
        assert_eq!(got, b"pong");
        assert_eq!(t.cap_close(ResourceId::Tls, tls), (true, 0));
        t
    })
    .join()
    .unwrap();
    host.par_join(t);
    host.par_join(c);

    // The session closed in its branch; the stream came back, so the Conn is free again.
    assert_eq!(host.cap_close(ResourceId::Conn, conn), (true, 0));
    assert_eq!(server.join().unwrap(), b"ping");
}

#[test]
fn live_tls_session_and_conn_return_together() {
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
    assert_eq!(
        host.net_connect(1, b"127.0.0.1", i64::from(port), 2),
        (true, 0)
    );
    assert_eq!(host.tls_connect(2, b"localhost", 3), (true, 0));
    // Both caps to one branch, which only writes; the session comes back still open.
    let mut child = host
        .par_fork(&[(ResourceId::Conn, 2), (ResourceId::Tls, 3)])
        .unwrap();
    assert_eq!(child.tls_write(3, b"ping"), (true, 4));
    assert_eq!(child.cap_close(ResourceId::Conn, 2), (false, EBUSY));
    host.par_join(child);
    assert_eq!(host.conn_write(2, b"x"), (false, EBUSY));
    let (ok, got, _) = host.tls_read(3, 64);
    assert!(ok);
    assert_eq!(got, b"pong");
    assert_eq!(host.cap_close(ResourceId::Tls, 3), (true, 0));
    assert_eq!(host.cap_close(ResourceId::Conn, 2), (true, 0));
    assert_eq!(server.join().unwrap(), b"ping");
}
