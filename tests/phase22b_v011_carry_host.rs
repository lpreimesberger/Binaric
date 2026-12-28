//! v0.11 caps over channels and timers on the real host: `OsHost` moves a cap's state
//! (`Conn`, `Listener`, `File`, `Child`, `Bytes`-channel ends) through a carrying channel's
//! shared queue, between hosts and threads; `EBADF`, `EBUSY` (a TLS-busy `Conn`),
//! `ENOBUFS` with caps counted as messages, `EPIPE`, a failure always leaving the cap with
//! the sender; dropped queues reclaiming what they hold (sockets close, a `Child` is killed
//! and reaped, a queued `Tx` counts as closed); a queued `Tx` as a live sender that ends in
//! `EDEADLK`; `chan_send_after` timers (real time, a pending timer a live sender and runnable
//! for the deadlock rule, dropped at the end of the run). Then, through interp and BIRC: the
//! `phase22c` programs on real sockets, children and clocks, a worker pool of spawned tasks
//! taking accepted connections from `tx:conn` channels (with handlers that provably
//! overlap), a request carrying its reply `Tx` served by a task, a fan-in timeout with a
//! silent live sender, and a pending timer not holding up the end of the run.

use binaric::bytecode::{compile_to_bytecode, vm_exec, BytecodeImage};
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::interp::{
    exec_with_resolver, HostArg, HostEnv, HostResult, InterpError, SubgraphResolver,
};
use binaric::ir::{Carry, ResourceId, SubgraphHash, FS_O_CREATE, FS_O_WRITE};
use binaric::os_host::OsHost;
use binaric::sexpr::parse_program;
use binaric_crypto_rt::tls::{TlsConfig, TlsSession};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const EBADF: i64 = 9;
const EBUSY: i64 = 16;
const EINVAL: i64 = 22;
const EPIPE: i64 = 32;
const EDEADLK: i64 = 35;
const ENOBUFS: i64 = 105;

const NET: u64 = 1;
const SCHED: u64 = 2;
const MONO: u64 = 3;
const PROC: u64 = 4;

/// Runs `f` on a thread and fails (instead of hanging the suite) if it takes too long.
fn within<T: Send + 'static>(secs: u64, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_secs(secs))
        .expect("scenario hung (or panicked)")
}

fn ms(n: u64) {
    thread::sleep(Duration::from_millis(n));
}

/// Listener `l`, a client conn `client` dialled to it and the accepted `server` conn, all on
/// `h`, over loopback.
fn loopback(h: &mut OsHost, l: u64, client: u64, server: u64) {
    let (ok, port, err) = h.net_listen(NET, b"127.0.0.1", 0, l);
    assert!(ok, "listen errno {err}");
    assert_eq!(h.net_connect(NET, b"127.0.0.1", port, client), (true, 0));
    assert_eq!(h.net_accept(l, server), (true, 0));
}

/// `true` (and a note) if `bin` is missing on this machine.
fn missing(bin: &str) -> bool {
    if Path::new(bin).exists() {
        return false;
    }
    eprintln!("skipping: {bin} not present");
    true
}

/// A zombie still has a `/proc` entry, so a gone pid was reaped, not just killed.
fn reaped(pid: u32) -> bool {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(2) {
        if !Path::new(&format!("/proc/{pid}")).exists() {
            return true;
        }
        ms(10);
    }
    false
}

fn alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

/// A host that may run `/bin/sleep`, with one sleeping child under `tok`; returns its pid.
fn sleeper(tok: u64) -> Option<(OsHost, u32)> {
    if missing("/bin/sleep") {
        return None;
    }
    let mut h = OsHost::new()
        .with_exec_allow([PathBuf::from("/bin/sleep")])
        .unwrap();
    h.proc_spawn(PROC, tok, b"/bin/sleep", b"30\0", b"")
        .unwrap();
    let pid = h.child_pids()[0];
    Some((h, pid))
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "binaric_p22b_{label}_{}_{:?}",
            std::process::id(),
            thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ---- moving state, host level ----------------------------------------------------------

/// `pending_timers` once the timer thread is done with a timer that just fired: it closes the `Tx`,
/// which wakes the receiver, a moment before it stops counting the timer.
fn settled_timers(h: &OsHost) -> usize {
    let deadline = Instant::now() + Duration::from_secs(2);
    while h.pending_timers() != 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    h.pending_timers()
}

#[test]
fn a_conn_moves_to_a_receiver_on_another_thread() {
    within(20, || {
        let mut h = OsHost::new();
        loopback(&mut h, 10, 11, 12);
        h.chan_new_carry(Carry::Conn, SCHED, 20, 21).unwrap();
        h.chan_send_carry(Carry::Conn, 20, b"job", 12).unwrap();
        // Gone from the sender as soon as it is queued.
        assert_eq!(h.conn_write(12, b"x"), (false, EBADF));
        let mut child = h.par_fork(&[(ResourceId::RxOf(Carry::Conn), 21)]).unwrap();
        let t = thread::spawn(move || {
            let got = child.chan_recv_carry(Carry::Conn, 21, 30).unwrap();
            let w = child.conn_write(30, b"pong");
            child.sched_done();
            (child, got, w)
        });
        h.sched_wait(1);
        let (child, got, w) = t.join().unwrap();
        h.par_join(child);
        assert_eq!(got, b"job");
        assert_eq!(w, (true, 4));
        let (ok, data, _) = h.conn_read(11, 16);
        assert!(ok);
        assert_eq!(data, b"pong");
        // The joined-back host holds it under the receiver's token only.
        assert_eq!(h.conn_write(12, b"x"), (false, EBADF));
        assert_eq!(h.conn_write(30, b"!"), (true, 1));
        assert_eq!(h.sched_deadlocks(), 0);
    });
}

#[test]
fn a_listener_a_file_and_bytes_channel_ends_move() {
    let dir = TempDir::new("move");
    let mut h = OsHost::with_fs_root(&dir.0);
    h.on_root_cap_minted(ResourceId::FsRoot, 5);

    // Listener: the moved socket still accepts.
    let (ok, port, _) = h.net_listen(NET, b"127.0.0.1", 0, 10);
    assert!(ok);
    h.chan_new_carry(Carry::Listener, SCHED, 20, 21).unwrap();
    h.chan_send_carry(Carry::Listener, 20, b"l", 10).unwrap();
    assert_eq!(h.net_accept(10, 99), (false, EBADF));
    assert_eq!(h.chan_recv_carry(Carry::Listener, 21, 11).unwrap(), b"l");
    assert_eq!(h.net_connect(NET, b"127.0.0.1", port, 12), (true, 0));
    assert_eq!(h.net_accept(11, 13), (true, 0));

    // File: writes go through the received token.
    assert_eq!(
        h.fs_open(5, b"f.txt", FS_O_WRITE | FS_O_CREATE, 30),
        (true, 0)
    );
    h.chan_new_carry(Carry::File, SCHED, 22, 23).unwrap();
    h.chan_send_carry(Carry::File, 22, b"", 30).unwrap();
    assert!(!h.fs_write(30, b"no").0);
    h.chan_recv_carry(Carry::File, 23, 31).unwrap();
    assert_eq!(h.fs_write(31, b"data"), (true, 4));
    assert_eq!(std::fs::read(dir.0.join("f.txt")).unwrap(), b"data");

    // A Bytes Rx with a message still queued on its own channel, and a Bytes Tx.
    h.chan_new(SCHED, 40, 41).unwrap();
    h.chan_send(40, b"queued").unwrap();
    h.chan_new_carry(Carry::Rx, SCHED, 24, 25).unwrap();
    h.chan_send_carry(Carry::Rx, 24, b"", 41).unwrap();
    assert_eq!(h.chan_recv(41), Err(EBADF));
    h.chan_recv_carry(Carry::Rx, 25, 42).unwrap();
    assert_eq!(h.chan_recv(42).unwrap(), b"queued");
    h.chan_new_carry(Carry::Tx, SCHED, 26, 27).unwrap();
    h.chan_send_carry(Carry::Tx, 26, b"", 40).unwrap();
    assert_eq!(h.chan_send(40, b"x"), Err(EBADF));
    h.chan_recv_carry(Carry::Tx, 27, 43).unwrap();
    h.chan_send(43, b"via 43").unwrap();
    assert_eq!(h.chan_recv(42).unwrap(), b"via 43");
    h.tx_close(43).unwrap();
    assert_eq!(h.chan_recv(42), Err(EPIPE));
}

#[test]
fn a_child_moves_and_is_waited_by_the_receiver() {
    if missing("/bin/sh") {
        return;
    }
    within(20, || {
        let mut h = OsHost::new()
            .with_exec_allow([PathBuf::from("/bin/sh")])
            .unwrap();
        h.proc_spawn(
            PROC,
            10,
            b"/bin/sh",
            b"-c\0read x; echo got $x; exit 3\0",
            b"",
        )
        .unwrap();
        let pid = h.child_pids()[0];
        h.chan_new_carry(Carry::Child, SCHED, 20, 21).unwrap();
        h.chan_send_carry(Carry::Child, 20, b"c", 10).unwrap();
        assert!(h.child_pids().is_empty());
        assert_eq!(h.child_write(10, b"x"), Err(EBADF));
        let mut child = h.par_fork(&[(ResourceId::RxOf(Carry::Child), 21)]).unwrap();
        let t = thread::spawn(move || {
            child.chan_recv_carry(Carry::Child, 21, 30).unwrap();
            child.child_write(30, b"hi\n").unwrap();
            let mut out = Vec::new();
            while !out.ends_with(b"\n") {
                let got = child.child_read(30, 64).unwrap();
                assert!(!got.is_empty(), "eof before the line");
                out.extend(got);
            }
            let st = child.child_wait(30);
            child.sched_done();
            (child, out, st)
        });
        h.sched_wait(1);
        let (child, out, st) = t.join().unwrap();
        h.par_join(child);
        assert_eq!(out, b"got hi\n");
        assert_eq!(st, Ok(3));
        assert!(reaped(pid));
    });
}

// ---- errors leave the cap with the sender ----------------------------------------------

#[test]
fn unknown_and_wrong_kind_tokens_are_ebadf() {
    let mut h = OsHost::new();
    loopback(&mut h, 10, 11, 12);
    h.chan_new_carry(Carry::Conn, SCHED, 20, 21).unwrap();
    h.chan_new_carry(Carry::Listener, SCHED, 22, 23).unwrap();
    h.chan_new_carry(Carry::Tx, SCHED, 24, 25).unwrap();
    h.chan_new(SCHED, 26, 27).unwrap();

    // A cap this host does not hold, or of another family than the channel carries.
    assert_eq!(h.chan_send_carry(Carry::Conn, 20, b"", 999), Err(EBADF));
    assert_eq!(h.chan_send_carry(Carry::Listener, 22, b"", 12), Err(EBADF));
    assert_eq!(h.chan_send_carry(Carry::Conn, 20, b"", 10), Err(EBADF));
    // A carrying end is not a Bytes Tx, so it cannot ride on a `tx` channel.
    assert_eq!(h.chan_send_carry(Carry::Tx, 24, b"", 20), Err(EBADF));
    // Ends used with another kind's contracts.
    assert_eq!(h.chan_send_carry(Carry::Listener, 20, b"", 10), Err(EBADF));
    assert_eq!(h.chan_send_carry(Carry::Conn, 26, b"", 12), Err(EBADF));
    assert_eq!(h.chan_recv_carry(Carry::Conn, 23, 50), Err(EBADF));
    assert_eq!(h.chan_recv_carry(Carry::Conn, 27, 50), Err(EBADF));
    assert_eq!(h.tx_dup_carry(Carry::Listener, 20, 50), Err(EBADF));
    assert_eq!(h.tx_close_carry(Carry::Conn, 26), Err(EBADF));
    assert_eq!(h.rx_close_carry(Carry::Conn, 23), Err(EBADF));
    assert_eq!(h.chan_send(20, b"x"), Err(EBADF));
    assert_eq!(h.chan_recv(21), Err(EBADF));
    assert_eq!(h.tx_dup(20, 50), Err(EBADF));
    assert_eq!(h.tx_close(20), Err(EBADF));
    assert_eq!(h.rx_close(21), Err(EBADF));
    assert_eq!(h.chan_send_after(MONO, 5, b"", 20), Err(EBADF));
    assert_eq!(h.chan_send_after(MONO, 5, b"", 999), Err(EBADF));

    // Nothing moved or closed: every end and cap still works.
    h.chan_send_carry(Carry::Conn, 20, b"ok", 12).unwrap();
    h.chan_send_carry(Carry::Listener, 22, b"ok", 10).unwrap();
    h.chan_send_carry(Carry::Tx, 24, b"ok", 26).unwrap();
    assert_eq!(h.chan_recv_carry(Carry::Conn, 21, 30).unwrap(), b"ok");
    assert_eq!(h.chan_recv_carry(Carry::Listener, 23, 31).unwrap(), b"ok");
    assert_eq!(h.chan_recv_carry(Carry::Tx, 25, 32).unwrap(), b"ok");
    assert_eq!(h.conn_write(30, b"z"), (true, 1));
    h.chan_send(32, b"m").unwrap();
    assert_eq!(h.chan_recv(27).unwrap(), b"m");
}

#[test]
fn full_and_closed_channels_leave_the_cap_with_the_sender() {
    let mut h = OsHost::new();
    h.chan_max_msgs = 2;
    h.chan_max_bytes = 8;
    for l in 10..13 {
        assert!(h.net_listen(NET, b"127.0.0.1", 0, l).0);
    }
    h.chan_new_carry(Carry::Listener, SCHED, 20, 21).unwrap();
    h.chan_send_carry(Carry::Listener, 20, b"", 10).unwrap();
    // Bytes count too.
    assert_eq!(
        h.chan_send_carry(Carry::Listener, 20, b"123456789", 11),
        Err(ENOBUFS)
    );
    h.chan_send_carry(Carry::Listener, 20, b"", 11).unwrap();
    // A queued cap is one message: the third is refused even with no bytes.
    assert_eq!(
        h.chan_send_carry(Carry::Listener, 20, b"", 12),
        Err(ENOBUFS)
    );
    h.chan_recv_carry(Carry::Listener, 21, 30).unwrap();
    // Still here under the same token: it goes once there is room.
    h.chan_send_carry(Carry::Listener, 20, b"", 12).unwrap();
    // ... and is gone now (once there is room to try again).
    h.chan_recv_carry(Carry::Listener, 21, 31).unwrap();
    assert_eq!(h.chan_send_carry(Carry::Listener, 20, b"", 12), Err(EBADF));

    // After rx_close: EPIPE, and the cap stays.
    assert!(h.net_listen(NET, b"127.0.0.1", 0, 13).0);
    h.rx_close_carry(Carry::Listener, 21).unwrap();
    assert_eq!(h.chan_send_carry(Carry::Listener, 20, b"", 13), Err(EPIPE));
    h.chan_new_carry(Carry::Listener, SCHED, 22, 23).unwrap();
    h.chan_send_carry(Carry::Listener, 22, b"", 13).unwrap();
    assert_eq!(h.chan_recv_carry(Carry::Listener, 23, 32).unwrap(), b"");
}

/// The certificate authority and a `localhost` leaf, as in `phase18b`.
fn pki() -> (String, String, String) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    (ca.pem(), leaf.pem(), leaf_key.serialize_pem())
}

#[test]
fn a_conn_under_a_live_tls_session_is_ebusy() {
    within(30, || {
        let (ca, cert, key) = pki();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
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
        let mut h = OsHost::new().with_tls_ca_pem_bytes(ca.as_bytes()).unwrap();
        let (conn, tls) = (10u64, 11u64);
        assert_eq!(
            h.net_connect(NET, b"127.0.0.1", i64::from(port), conn),
            (true, 0)
        );
        assert_eq!(h.tls_connect(conn, b"localhost", tls), (true, 0));
        h.chan_new_carry(Carry::Conn, SCHED, 20, 21).unwrap();
        assert_eq!(h.chan_send_carry(Carry::Conn, 20, b"", conn), Err(EBUSY));
        // The session lent to a `par` child: the parent's placeholder is busy too.
        let child = h.par_fork(&[(ResourceId::Tls, tls)]).unwrap();
        assert_eq!(h.chan_send_carry(Carry::Conn, 20, b"", conn), Err(EBUSY));
        h.par_join(child);
        // The Conn never left: the session still works on it.
        assert_eq!(h.tls_write(tls, b"ping"), (true, 4));
        let (ok, got, _) = h.tls_read(tls, 64);
        assert!(ok);
        assert_eq!(got, b"pong");
        assert_eq!(h.cap_close(ResourceId::Tls, tls), (true, 0));
        // Once the session is closed the Conn is free to travel.
        h.chan_send_carry(Carry::Conn, 20, b"", conn).unwrap();
        h.chan_recv_carry(Carry::Conn, 21, 30).unwrap();
        assert_eq!(h.cap_close(ResourceId::Conn, 30), (true, 0));
        assert_eq!(server.join().unwrap(), b"ping");
    });
}

// ---- dropped queues ----------------------------------------------------------------------

#[test]
fn a_queued_child_is_killed_and_reaped_when_its_queue_drops() {
    // rx_close.
    let Some((mut h, pid)) = sleeper(10) else {
        return;
    };
    h.chan_new_carry(Carry::Child, SCHED, 20, 21).unwrap();
    h.chan_send_carry(Carry::Child, 20, b"", 10).unwrap();
    assert!(alive(pid), "queued, not killed");
    h.rx_close_carry(Carry::Child, 21).unwrap();
    assert!(reaped(pid), "rx_close reaps the queued child");

    // A reclaimed Rx (a task returned it).
    let Some((mut h, pid)) = sleeper(10) else {
        return;
    };
    h.chan_new_carry(Carry::Child, SCHED, 20, 21).unwrap();
    h.chan_send_carry(Carry::Child, 20, b"", 10).unwrap();
    h.reclaim(&[(ResourceId::RxOf(Carry::Child), 21)]);
    assert!(reaped(pid), "reclaim reaps the queued child");

    // The host dropped with the queue still open, the Rx held by a joined-back child.
    let Some((mut h, pid)) = sleeper(10) else {
        return;
    };
    h.chan_new_carry(Carry::Child, SCHED, 20, 21).unwrap();
    h.chan_send_carry(Carry::Child, 20, b"", 10).unwrap();
    let c = h.par_fork(&[(ResourceId::RxOf(Carry::Child), 21)]).unwrap();
    h.par_join(c);
    drop(h);
    assert!(reaped(pid), "dropping the host reaps the queued child");
}

#[test]
fn a_queued_conn_closes_when_its_queue_drops() {
    let mut h = OsHost::new();
    loopback(&mut h, 10, 11, 12);
    h.chan_new_carry(Carry::Conn, SCHED, 20, 21).unwrap();
    h.chan_send_carry(Carry::Conn, 20, b"", 12).unwrap();
    h.rx_close_carry(Carry::Conn, 21).unwrap();
    // The client sees end of file: the server side was closed with the queue.
    assert_eq!(h.conn_read(11, 16), (true, Vec::new(), 0));
    // Sends after the drop are EPIPE, and the cap stays.
    assert_eq!(h.chan_send_carry(Carry::Conn, 20, b"", 11), Err(EPIPE));
    assert!(h.conn_write(11, b"x").0);
    assert_eq!(h.tx_close_carry(Carry::Conn, 20), Ok(()));
}

#[test]
fn a_queued_tx_is_a_live_sender_until_its_queue_drops() {
    within(20, || {
        let mut h = OsHost::new();
        h.chan_new(SCHED, 10, 11).unwrap();
        h.chan_new_carry(Carry::Tx, SCHED, 20, 21).unwrap();
        h.chan_send_carry(Carry::Tx, 20, b"", 10).unwrap();
        // Single thread, the only Tx sitting in a queue nobody reads: EDEADLK, not EPIPE.
        assert_eq!(h.chan_recv(11), Err(EDEADLK));
        // The same with the receiver on another thread and the parent at a join.
        let mut c = h.par_fork(&[(ResourceId::Rx, 11)]).unwrap();
        let t = thread::spawn(move || {
            let r = c.chan_recv(11);
            c.sched_done();
            (c, r)
        });
        ms(30);
        h.sched_wait(1);
        let (c, r) = t.join().unwrap();
        h.par_join(c);
        assert_eq!(r, Err(EDEADLK));
        // Dropping the queue closes the queued Tx: now end of stream.
        h.rx_close_carry(Carry::Tx, 21).unwrap();
        assert_eq!(h.chan_recv(11), Err(EPIPE));
        assert_eq!(h.sched_deadlocks(), 2);
    });
}

#[test]
fn a_blocked_receiver_wakes_with_epipe_when_the_queue_holding_its_tx_drops() {
    within(20, || {
        let mut h = OsHost::new();
        h.chan_new(SCHED, 10, 11).unwrap();
        h.chan_new_carry(Carry::Tx, SCHED, 20, 21).unwrap();
        h.chan_send_carry(Carry::Tx, 20, b"", 10).unwrap();
        let mut c = h.par_fork(&[(ResourceId::Rx, 11)]).unwrap();
        let t = thread::spawn(move || {
            let r = c.chan_recv(11);
            c.sched_done();
            (c, r)
        });
        ms(50);
        h.rx_close_carry(Carry::Tx, 21).unwrap();
        h.sched_wait(1);
        let (c, r) = t.join().unwrap();
        h.par_join(c);
        assert_eq!(r, Err(EPIPE));
        assert_eq!(h.sched_deadlocks(), 0);
    });
}

#[test]
fn carrying_ends_fork_join_and_reclaim() {
    within(20, || {
        let mut h = OsHost::new();
        loopback(&mut h, 10, 11, 12);
        h.chan_new_carry(Carry::Conn, SCHED, 20, 21).unwrap();
        let mut c = h.par_fork(&[(ResourceId::TxOf(Carry::Conn), 20)]).unwrap();
        assert_eq!(h.tx_dup_carry(Carry::Conn, 20, 22), Err(EBADF));
        let t = thread::spawn(move || {
            c.tx_dup_carry(Carry::Conn, 20, 22).unwrap();
            c.sched_done();
            c
        });
        h.sched_wait(1);
        h.par_join(t.join().unwrap());
        // Both ends came back; reclaiming one leaves the stream open, both ends it.
        h.chan_send_carry(Carry::Conn, 22, b"", 12).unwrap();
        h.reclaim(&[(ResourceId::TxOf(Carry::Conn), 20)]);
        h.chan_recv_carry(Carry::Conn, 21, 30).unwrap();
        h.reclaim(&[(ResourceId::TxOf(Carry::Conn), 22)]);
        assert_eq!(h.chan_recv_carry(Carry::Conn, 21, 31), Err(EPIPE));
        // A reclaimed Rx drops what is queued: the conn closes.
        h.chan_new_carry(Carry::Conn, SCHED, 23, 24).unwrap();
        h.chan_send_carry(Carry::Conn, 23, b"", 30).unwrap();
        h.reclaim(&[(ResourceId::RxOf(Carry::Conn), 24)]);
        assert_eq!(h.conn_read(11, 16), (true, Vec::new(), 0));
        assert_eq!(h.chan_send_carry(Carry::Conn, 23, b"", 11), Err(EPIPE));
    });
}

// ---- timers, host level ---------------------------------------------------------------------

#[test]
fn timer_einval_and_zero_delay() {
    let mut h = OsHost::new();
    h.chan_new(SCHED, 10, 11).unwrap();
    assert_eq!(h.chan_send_after(MONO, -1, b"x", 10), Err(EINVAL));
    // The Tx stayed.
    h.chan_send(10, b"still").unwrap();
    assert_eq!(h.chan_recv(11).unwrap(), b"still");
    assert_eq!(settled_timers(&h), 0);
    // Zero: sent and closed at once.
    h.chan_send_after(MONO, 0, b"now", 10).unwrap();
    assert_eq!(settled_timers(&h), 0);
    assert_eq!(h.chan_recv(11).unwrap(), b"now");
    assert_eq!(h.chan_recv(11), Err(EPIPE));
}

#[test]
fn a_single_thread_receive_sleeps_until_the_timer_fires() {
    within(20, || {
        let mut h = OsHost::new();
        h.chan_new(SCHED, 10, 11).unwrap();
        let t0 = Instant::now();
        h.chan_send_after(MONO, 150, b"tick", 10).unwrap();
        assert_eq!(h.pending_timers(), 1);
        // No other thread, a live Tx held only by the timer: it waits instead of EDEADLK.
        assert_eq!(h.chan_recv(11).unwrap(), b"tick");
        let took = t0.elapsed();
        assert!(took >= Duration::from_millis(150), "{took:?}");
        assert!(took < Duration::from_secs(5), "{took:?}");
        // The fired timer closed its Tx.
        assert_eq!(h.chan_recv(11), Err(EPIPE));
        assert_eq!(settled_timers(&h), 0);
        assert_eq!(h.sched_deadlocks(), 0);
    });
}

#[test]
fn timers_fire_in_due_order() {
    within(20, || {
        let mut h = OsHost::new();
        h.chan_new(SCHED, 10, 11).unwrap();
        h.tx_dup(10, 12).unwrap();
        h.tx_dup(10, 13).unwrap();
        h.chan_send_after(MONO, 120, b"b", 12).unwrap();
        h.chan_send_after(MONO, 40, b"a", 13).unwrap();
        h.chan_send_after(MONO, 200, b"c", 10).unwrap();
        assert_eq!(h.pending_timers(), 3);
        let got: Vec<Vec<u8>> = (0..3).map(|_| h.chan_recv(11).unwrap()).collect();
        assert_eq!(got, [b"a", b"b", b"c"]);
        assert_eq!(h.chan_recv(11), Err(EPIPE));
    });
}

#[test]
fn a_pending_timer_is_runnable_for_the_deadlock_rule() {
    within(20, || {
        let mut h = OsHost::new();
        h.chan_new(SCHED, 10, 11).unwrap();
        h.chan_send_after(MONO, 150, b"t", 10).unwrap();
        let mut c = h.par_fork(&[(ResourceId::Rx, 11)]).unwrap();
        let t = thread::spawn(move || {
            let a = c.chan_recv(11);
            let b = c.chan_recv(11);
            c.sched_done();
            (c, a, b)
        });
        // The parent waits at the join and the child is blocked: no thread is runnable, but
        // the clock will send.
        h.sched_wait(1);
        let (c, a, b) = t.join().unwrap();
        h.par_join(c);
        assert_eq!(a, Ok(b"t".to_vec()));
        assert_eq!(b, Err(EPIPE));
        assert_eq!(h.sched_deadlocks(), 0);
    });
}

#[test]
fn after_the_last_timer_fires_a_stuck_receiver_deadlocks() {
    within(20, || {
        let mut h = OsHost::new();
        // The receiver waits on A; the only timer fires on B.
        h.chan_new(SCHED, 10, 11).unwrap();
        h.chan_new(SCHED, 12, 13).unwrap();
        let t0 = Instant::now();
        h.chan_send_after(MONO, 100, b"b", 12).unwrap();
        assert_eq!(h.chan_recv(11), Err(EDEADLK));
        assert!(t0.elapsed() >= Duration::from_millis(100));
        assert_eq!(h.chan_recv(13).unwrap(), b"b");
    });
}

#[test]
fn a_fan_in_timeout_beats_a_silent_live_sender() {
    within(20, || {
        let mut h = OsHost::new();
        h.chan_new(SCHED, 10, 11).unwrap();
        h.tx_dup(10, 12).unwrap();
        let t0 = Instant::now();
        h.chan_send_after(MONO, 100, b"timeout", 12).unwrap();
        let mut c = h.par_fork(&[(ResourceId::Tx, 10)]).unwrap();
        let t = thread::spawn(move || {
            ms(1500);
            c.chan_send(10, b"late").unwrap();
            c.tx_close(10).unwrap();
            c.sched_done();
            c
        });
        assert_eq!(h.chan_recv(11).unwrap(), b"timeout");
        let took = t0.elapsed();
        assert!(took >= Duration::from_millis(100), "{took:?}");
        assert!(took < Duration::from_millis(1400), "{took:?}");
        assert_eq!(h.chan_recv(11).unwrap(), b"late");
        assert_eq!(h.chan_recv(11), Err(EPIPE));
        h.par_join(t.join().unwrap());
    });
}

#[test]
fn timers_pending_at_the_end_of_the_run_are_dropped() {
    within(20, || {
        let mut h = OsHost::new();
        h.chan_new(SCHED, 10, 11).unwrap();
        h.chan_send_after(MONO, 60_000, b"never", 10).unwrap();
        assert_eq!(h.pending_timers(), 1);
        // The root's graph code finished and no task is left.
        h.sched_done();
        assert_eq!(settled_timers(&h), 0);
        // Its Tx was closed with it: end of stream, at once.
        assert_eq!(h.chan_recv(11), Err(EPIPE));

        // A task still waiting on a timer keeps it, and the run, alive.
        let mut h = OsHost::new();
        h.chan_new(SCHED, 10, 11).unwrap();
        h.chan_send_after(MONO, 150, b"t", 10).unwrap();
        h.spawn_allowed().unwrap();
        let mut task = h.par_fork(&[(ResourceId::Rx, 11)]).unwrap();
        let t = thread::spawn(move || {
            let r = task.chan_recv(11);
            task.sched_done();
            (task, r)
        });
        ms(30);
        h.sched_done();
        let (task, r) = t.join().unwrap();
        assert_eq!(r, Ok(b"t".to_vec()));
        h.par_join(task);
        assert_eq!(settled_timers(&h), 0);

        // Dropping a host with timers pending does not wait for them.
        let mut h = OsHost::new();
        h.chan_new(SCHED, 10, 11).unwrap();
        h.chan_send_after(MONO, 60_000, b"never", 10).unwrap();
        let t0 = Instant::now();
        drop(h);
        assert!(t0.elapsed() < Duration::from_secs(1));
    });
}

// ---- rx_dup: shared receive queues (v0.12) ------------------------------------------------

/// `rx_dup` mints a second receiver on one queue: both ends pull from the same FIFO, and
/// end of stream is shared. Single thread, so which receiver gets which message is
/// deterministic.
#[test]
fn rx_dup_second_receiver_shares_the_fifo_queue() {
    let mut h = OsHost::new();
    h.chan_new(SCHED, 10, 11).unwrap();
    h.rx_dup(11, 12).unwrap();
    h.chan_send(10, b"a").unwrap();
    h.chan_send(10, b"b").unwrap();
    h.chan_send(10, b"c").unwrap();
    h.tx_close(10).unwrap();
    // One queue, two receivers: each recv pops the next message in send order.
    assert_eq!(h.chan_recv(11).unwrap(), b"a");
    assert_eq!(h.chan_recv(12).unwrap(), b"b");
    assert_eq!(h.chan_recv(11).unwrap(), b"c");
    // End of stream is shared: both ends observe it.
    assert_eq!(h.chan_recv(12), Err(EPIPE));
    assert_eq!(h.chan_recv(11), Err(EPIPE));
    // `rx_dup`/`rx_close` on a token that is not an `Rx` end is EBADF.
    assert_eq!(h.rx_dup(10, 99), Err(EBADF));
    assert_eq!(h.rx_dup(99, 13), Err(EBADF));
    assert_eq!(h.rx_close(99), Err(EBADF));
}

/// A single message wakes exactly one of several asleep receivers; closing the `Tx` then
/// wakes the rest, each with `EPIPE`.
#[test]
fn rx_dup_one_message_wakes_one_receiver() {
    within(20, || {
        let mut h = OsHost::new();
        h.chan_new(SCHED, 10, 11).unwrap();
        h.rx_dup(11, 12).unwrap();
        let mut a = h.par_fork(&[(ResourceId::Rx, 11)]).unwrap();
        let mut b = h.par_fork(&[(ResourceId::Rx, 12)]).unwrap();
        let ta = thread::spawn(move || {
            let r = a.chan_recv(11);
            a.sched_done();
            (a, r)
        });
        let tb = thread::spawn(move || {
            let r = b.chan_recv(12);
            b.sched_done();
            (b, r)
        });
        ms(50);
        h.chan_send(10, b"one").unwrap();
        ms(50);
        h.tx_close(10).unwrap();
        let (a, ra) = ta.join().unwrap();
        let (b, rb) = tb.join().unwrap();
        h.par_join(a);
        h.par_join(b);
        let mut got = [ra, rb];
        got.sort();
        assert_eq!(got, [Ok(b"one".to_vec()), Err(EPIPE)]);
        assert_eq!(h.sched_deadlocks(), 0);
    });
}

/// End of stream wakes every receiver blocked on the queue, not just one.
#[test]
fn rx_dup_end_of_stream_wakes_every_receiver() {
    within(20, || {
        let mut h = OsHost::new();
        h.chan_new(SCHED, 10, 11).unwrap();
        h.rx_dup(11, 12).unwrap();
        let mut a = h.par_fork(&[(ResourceId::Rx, 11)]).unwrap();
        let mut b = h.par_fork(&[(ResourceId::Rx, 12)]).unwrap();
        let ta = thread::spawn(move || {
            let r = a.chan_recv(11);
            a.sched_done();
            (a, r)
        });
        let tb = thread::spawn(move || {
            let r = b.chan_recv(12);
            b.sched_done();
            (b, r)
        });
        // Give both a moment to block, then end the stream.
        ms(50);
        h.tx_close(10).unwrap();
        let (a, ra) = ta.join().unwrap();
        let (b, rb) = tb.join().unwrap();
        h.par_join(a);
        h.par_join(b);
        assert_eq!(ra, Err(EPIPE));
        assert_eq!(rb, Err(EPIPE));
        assert_eq!(h.sched_deadlocks(), 0);
    });
}

/// Several receivers blocked on one queue are all released by a single deadlock
/// declaration: each returns `EDEADLK`, but the registry counts one deadlock.
#[test]
fn rx_dup_deadlock_releases_every_receiver_on_the_channel() {
    within(20, || {
        let mut h = OsHost::new();
        h.chan_new(SCHED, 10, 11).unwrap();
        h.rx_dup(11, 12).unwrap();
        // The root keeps the `Tx` but stops being runnable while it joins the receivers.
        let mut a = h.par_fork(&[(ResourceId::Rx, 11)]).unwrap();
        let mut b = h.par_fork(&[(ResourceId::Rx, 12)]).unwrap();
        let ta = thread::spawn(move || {
            let r = a.chan_recv(11);
            a.sched_done();
            (a, r)
        });
        let tb = thread::spawn(move || {
            let r = b.chan_recv(12);
            b.sched_done();
            (b, r)
        });
        ms(50);
        // Nothing runnable, nothing pending, two receivers blocked: one declaration.
        h.sched_wait(2);
        let (a, ra) = ta.join().unwrap();
        let (b, rb) = tb.join().unwrap();
        h.par_join(a);
        h.par_join(b);
        assert_eq!(ra, Err(EDEADLK));
        assert_eq!(rb, Err(EDEADLK));
        assert_eq!(h.sched_deadlocks(), 1);
    });
}

/// `rx_dup_F` mirrors `rx_dup` on a carrying channel: a second receiver on one queue, the
/// wrong carried kind is `EBADF`, and only the last receiver close reclaims the queue.
#[test]
fn rx_dup_carry_two_receivers_one_carrying_queue() {
    let mut h = OsHost::new();
    h.chan_new_carry(Carry::Conn, SCHED, 20, 21).unwrap();
    h.rx_dup_carry(Carry::Conn, 21, 22).unwrap();
    assert_eq!(h.rx_dup_carry(Carry::Listener, 21, 23), Err(EBADF));
    assert_eq!(h.rx_dup_carry(Carry::Conn, 20, 23), Err(EBADF));
    assert_eq!(h.rx_dup_carry(Carry::Conn, 99, 23), Err(EBADF));
    // End of stream is shared by both receivers.
    h.tx_close_carry(Carry::Conn, 20).unwrap();
    assert_eq!(h.chan_recv_carry(Carry::Conn, 21, 30), Err(EPIPE));
    assert_eq!(h.chan_recv_carry(Carry::Conn, 22, 31), Err(EPIPE));
    // Both receivers are still open until the last closes.
    h.rx_close_carry(Carry::Conn, 21).unwrap();
    h.rx_close_carry(Carry::Conn, 22).unwrap();
    assert_eq!(h.rx_close_carry(Carry::Conn, 22), Err(EBADF));
}

// ---- through the engines ------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum Engine {
    Interp,
    Birc,
}

const ENGINES: [Engine; 2] = [Engine::Interp, Engine::Birc];

/// The subgraphs a run may spawn, by hash.
#[derive(Default, Clone)]
struct Lib(HashMap<SubgraphHash, CommittedProgram>);

impl Lib {
    fn add(&mut self, src: &str) -> String {
        let p = commit(src);
        let hex = SubgraphHash(p.hash).to_hex();
        self.0.insert(SubgraphHash(p.hash), p);
        hex
    }
}

impl SubgraphResolver for Lib {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
        self.0
            .get(&hash)
            .cloned()
            .ok_or_else(|| InterpError::RuntimeError(format!("unresolved #{}", hash.to_hex())))
    }
}

fn commit(src: &str) -> CommittedProgram {
    canonicalize_and_hash(&parse_program(src).unwrap_or_else(|e| panic!("{e}\n{src}")))
        .unwrap_or_else(|e| panic!("{e:?}\n{src}"))
}

fn run(
    prog: &CommittedProgram,
    engine: Engine,
    args: Vec<HostArg>,
    host: &mut OsHost,
    lib: &Lib,
) -> Vec<HostResult> {
    match engine {
        Engine::Interp => exec_with_resolver(prog, args, host, lib, 1_000_000)
            .unwrap_or_else(|e| panic!("interp: {e}")),
        Engine::Birc => {
            let image = compile_to_bytecode(prog);
            let image = BytecodeImage::from_bytes(&image.to_bytes()).expect("image round-trips");
            vm_exec(&image, args, host, lib, 1_000_000).unwrap_or_else(|e| panic!("birc: {e}"))
        }
    }
}

fn sum_of(r: &HostResult) -> (u16, Vec<HostResult>) {
    match r {
        HostResult::Sum { tag, fields, .. } => (*tag, fields.clone()),
        other => panic!("expected a sum, got {other:?}"),
    }
}

fn tag(r: &HostResult) -> u16 {
    sum_of(r).0
}

fn caps(rs: &[ResourceId]) -> Vec<HostArg> {
    rs.iter().map(|r| HostArg::Cap(r.clone())).collect()
}

// The `phase22c` programs, unchanged, now on real sockets, processes and clocks.

/// Listens, connects, accepts, sends the accepted (server) `Conn` through a `conn` channel,
/// and on the receiving side writes "pong" on it and closes it. The client `Conn` is returned.
const CONN_SRC: &str = r#"(program [sched net] ((%s (cap sched)) (%n (cap net))) -> ((cap sched) (cap net) (sum ((cap conn)) (i64)) (sum () ((cap listener) i64)) (sum () ((cap conn) i64)) bytes i64 (sum () ((cap conn) i64)) (sum () ((cap tx:conn) i64)) (sum () ((cap rx:conn) i64)))
  (%host (const bytes #x"3132372e302e302e31"))
  (%zero (const i64 0))
  ((%n1 %ls) (bedrock net_listen %n %host %zero))
  ((%s1 %ch) (bedrock chan_new_conn %s))
  ((%n9 %client %lc %sent %msg %wn %cc %ct %cr)
    (match %ls
      (arm 0 (%l %port)
        ((%n2 %csum) (bedrock net_connect %n1 %host %port))
        ((%l1 %csum1) (seq %l %csum))
        ((%l2 %asum) (bedrock net_accept %l1))
        (%lc0 (bedrock listener_close %l2))
        ((%sent0 %msg0 %wn0 %cc0 %ct0 %cr0)
          (match %ch
            (arm 0 (%tx %rx)
              ((%sent1 %tx1)
                (match %asum
                  (arm 0 (%sc)
                    (%hi (const bytes #x"636f6e6e"))
                    ((%txa %sa) (bedrock chan_send_conn %tx %hi %sc))
                    (results %sa %txa))
                  (arm 1 (%ae)
                    (%na (inject (sum () ((cap conn) i64)) 0))
                    (results %na %tx))))
              ((%tx1s %rxs) (seq %tx1 %rx))
              ((%rx1 %got) (bedrock chan_recv_conn %rxs))
              ((%m %w %cc1)
                (match %got
                  (arm 0 (%b %rc)
                    (%pong (const bytes #x"706f6e67"))
                    ((%rc1 %wok %wn1) (bedrock conn_write %rc %pong))
                    (%rcc (bedrock conn_close %rc1))
                    (results %b %wn1 %rcc))
                  (arm 1 (%ge)
                    (%nb (const bytes #x""))
                    (%ncc (inject (sum () ((cap conn) i64)) 0))
                    (results %nb %ge %ncc))))
              (%ct1 (bedrock tx_close_conn %tx1s))
              (%cr1 (bedrock rx_close_conn %rx1))
              (results %sent1 %m %w %cc1 %ct1 %cr1))
            (arm 1 (%che)
              (%cc2
                (match %asum
                  (arm 0 (%sc2)
                    (%x (bedrock conn_close %sc2))
                    (results %x))
                  (arm 1 (%ae2)
                    (%y (inject (sum () ((cap conn) i64)) 0))
                    (results %y))))
              (%s0 (inject (sum () ((cap conn) i64)) 0))
              (%nb2 (const bytes #x""))
              (%t0 (inject (sum () ((cap tx:conn) i64)) 0))
              (%r0 (inject (sum () ((cap rx:conn) i64)) 0))
              (results %s0 %nb2 %che %cc2 %t0 %r0))))
        (results %n2 %csum1 %lc0 %sent0 %msg0 %wn0 %cc0 %ct0 %cr0))
      (arm 1 (%le)
        (%nc (inject (sum ((cap conn)) (i64)) 1 %le))
        (%nl (inject (sum () ((cap listener) i64)) 0))
        (%ns (inject (sum () ((cap conn) i64)) 0))
        (%nb3 (const bytes #x""))
        (%ncc3 (inject (sum () ((cap conn) i64)) 0))
        ((%ct3 %cr3)
          (match %ch
            (arm 0 (%tx3 %rx3)
              (%a3 (bedrock tx_close_conn %tx3))
              (%b3 (bedrock rx_close_conn %rx3))
              (results %a3 %b3))
            (arm 1 (%e3)
              (%a4 (inject (sum () ((cap tx:conn) i64)) 0))
              (%b4 (inject (sum () ((cap rx:conn) i64)) 0))
              (results %a4 %b4))))
        (results %n1 %nc %nl %ns %nb3 %le %ncc3 %ct3 %cr3))))
  (results %s1 %n9 %client %lc %sent %msg %wn %cc %ct %cr))"#;

/// Spawns a child, sends it through a `child` channel, and on the receiving side reads its
/// output and waits for it. The hand-off sum is returned as is.
const CHILD_SRC: &str = r#"(program [sched proc] ((%s (cap sched)) (%p (cap proc)) (%exe bytes)) -> ((cap sched) (cap proc) bytes bytes (sum (i64) ((cap child) i64)) (sum () ((cap child) i64)) i64 (sum () ((cap tx:child) i64)) (sum () ((cap rx:child) i64)))
  ((%s1 %ch) (bedrock chan_new_child %s))
  ((%p9 %msg %data %w %sent %err %ctx %crx)
    (match %ch
      (arm 0 (%tx %rx)
        (%nb (const bytes #x""))
        ((%p1 %sp) (bedrock proc_spawn %p %exe %nb %nb))
        ((%msg0 %data0 %w0 %sent0 %err0 %tx9 %rx9)
          (match %sp
            (arm 0 (%c)
              (%job (const bytes #x"6a6f62"))
              ((%tx1 %sent1) (bedrock chan_send_child %tx %job %c))
              ((%tx1s %rxs) (seq %tx1 %rx))
              ((%rx1 %got) (bedrock chan_recv_child %rxs))
              ((%m1 %d1 %w1 %e1)
                (match %got
                  (arm 0 (%b %c2)
                    (%max (const i64 64))
                    ((%c3 %rok %rd %rerr) (bedrock child_read %c2 %max))
                    (%wt (bedrock child_wait %c3))
                    (results %b %rd %wt %rerr))
                  (arm 1 (%ge)
                    (%nb1 (const bytes #x""))
                    (%wf (inject (sum (i64) ((cap child) i64)) 0 %ge))
                    (results %nb1 %nb1 %wf %ge))))
              (results %m1 %d1 %w1 %sent1 %e1 %tx1s %rx1))
            (arm 1 (%pe)
              (%wp (inject (sum (i64) ((cap child) i64)) 0 %pe))
              (%sp0 (inject (sum () ((cap child) i64)) 0))
              (results %nb %nb %wp %sp0 %pe %tx %rx))))
        (%ct0 (bedrock tx_close_child %tx9))
        (%cr0 (bedrock rx_close_child %rx9))
        (results %p1 %msg0 %data0 %w0 %sent0 %err0 %ct0 %cr0))
      (arm 1 (%e)
        (%nb2 (const bytes #x""))
        (%wa (inject (sum (i64) ((cap child) i64)) 0 %e))
        (%sa (inject (sum () ((cap child) i64)) 0))
        (%o1 (inject (sum () ((cap tx:child) i64)) 0))
        (%o2 (inject (sum () ((cap rx:child) i64)) 0))
        (results %p %nb2 %nb2 %wa %sa %e %o1 %o2))))
  (results %s1 %p9 %msg %data %w %sent %err %ctx %crx))"#;

/// Receives on an empty `conn` channel whose `Tx` is live (`EDEADLK` on a host that does not
/// fork), closes the `Tx`, and receives again (`EPIPE`, end of stream).
const EOS_SRC: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) (sum (bytes (cap conn)) (i64)) (sum (bytes (cap conn)) (i64)) (sum () ((cap tx:conn) i64)) (sum () ((cap rx:conn) i64)))
  ((%s1 %ch) (bedrock chan_new_conn %s))
  ((%g1 %g2 %ct %cr)
    (match %ch
      (arm 0 (%tx %rx)
        ((%rx1 %d) (bedrock chan_recv_conn %rx))
        ((%rx1s %tx1) (seq %rx1 %tx))
        (%ct0 (bedrock tx_close_conn %tx1))
        ((%rx2 %ct0s) (seq %rx1s %ct0))
        ((%rx3 %e) (bedrock chan_recv_conn %rx2))
        (%cr0 (bedrock rx_close_conn %rx3))
        (results %d %e %ct0s %cr0))
      (arm 1 (%err)
        (%a (inject (sum (bytes (cap conn)) (i64)) 1 %err))
        (%b (inject (sum (bytes (cap conn)) (i64)) 1 %err))
        (%c (inject (sum () ((cap tx:conn) i64)) 0))
        (%f (inject (sum () ((cap rx:conn) i64)) 0))
        (results %a %b %c %f))))
  (results %s1 %g1 %g2 %ct %cr))"#;

/// Select by fan-in: dup the channel's `Tx`, hand the copy to a 250 ms timer, send "work" on
/// the original, then receive twice ("work", then the timer's "timeout"), close the `Tx` and
/// receive once more (end of stream: the fired timer closed its copy).
const TIMER_SRC: &str = r#"(program [sched clock] ((%s (cap sched)) (%m (cap mono))) -> ((cap sched) (cap mono) (sum () ((cap tx) i64)) bytes bytes bool i64 (sum () ((cap tx) i64)) (sum () ((cap rx) i64)))
  ((%s1 %ch) (bedrock chan_new %s))
  ((%m9 %armed %b1 %b2 %k3 %e3 %ct %cr)
    (match %ch
      (arm 0 (%tx %rx)
        ((%tx1 %dup) (bedrock tx_dup %tx))
        ((%m1 %armed0)
          (match %dup
            (arm 0 (%t2)
              (%ms (const i64 250))
              (%tick (const bytes #x"74696d656f7574"))
              ((%ma %ar) (bedrock chan_send_after %m %ms %tick %t2))
              (results %ma %ar))
            (arm 1 (%de)
              (%none (inject (sum () ((cap tx) i64)) 0))
              (results %m %none))))
        (%work (const bytes #x"776f726b"))
        ((%tx2 %ok %se) (bedrock chan_send %tx1 %work))
        ((%m1s %tx2s %rxs) (seq %m1 %tx2 %rx))
        ((%rx1 %k1 %bb1 %ee1) (bedrock chan_recv %rxs))
        ((%rx2 %k2 %bb2 %ee2) (bedrock chan_recv %rx1))
        (%ct0 (bedrock tx_close %tx2s))
        ((%rx2s %ct0s) (seq %rx2 %ct0))
        ((%rx3 %kk3 %bb3 %ee3) (bedrock chan_recv %rx2s))
        (%cr0 (bedrock rx_close %rx3))
        (results %m1s %armed0 %bb1 %bb2 %kk3 %ee3 %ct0s %cr0))
      (arm 1 (%e)
        (%n1 (inject (sum () ((cap tx) i64)) 0))
        (%nb (const bytes #x""))
        (%f (const bool false))
        (%n2 (inject (sum () ((cap tx) i64)) 0))
        (%n3 (inject (sum () ((cap rx) i64)) 0))
        (results %m %n1 %nb %nb %f %e %n2 %n3))))
  (results %s1 %m9 %armed %b1 %b2 %k3 %e3 %ct %cr))"#;
#[test]
fn phase22c_conn_program_on_real_sockets() {
    for engine in ENGINES {
        let mut h = OsHost::new();
        let r = within(20, move || {
            let r = run(
                &commit(CONN_SRC),
                engine,
                caps(&[ResourceId::Sched, ResourceId::Net]),
                &mut h,
                &Lib::default(),
            );
            (r, h)
        });
        let (r, h) = r;
        assert_eq!(tag(&r[2]), 0, "{engine:?}: client connected");
        assert_eq!(tag(&r[3]), 0, "{engine:?}: listener closed");
        assert_eq!(sum_of(&r[4]), (0, vec![]), "{engine:?}: handed off");
        assert_eq!(r[5], HostResult::Bytes(b"conn".to_vec()));
        assert_eq!(
            r[6],
            HostResult::I64(4),
            "{engine:?}: wrote on the moved conn"
        );
        for (i, close) in r.iter().enumerate().skip(7) {
            assert_eq!(tag(close), 0, "{engine:?}: close {i}");
        }
        assert_eq!(h.sched_deadlocks(), 0);
    }
}

#[test]
fn phase22c_child_program_with_a_real_child() {
    if missing("/bin/echo") {
        return;
    }
    for engine in ENGINES {
        let mut h = OsHost::new()
            .with_exec_allow([PathBuf::from("/bin/echo")])
            .unwrap();
        let mut args = caps(&[ResourceId::Sched, ResourceId::Proc]);
        args.push(HostArg::Bytes(b"/bin/echo".to_vec()));
        let r = run(&commit(CHILD_SRC), engine, args, &mut h, &Lib::default());
        assert_eq!(r[2], HostResult::Bytes(b"job".to_vec()), "{engine:?}");
        assert_eq!(r[3], HostResult::Bytes(b"\n".to_vec()), "{engine:?}");
        assert_eq!(sum_of(&r[4]), (0, vec![HostResult::I64(0)]), "{engine:?}");
        assert_eq!(sum_of(&r[5]), (0, vec![]), "{engine:?}");
        assert_eq!(r[6], HostResult::I64(0));
        assert_eq!(tag(&r[7]), 0);
        assert_eq!(tag(&r[8]), 0);
        assert!(h.child_pids().is_empty(), "{engine:?}: waited, not leaked");
    }
}

#[test]
fn phase22c_end_of_stream_and_deadlock_program() {
    for engine in ENGINES {
        let mut h = OsHost::new();
        let r = within(20, move || {
            run(
                &commit(EOS_SRC),
                engine,
                caps(&[ResourceId::Sched]),
                &mut h,
                &Lib::default(),
            )
        });
        assert_eq!(
            sum_of(&r[1]),
            (1, vec![HostResult::I64(EDEADLK)]),
            "{engine:?}"
        );
        assert_eq!(
            sum_of(&r[2]),
            (1, vec![HostResult::I64(EPIPE)]),
            "{engine:?}"
        );
    }
}

#[test]
fn phase22c_timer_program_waits_for_the_real_clock() {
    for engine in ENGINES {
        let mut h = OsHost::new();
        let (r, took, pending) = within(20, move || {
            let t0 = Instant::now();
            let r = run(
                &commit(TIMER_SRC),
                engine,
                caps(&[ResourceId::Sched, ResourceId::Mono]),
                &mut h,
                &Lib::default(),
            );
            (r, t0.elapsed(), settled_timers(&h))
        });
        assert_eq!(
            sum_of(&r[2]),
            (0, vec![]),
            "{engine:?}: the timer took the Tx"
        );
        assert_eq!(r[3], HostResult::Bytes(b"work".to_vec()));
        assert_eq!(r[4], HostResult::Bytes(b"timeout".to_vec()));
        assert_eq!(
            r[6],
            HostResult::I64(EPIPE),
            "{engine:?}: fired timer closed its Tx"
        );
        assert!(took >= Duration::from_millis(250), "{engine:?}: {took:?}");
        assert!(took < Duration::from_secs(10), "{engine:?}: {took:?}");
        assert_eq!(pending, 0);

        // A negative delay: EINVAL, the Tx comes back, nothing pending, so EDEADLK at once.
        let neg = TIMER_SRC.replacen("(const i64 250)", "(const i64 -1)", 1);
        let mut h = OsHost::new();
        let r = within(20, move || {
            run(
                &commit(&neg),
                engine,
                caps(&[ResourceId::Sched, ResourceId::Mono]),
                &mut h,
                &Lib::default(),
            )
        });
        assert_eq!(
            sum_of(&r[2]),
            (
                1,
                vec![HostResult::Cap(ResourceId::Tx), HostResult::I64(EINVAL)]
            )
        );
        assert_eq!(r[6], HostResult::I64(EDEADLK), "{engine:?}");
    }
}

// ---- a worker pool --------------------------------------------------------------------------

/// A worker: takes conns from its `rx:conn` until end of stream; for each, echoes one read
/// back and closes it. Returns its closed `Rx`, the count served, and a failed close if any
/// (which stops the loop, so no cap is dropped).
const WORKER: &str = r#"(program [sched net] ((%r (cap rx:conn))) -> ((sum () ((cap rx:conn) i64)) i64 (sum () ((cap conn) i64)))
  (%z (const i64 0))
  (%p0 (inject (sum () ((cap conn) i64)) 0))
  ((%rf %count %pend)
    (theta ((%rr (cap rx:conn) %r) (%i i64 %z) (%pp (sum () ((cap conn) i64)) %p0))
      ((%rr2 %i2 %pp2 %go)
        (match %pp
          (arm 0 ()
            ((%rr1 %got) (bedrock chan_recv_conn %rr))
            ((%i1 %pp1 %go1)
              (match %got
                (arm 0 (%b %c)
                  (%max (const i64 64))
                  ((%c1 %ok %data %err) (bedrock conn_read %c %max))
                  ((%c2 %wok %wn) (bedrock conn_write %c1 %data))
                  (%cl (bedrock conn_close %c2))
                  (%one (const i64 1))
                  (%ix (prim add %i %one))
                  (%t (const bool true))
                  (results %ix %cl %t))
                (arm 1 (%e)
                  (%pz (inject (sum () ((cap conn) i64)) 0))
                  (%f (const bool false))
                  (results %i %pz %f))))
            (results %rr1 %i1 %pp1 %go1))
          (arm 1 (%pc %pe)
            (%again (inject (sum () ((cap conn) i64)) 1 %pc %pe))
            (%halt (const bool false))
            (results %rr %i %again %halt))))
      (results %go %rr2 %i2 %pp2)))
  (%rc (bedrock rx_close_conn %rf))
  (results %rc %count %pend))"#;

/// Makes two `conn` channels and spawns a `WORKER` on each receiver, then (only then: the
/// `seq`) listens on `%port`, accepts `n` connections and sends them round robin (the two
/// `Tx`s swap places every turn). Finally closes the listener and both `Tx`s, so the workers
/// see end of stream and the run can end. Results: net, sched, accepted, a failed send's
/// conn if any, listener close, the two `Tx` closes, the two spawn sums.
fn pool_root(worker_hex: &str, n: i64) -> String {
    format!(
        r#"(program [net sched] ((%n (cap net)) (%s (cap sched)) (%port i64)) -> ((cap net) (cap sched) i64 (sum () ((cap conn) i64)) (sum () ((cap listener) i64)) (sum () ((cap tx:conn) i64)) (sum () ((cap tx:conn) i64)) (sum () ((cap rx:conn) i64)) (sum () ((cap rx:conn) i64)))
  ((%s1 %cha) (bedrock chan_new_conn %s))
  ((%s2 %chb) (bedrock chan_new_conn %s1))
  (%host (const bytes #x"3132372e302e302e31"))
  ((%n9 %s9 %cnt9 %pd9 %lc9 %ca9 %cb9 %spa9 %spb9)
    (match %cha
      (arm 0 (%ta %ra)
        ((%n8 %s8 %cnt8 %pd8 %lc8 %ca8 %cb8 %spa8 %spb8)
          (match %chb
            (arm 0 (%tb %rb)
              ((%s3 %spa) (spawn #{worker_hex} [sched net] ((cap rx:conn)) %s2 %ra))
              ((%s4 %spb) (spawn #{worker_hex} [sched net] ((cap rx:conn)) %s3 %rb))
              ((%spas %spbs %n0) (seq %spa %spb %n))
              ((%n1 %lsum) (bedrock net_listen %n0 %host %port))
              ((%cnt %pd %lcl %xa %xb)
                (match %lsum
                  (arm 0 (%l %bound)
                    (%z (const i64 0))
                    (%p0 (inject (sum () ((cap conn) i64)) 0))
                    ((%lf %af %bf %i9 %pend9)
                      (theta ((%ll (cap listener) %l) (%xa0 (cap tx:conn) %ta) (%xb0 (cap tx:conn) %tb) (%i i64 %z) (%pp (sum () ((cap conn) i64)) %p0))
                        ((%ll2 %xa2 %xb2 %i2 %pp2 %go)
                          (match %pp
                            (arm 0 ()
                              ((%ll1 %asum) (bedrock net_accept %ll))
                              ((%xa1 %xb1 %i1 %pp1 %go1)
                                (match %asum
                                  (arm 0 (%conn)
                                    (%hi (const bytes #x"6a6f62"))
                                    ((%xas %sent) (bedrock chan_send_conn %xa0 %hi %conn))
                                    (%one (const i64 1))
                                    (%ix (prim add %i %one))
                                    (%lim (const i64 {n}))
                                    (%more (prim lt %ix %lim))
                                    (results %xb0 %xas %ix %sent %more))
                                  (arm 1 (%aerr)
                                    (%pz (inject (sum () ((cap conn) i64)) 0))
                                    (%stop (const bool false))
                                    (results %xa0 %xb0 %i %pz %stop))))
                              (results %ll1 %xa1 %xb1 %i1 %pp1 %go1))
                            (arm 1 (%pc %pe)
                              (%again (inject (sum () ((cap conn) i64)) 1 %pc %pe))
                              (%halt (const bool false))
                              (results %ll %xa0 %xb0 %i %again %halt))))
                        (results %go %ll2 %xa2 %xb2 %i2 %pp2)))
                    (%lcl0 (bedrock listener_close %lf))
                    (results %i9 %pend9 %lcl0 %af %bf))
                  (arm 1 (%lerr)
                    (%zz (const i64 0))
                    (%np (inject (sum () ((cap conn) i64)) 0))
                    (%nl (inject (sum () ((cap listener) i64)) 0))
                    (results %zz %np %nl %ta %tb))))
              (%ca0 (bedrock tx_close_conn %xa))
              (%cb0 (bedrock tx_close_conn %xb))
              (results %n1 %s4 %cnt %pd %lcl %ca0 %cb0 %spas %spbs))
            (arm 1 (%eb)
              (%ca1 (bedrock tx_close_conn %ta))
              (%cr1 (bedrock rx_close_conn %ra))
              (%zz1 (const i64 0))
              (%np1 (inject (sum () ((cap conn) i64)) 0))
              (%nl1 (inject (sum () ((cap listener) i64)) 0))
              (%cb1 (inject (sum () ((cap tx:conn) i64)) 0))
              (%sb1 (inject (sum () ((cap rx:conn) i64)) 0))
              (results %n %s2 %zz1 %np1 %nl1 %ca1 %cb1 %cr1 %sb1))))
        (results %n8 %s8 %cnt8 %pd8 %lc8 %ca8 %cb8 %spa8 %spb8))
      (arm 1 (%ea)
        ((%ca7 %cr7)
          (match %chb
            (arm 0 (%tb7 %rb7)
              (%x1 (bedrock tx_close_conn %tb7))
              (%x2 (bedrock rx_close_conn %rb7))
              (results %x1 %x2))
            (arm 1 (%eb7)
              (%y1 (inject (sum () ((cap tx:conn) i64)) 0))
              (%y2 (inject (sum () ((cap rx:conn) i64)) 0))
              (results %y1 %y2))))
        (%zz2 (const i64 0))
        (%np2 (inject (sum () ((cap conn) i64)) 0))
        (%nl2 (inject (sum () ((cap listener) i64)) 0))
        (%ca2 (inject (sum () ((cap tx:conn) i64)) 0))
        (%sa2 (inject (sum () ((cap rx:conn) i64)) 0))
        (results %n %s2 %zz2 %np2 %nl2 %ca2 %ca7 %sa2 %cr7))))
  (results %n9 %s9 %cnt9 %pd9 %lc9 %ca9 %cb9 %spa9 %spb9))"#
    )
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn connect(port: u16) -> TcpStream {
    for _ in 0..500 {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", port)) {
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            return s;
        }
        ms(10);
    }
    panic!("server never listened on {port}");
}

fn echo(s: &mut TcpStream, line: &[u8]) -> Vec<u8> {
    s.write_all(line).unwrap();
    let mut got = Vec::new();
    while got.len() < line.len() {
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).expect("echo read");
        assert!(n > 0, "server closed before echoing");
        got.extend_from_slice(&buf[..n]);
    }
    got
}

#[test]
fn a_worker_pool_takes_connections_from_carrying_channels() {
    let mut lib = Lib::default();
    let worker = lib.add(WORKER);
    let prog = commit(&pool_root(&worker, 4));
    for engine in ENGINES {
        let port = free_port();
        let (prog2, lib2) = (prog.clone(), lib.clone());
        let server = thread::spawn(move || {
            let mut host = OsHost::new();
            let args = vec![
                HostArg::Cap(ResourceId::Net),
                HostArg::Cap(ResourceId::Sched),
                HostArg::I64(i64::from(port)),
            ];
            let r = run(&prog2, engine, args, &mut host, &lib2);
            (r, host.task_failures.clone(), host.sched_deadlocks())
        });
        let echoes = within(30, move || {
            // Conn 1 goes to worker A and conn 2 to worker B. Client 1 says nothing until
            // client 2 has been served: B answers while A is blocked reading conn 1, so the
            // two handlers overlap.
            let mut c1 = connect(port);
            let mut c2 = connect(port);
            let e2 = echo(&mut c2, b"two\n");
            let e1 = echo(&mut c1, b"one\n");
            let mut c3 = connect(port);
            let mut c4 = connect(port);
            let e4 = echo(&mut c4, b"four\n");
            let e3 = echo(&mut c3, b"three\n");
            // Each worker closed its conn after the echo.
            let mut rest = Vec::new();
            for mut c in [c1, c2, c3, c4] {
                let mut buf = Vec::new();
                c.read_to_end(&mut buf).unwrap();
                rest.push(buf);
            }
            (e1, e2, e3, e4, rest)
        });
        assert_eq!(echoes.0, b"one\n", "{engine:?}");
        assert_eq!(echoes.1, b"two\n", "{engine:?}");
        assert_eq!(echoes.2, b"three\n", "{engine:?}");
        assert_eq!(echoes.3, b"four\n", "{engine:?}");
        assert!(echoes.4.iter().all(Vec::is_empty), "{engine:?}");
        // The run returns only once both workers saw end of stream (their Tx closed).
        let (r, failures, deadlocks) = within(30, move || server.join().unwrap());
        assert_eq!(r[2], HostResult::I64(4), "{engine:?}: four accepted");
        assert_eq!(tag(&r[3]), 0, "{engine:?}: every send went through");
        for (i, res) in r.iter().enumerate().skip(4) {
            assert_eq!(tag(res), 0, "{engine:?}: result {i}");
        }
        assert!(failures.is_empty(), "{engine:?}: {failures:?}");
        assert_eq!(deadlocks, 0, "{engine:?}");
    }
}

// ---- request/reply served by a task -----------------------------------------------------------

/// Serves one request: answers "re:" + the bytes on the reply `Tx` the request carried, closes
/// that `Tx`, then waits for the request channel to end before closing its `Rx`.
const REPLY_SERVER: &str = r#"(program [sched] ((%q (cap rx:tx))) -> ((sum () ((cap tx) i64)) (sum (bytes (cap tx)) (i64)) (sum () ((cap rx:tx) i64)))
  ((%q1 %got) (bedrock chan_recv_tx %q))
  (%tc
    (match %got
      (arm 0 (%b %t)
        (%pre (const bytes #x"72653a"))
        (%msg (prim bytes_concat %pre %b))
        ((%t1 %ok %se) (bedrock chan_send %t %msg))
        (%tc0 (bedrock tx_close %t1))
        (results %tc0))
      (arm 1 (%ge)
        (%tc1 (inject (sum () ((cap tx) i64)) 0))
        (results %tc1))))
  ((%q1s %tcs) (seq %q1 %tc))
  ((%q2 %end) (bedrock chan_recv_tx %q1s))
  (%qc (bedrock rx_close_tx %q2))
  (results %tcs %end %qc))"#;

/// Spawns `REPLY_SERVER` on a `tx` channel's receiver, sends "req" with its reply `Tx`, and
/// reads the reply and then end of stream; finally closes the request channel so the server
/// ends. Results: sched, spawn sum, hand-off sum, reply, its errno, the next errno, closes.
fn request_root(server_hex: &str) -> String {
    format!(
        r#"(program [sched] ((%s (cap sched))) -> ((cap sched) (sum () ((cap rx:tx) i64)) (sum () ((cap tx) i64)) bytes i64 i64 (sum () ((cap rx) i64)) (sum () ((cap tx:tx) i64)))
  ((%s1 %qch) (bedrock chan_new_tx %s))
  ((%s2 %rch) (bedrock chan_new %s1))
  ((%s9 %sp9 %sent9 %m9 %e9 %f9 %crr9 %cq9)
    (match %qch
      (arm 0 (%qtx %qrx)
        ((%s8 %sp8 %sent8 %m8 %e8 %f8 %crr8 %cq8)
        (match %rch
          (arm 0 (%rtx %rrx)
            ((%s3 %sp) (spawn #{server_hex} [sched] ((cap rx:tx)) %s2 %qrx))
            (%req (const bytes #x"726571"))
            ((%qtx1 %sent) (bedrock chan_send_tx %qtx %req %rtx))
            ((%sps %sents %rrxs) (seq %sp %sent %rrx))
            ((%rrx1 %k1 %m1 %e1) (bedrock chan_recv %rrxs))
            ((%rrx2 %k2 %m2 %e2) (bedrock chan_recv %rrx1))
            (%crr (bedrock rx_close %rrx2))
            ((%crrs %qtx1s) (seq %crr %qtx1))
            (%cq (bedrock tx_close_tx %qtx1s))
            (results %s3 %sps %sents %m1 %e1 %e2 %crrs %cq))
          (arm 1 (%re)
            (%a (bedrock tx_close_tx %qtx))
            (%b (bedrock rx_close_tx %qrx))
            (%ok0 (inject (sum () ((cap tx) i64)) 0))
            (%nb (const bytes #x""))
            (%c (inject (sum () ((cap rx) i64)) 0))
            (results %s2 %b %ok0 %nb %re %re %c %a))))
        (results %s8 %sp8 %sent8 %m8 %e8 %f8 %crr8 %cq8))
      (arm 1 (%qe)
        ((%c1 %c2)
          (match %rch
            (arm 0 (%rtx7 %rrx7)
              (%x1 (bedrock tx_close %rtx7))
              (%x2 (bedrock rx_close %rrx7))
              (results %x1 %x2))
            (arm 1 (%re7)
              (%y1 (inject (sum () ((cap tx) i64)) 0))
              (%y2 (inject (sum () ((cap rx) i64)) 0))
              (results %y1 %y2))))
        (%sp7 (inject (sum () ((cap rx:tx) i64)) 0))
        (%nb7 (const bytes #x""))
        (%q7 (inject (sum () ((cap tx:tx) i64)) 0))
        (results %s2 %sp7 %c1 %nb7 %qe %qe %c2 %q7))))
  (results %s9 %sp9 %sent9 %m9 %e9 %f9 %crr9 %cq9))"#
    )
}

#[test]
fn a_request_carries_its_reply_tx_to_a_serving_task() {
    let mut lib = Lib::default();
    let server = lib.add(REPLY_SERVER);
    let prog = commit(&request_root(&server));
    for engine in ENGINES {
        let (prog2, lib2) = (prog.clone(), lib.clone());
        let (r, failures, deadlocks) = within(30, move || {
            let mut h = OsHost::new();
            let r = run(&prog2, engine, caps(&[ResourceId::Sched]), &mut h, &lib2);
            (r, h.task_failures.clone(), h.sched_deadlocks())
        });
        assert_eq!(tag(&r[1]), 0, "{engine:?}: spawned");
        assert_eq!(
            sum_of(&r[2]),
            (0, vec![]),
            "{engine:?}: reply Tx handed off"
        );
        assert_eq!(r[3], HostResult::Bytes(b"re:req".to_vec()), "{engine:?}");
        assert_eq!(r[4], HostResult::I64(0));
        assert_eq!(
            r[5],
            HostResult::I64(EPIPE),
            "{engine:?}: the server closed it"
        );
        assert_eq!(tag(&r[6]), 0);
        assert_eq!(tag(&r[7]), 0);
        assert!(failures.is_empty(), "{engine:?}: {failures:?}");
        assert_eq!(deadlocks, 0, "{engine:?}");
    }
}

// ---- timers through the engines ----------------------------------------------------------------

/// Holds a `Tx` of the fan-in channel without ever sending on it, blocked on its own channel
/// until the root closes that; then closes both.
const SILENT: &str = r#"(program [sched] ((%tx (cap tx)) (%rx (cap rx))) -> ((sum () ((cap tx) i64)) (sum () ((cap rx) i64)))
  ((%rx1 %ok %d %e) (bedrock chan_recv %rx))
  ((%rx1s %txs) (seq %rx1 %tx))
  (%ct (bedrock tx_close %txs))
  (%cr (bedrock rx_close %rx1s))
  (results %ct %cr))"#;

/// Timeout by fan-in with a live, silent sender: the fan-in channel A's `Tx` is dup'ed, the
/// copy given to a 200 ms timer, the original to a `SILENT` task blocked on channel B. The
/// root's receive on A gets the timer's message (both threads are blocked meanwhile; only
/// the pending timer keeps this from being a deadlock). Then the root closes B's `Tx`, the
/// task wakes and closes its `Tx` of A, and the root's next receive is end of stream.
/// Results: sched, mono, timer hand-off, spawn sum, first message, its errno, last errno,
/// closes (B's Tx, A's Rx).
fn timeout_root(silent_hex: &str) -> String {
    format!(
        r#"(program [sched clock] ((%s (cap sched)) (%m (cap mono))) -> ((cap sched) (cap mono) (sum () ((cap tx) i64)) (sum () ((cap tx) (cap rx) i64)) bytes i64 i64 (sum () ((cap tx) i64)) (sum () ((cap rx) i64)))
  ((%s1 %cha) (bedrock chan_new %s))
  ((%s2 %chb) (bedrock chan_new %s1))
  ((%s9 %m9 %ar9 %sp9 %b9 %e9 %f9 %cb9 %ca9)
    (match %cha
      (arm 0 (%ta %ra)
        ((%s8 %m8 %ar8 %sp8 %b8 %e8 %f8 %cb8 %ca8)
        (match %chb
          (arm 0 (%tb %rb)
            ((%ta1 %dup) (bedrock tx_dup %ta))
            ((%m1 %armed)
              (match %dup
                (arm 0 (%t2)
                  (%ms (const i64 200))
                  (%tick (const bytes #x"74696d656f7574"))
                  ((%ma %ar) (bedrock chan_send_after %m %ms %tick %t2))
                  (results %ma %ar))
                (arm 1 (%de)
                  (%none (inject (sum () ((cap tx) i64)) 0))
                  (results %m %none))))
            ((%s3 %sp) (spawn #{silent_hex} [sched] ((cap tx) (cap rx)) %s2 %ta1 %rb))
            ((%sps %armeds %ras) (seq %sp %armed %ra))
            ((%ra1 %k1 %b1 %e1) (bedrock chan_recv %ras))
            ((%ra1s %tbs) (seq %ra1 %tb))
            (%cb (bedrock tx_close %tbs))
            ((%cbs %ra1t) (seq %cb %ra1s))
            ((%ra2 %k2 %b2 %e2) (bedrock chan_recv %ra1t))
            (%ca (bedrock rx_close %ra2))
            (results %s3 %m1 %armeds %sps %b1 %e1 %e2 %cbs %ca))
          (arm 1 (%eb)
            (%x1 (bedrock tx_close %ta))
            (%x2 (bedrock rx_close %ra))
            (%n1 (inject (sum () ((cap tx) i64)) 0))
            (%n2 (inject (sum () ((cap tx) (cap rx) i64)) 0))
            (%nb (const bytes #x""))
            (results %s2 %m %n1 %n2 %nb %eb %eb %x1 %x2))))
        (results %s8 %m8 %ar8 %sp8 %b8 %e8 %f8 %cb8 %ca8))
      (arm 1 (%ea)
        ((%y1 %y2)
          (match %chb
            (arm 0 (%tb7 %rb7)
              (%z1 (bedrock tx_close %tb7))
              (%z2 (bedrock rx_close %rb7))
              (results %z1 %z2))
            (arm 1 (%eb7)
              (%w1 (inject (sum () ((cap tx) i64)) 0))
              (%w2 (inject (sum () ((cap rx) i64)) 0))
              (results %w1 %w2))))
        (%n3 (inject (sum () ((cap tx) (cap rx) i64)) 0))
        (%nb3 (const bytes #x""))
        (%n4 (inject (sum () ((cap tx) i64)) 0))
        (results %s2 %m %n4 %n3 %nb3 %ea %ea %y1 %y2))))
  (results %s9 %m9 %ar9 %sp9 %b9 %e9 %f9 %cb9 %ca9))"#
    )
}

#[test]
fn a_fan_in_timeout_wakes_a_root_whose_other_sender_is_a_silent_task() {
    let mut lib = Lib::default();
    let silent = lib.add(SILENT);
    let prog = commit(&timeout_root(&silent));
    for engine in ENGINES {
        let (prog2, lib2) = (prog.clone(), lib.clone());
        let (r, took, failures, deadlocks, pending) = within(30, move || {
            let mut h = OsHost::new();
            let t0 = Instant::now();
            let r = run(
                &prog2,
                engine,
                caps(&[ResourceId::Sched, ResourceId::Mono]),
                &mut h,
                &lib2,
            );
            let took = t0.elapsed();
            (
                r,
                took,
                h.task_failures.clone(),
                h.sched_deadlocks(),
                settled_timers(&h),
            )
        });
        assert_eq!(
            sum_of(&r[2]),
            (0, vec![]),
            "{engine:?}: the timer took the Tx"
        );
        assert_eq!(tag(&r[3]), 0, "{engine:?}: spawned");
        assert_eq!(r[4], HostResult::Bytes(b"timeout".to_vec()), "{engine:?}");
        assert_eq!(r[5], HostResult::I64(0));
        assert_eq!(r[6], HostResult::I64(EPIPE), "{engine:?}");
        assert_eq!(tag(&r[7]), 0);
        assert_eq!(tag(&r[8]), 0);
        assert!(took >= Duration::from_millis(200), "{engine:?}: {took:?}");
        assert!(took < Duration::from_secs(10), "{engine:?}: {took:?}");
        assert!(failures.is_empty(), "{engine:?}: {failures:?}");
        assert_eq!(deadlocks, 0, "{engine:?}: the pending timer was runnable");
        assert_eq!(pending, 0);
    }
}

/// Arms a one-minute timer on a dup of a channel's `Tx`, then closes the channel's ends and
/// returns: the timer is still pending when the run ends.
const LINGER_SRC: &str = r#"(program [sched clock] ((%s (cap sched)) (%m (cap mono))) -> ((cap sched) (cap mono) (sum () ((cap tx) i64)) (sum () ((cap tx) i64)) (sum () ((cap rx) i64)))
  ((%s1 %ch) (bedrock chan_new %s))
  ((%m9 %armed %ct %cr)
    (match %ch
      (arm 0 (%tx %rx)
        ((%tx1 %dup) (bedrock tx_dup %tx))
        ((%m1 %armed0)
          (match %dup
            (arm 0 (%t2)
              (%ms (const i64 60000))
              (%tick (const bytes #x"74"))
              ((%ma %ar) (bedrock chan_send_after %m %ms %tick %t2))
              (results %ma %ar))
            (arm 1 (%de)
              (%none (inject (sum () ((cap tx) i64)) 0))
              (results %m %none))))
        (%ct0 (bedrock tx_close %tx1))
        (%cr0 (bedrock rx_close %rx))
        (results %m1 %armed0 %ct0 %cr0))
      (arm 1 (%e)
        (%n1 (inject (sum () ((cap tx) i64)) 0))
        (%n2 (inject (sum () ((cap tx) i64)) 0))
        (%n3 (inject (sum () ((cap rx) i64)) 0))
        (results %m %n1 %n2 %n3))))
  (results %s1 %m9 %armed %ct %cr))"#;

#[test]
fn a_pending_timer_does_not_hold_up_the_end_of_the_run() {
    for engine in ENGINES {
        let (r, took, pending) = within(20, move || {
            let mut h = OsHost::new();
            let t0 = Instant::now();
            let r = run(
                &commit(LINGER_SRC),
                engine,
                caps(&[ResourceId::Sched, ResourceId::Mono]),
                &mut h,
                &Lib::default(),
            );
            (r, t0.elapsed(), settled_timers(&h))
        });
        assert_eq!(sum_of(&r[2]), (0, vec![]), "{engine:?}: armed");
        assert!(took < Duration::from_secs(5), "{engine:?}: {took:?}");
        assert_eq!(pending, 0, "{engine:?}: dropped at the end of the run");
    }
}

/// Before v0.11 `OsHost` inherited the trait's no-op clock: `sleep_ms` returned at once and
/// `mono_now_ns` read 0. Timers made the gap visible; pin the real behaviour.
#[test]
fn os_host_sleep_ms_sleeps_and_mono_advances() {
    let mut h = OsHost::new();
    let t0 = h.mono_now_ns();
    let wall = Instant::now();
    h.sleep_ms(30);
    let t1 = h.mono_now_ns();
    assert!(wall.elapsed() >= Duration::from_millis(30));
    assert!(t1 - t0 >= 30_000_000, "mono advanced {} ns", t1 - t0);
    h.sleep_ms(-5); // a negative sleep is a no-op, not a panic
}
