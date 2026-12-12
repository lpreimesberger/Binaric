//! v0.11 caps over channels and timers, execution on `RecordingHost` (the sequential schedule)
//! by both std engines, which must agree on results and on the fake host state: a `Conn`, a
//! `Child` and a `Bytes`-channel `Tx` sent through a carrying channel and used on the
//! receiving side, a request carrying its reply `Tx`, end of stream and `EDEADLK` on a
//! carrying channel, a dropped queue closing the `Tx` in it, a timeout by fan-in
//! (`tx_dup` + `chan_send_after`), a failed send handing its cap back, `EBADF`, and a task's
//! returned carrying end reclaimed. The real host is `OsHost`'s (`phase22b`).

use binaric::bytecode::{compile_to_bytecode, vm_exec, BytecodeImage};
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::interp::{
    exec_with_resolver, HostArg, HostEnv, HostResult, InterpError, RecordingHost, SubgraphResolver,
};
use binaric::ir::{Carry, ResourceId, SubgraphHash};
use binaric::sexpr::parse_program;
use std::collections::HashMap;

const EBADF: i64 = 9;
const EINVAL: i64 = 22;
const EPIPE: i64 = 32;
const EDEADLK: i64 = 35;

const EXE: &[u8] = b"/usr/bin/fake-worker";

/// The subgraphs a run may spawn, by hash.
#[derive(Default)]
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

/// Runs `src` on interp and on BIRC (through an image round trip), each on a fresh host from
/// `host`, and checks that both engines agree on the results and the final host state.
fn run_both(
    src: &str,
    args: Vec<HostArg>,
    host: impl Fn() -> RecordingHost,
    lib: &Lib,
) -> (Vec<HostResult>, RecordingHost) {
    let prog = commit(src);
    let mut h_i = host();
    let r_i = exec_with_resolver(&prog, args.clone(), &mut h_i, lib, 100_000)
        .unwrap_or_else(|e| panic!("interp: {e}"));
    let image = compile_to_bytecode(&prog);
    let image = BytecodeImage::from_bytes(&image.to_bytes()).expect("image round-trips");
    let mut h_b = host();
    let r_b = vm_exec(&image, args, &mut h_b, lib, 100_000).unwrap_or_else(|e| panic!("birc: {e}"));
    assert_eq!(r_i, r_b, "engines disagree on results");
    assert_eq!(h_i, h_b, "engines disagree on host state");
    (r_i, h_i)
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

fn scripted() -> RecordingHost {
    let mut h = RecordingHost::default();
    h.proc_script.insert(EXE.to_vec(), (b"worked".to_vec(), 7));
    h
}

// ---- a Conn moves ------------------------------------------------------------------------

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

#[test]
fn a_conn_moves_and_is_used_on_the_receiving_side() {
    let args = vec![
        HostArg::Cap(ResourceId::Sched),
        HostArg::Cap(ResourceId::Net),
    ];
    let (r, h) = run_both(CONN_SRC, args, RecordingHost::default, &Lib::default());
    assert_eq!(tag(&r[2]), 0, "client connected");
    assert_eq!(tag(&r[3]), 0, "listener closed");
    assert_eq!(sum_of(&r[4]), (0, vec![]), "the server conn was handed off");
    assert_eq!(r[5], HostResult::Bytes(b"conn".to_vec()));
    assert_eq!(
        r[6],
        HostResult::I64(4),
        "the receiver wrote on the moved conn"
    );
    for (i, what) in [(7, "moved conn"), (8, "tx:conn"), (9, "rx:conn")] {
        assert_eq!(tag(&r[i]), 0, "{what} closed");
    }
    // The receiver's write reached the client's side of the pipe.
    assert!(
        h.vnet_pipes.iter().any(|p| p == b"pong"),
        "{:?}",
        h.vnet_pipes
    );
    // Only the client conn is left; the moved one was closed under its new token.
    assert_eq!(h.vnet_conns.len(), 1);
    assert!(h.carry_chans[0].queue.is_empty());
    assert!(h.carry_tx.is_empty() && h.carry_rx.is_empty());
}

// ---- a Child moves -----------------------------------------------------------------------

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

#[test]
fn a_child_moves_and_is_waited_on_the_receiving_side() {
    let args = vec![
        HostArg::Cap(ResourceId::Sched),
        HostArg::Cap(ResourceId::Proc),
        HostArg::Bytes(EXE.to_vec()),
    ];
    let (r, h) = run_both(CHILD_SRC, args, scripted, &Lib::default());
    assert_eq!(r[2], HostResult::Bytes(b"job".to_vec()));
    assert_eq!(r[3], HostResult::Bytes(b"worked".to_vec()));
    assert_eq!(sum_of(&r[4]), (0, vec![HostResult::I64(7)]));
    assert_eq!(sum_of(&r[5]), (0, vec![]));
    assert_eq!(r[6], HostResult::I64(0));
    assert_eq!(tag(&r[7]), 0);
    assert_eq!(tag(&r[8]), 0);
    // The child was reaped under the receiver's token, not the sender's.
    assert!(h.children.is_empty());
    assert_eq!(h.reaped_children.len(), 1);
    let (reaped_tok, child) = &h.reaped_children[0];
    assert_eq!(child.exe, EXE);
    assert!(!child.killed);
    // Tokens: sched 1, proc 2, the ends 3 and 4, the spawned child 5, the received one 6.
    assert_eq!(*reaped_tok, 6);
    assert!(h.carry_tx.is_empty() && h.carry_rx.is_empty());
}

// ---- a request carries its reply Tx --------------------------------------------------------

/// A client puts "req" and its reply `Tx` on a `tx` channel; the server takes both, answers
/// "re:req" on the reply `Tx` and closes it, so the client then sees end of stream.
const REQUEST_SRC: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) (sum () ((cap tx) i64)) (sum () ((cap tx) i64)) bytes bytes i64 i64 (sum () ((cap rx) i64)) (sum () ((cap tx:tx) i64)) (sum () ((cap rx:tx) i64)))
  ((%s1 %rch) (bedrock chan_new %s))
  ((%s9 %sent %reply %sreq %m1 %x1 %x2 %crr %cqt %cqr)
    (match %rch
      (arm 0 (%rtx %rrx)
        ((%s3 %qch) (bedrock chan_new_tx %s1))
        ((%sent0 %reply0 %sreq0 %m10 %x10 %x20 %crr0 %cqt0 %cqr0)
          (match %qch
            (arm 0 (%qtx %qrx)
              (%req (const bytes #x"726571"))
              ((%qtx1 %sent1) (bedrock chan_send_tx %qtx %req %rtx))
              ((%qtx1s %qrxs) (seq %qtx1 %qrx))
              ((%qrx1 %got) (bedrock chan_recv_tx %qrxs))
              ((%sreq1 %reply1)
                (match %got
                  (arm 0 (%b %t)
                    (%pre (const bytes #x"72653a"))
                    (%msg (prim bytes_concat %pre %b))
                    ((%t1 %ok %se) (bedrock chan_send %t %msg))
                    (%tc (bedrock tx_close %t1))
                    (results %b %tc))
                  (arm 1 (%ge)
                    (%nb (const bytes #x""))
                    (%tc0 (inject (sum () ((cap tx) i64)) 0))
                    (results %nb %tc0))))
              ((%rrxs %reply1s) (seq %rrx %reply1))
              ((%rrx1 %k1 %mm1 %xx1) (bedrock chan_recv %rrxs))
              ((%rrx2 %k2 %mm2 %xx2) (bedrock chan_recv %rrx1))
              (%crr1 (bedrock rx_close %rrx2))
              (%cqt1 (bedrock tx_close_tx %qtx1s))
              (%cqr1 (bedrock rx_close_tx %qrx1))
              (results %sent1 %reply1s %sreq1 %mm1 %xx1 %xx2 %crr1 %cqt1 %cqr1))
            (arm 1 (%qe)
              (%rc (bedrock tx_close %rtx))
              (%rr (bedrock rx_close %rrx))
              (%ok0 (inject (sum () ((cap tx) i64)) 0))
              (%nb2 (const bytes #x""))
              (%q1 (inject (sum () ((cap tx:tx) i64)) 0))
              (%q2 (inject (sum () ((cap rx:tx) i64)) 0))
              (results %rc %ok0 %nb2 %nb2 %qe %qe %rr %q1 %q2))))
        (results %s3 %sent0 %reply0 %sreq0 %m10 %x10 %x20 %crr0 %cqt0 %cqr0))
      (arm 1 (%re)
        (%a (inject (sum () ((cap tx) i64)) 0))
        (%b2 (inject (sum () ((cap tx) i64)) 0))
        (%nb3 (const bytes #x""))
        (%c (inject (sum () ((cap rx) i64)) 0))
        (%d (inject (sum () ((cap tx:tx) i64)) 0))
        (%f (inject (sum () ((cap rx:tx) i64)) 0))
        (results %s1 %a %b2 %nb3 %nb3 %re %re %c %d %f))))
  (results %s9 %sent %reply %sreq %m1 %x1 %x2 %crr %cqt %cqr))"#;

#[test]
fn a_request_carries_its_reply_tx() {
    let args = vec![HostArg::Cap(ResourceId::Sched)];
    let (r, h) = run_both(REQUEST_SRC, args, RecordingHost::default, &Lib::default());
    assert_eq!(sum_of(&r[1]), (0, vec![]), "reply Tx handed off");
    assert_eq!(tag(&r[2]), 0, "server closed the reply Tx");
    assert_eq!(r[3], HostResult::Bytes(b"req".to_vec()));
    assert_eq!(r[4], HostResult::Bytes(b"re:req".to_vec()));
    assert_eq!(r[5], HostResult::I64(0));
    assert_eq!(r[6], HostResult::I64(EPIPE), "the only reply Tx is closed");
    for close in &r[7..=9] {
        assert_eq!(tag(close), 0);
    }
    assert!(h.chan_tx.is_empty() && h.chan_rx.is_empty());
    assert_eq!(h.chans[0].live_tx, 0);
}

// ---- end of stream, EDEADLK, dropped queues -----------------------------------------------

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

#[test]
fn carrying_end_of_stream_and_deadlock() {
    let args = vec![HostArg::Cap(ResourceId::Sched)];
    let (r, _) = run_both(EOS_SRC, args, RecordingHost::default, &Lib::default());
    assert_eq!(sum_of(&r[1]), (1, vec![HostResult::I64(EDEADLK)]));
    assert_eq!(sum_of(&r[2]), (1, vec![HostResult::I64(EPIPE)]));
    assert_eq!(tag(&r[3]), 0);
    assert_eq!(tag(&r[4]), 0);
}

/// Puts a `Bytes`-channel `Tx` on a `tx` channel, then closes that channel's receiver: the
/// queued `Tx` is dropped, so it counts as closed and the `Bytes` channel ends (`EPIPE`, not
/// `EDEADLK`).
const DROP_SRC: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) (sum () ((cap tx) i64)) (sum () ((cap rx:tx) i64)) bool i64 (sum () ((cap rx) i64)) (sum () ((cap tx:tx) i64)))
  ((%s1 %rch) (bedrock chan_new %s))
  ((%s9 %sent %cqr %ok %err %crr %cqt)
    (match %rch
      (arm 0 (%rtx %rrx)
        ((%s2 %qch) (bedrock chan_new_tx %s1))
        ((%sent0 %cqr0 %ok0 %err0 %crr0 %cqt0)
          (match %qch
            (arm 0 (%qtx %qrx)
              (%m (const bytes #x"71"))
              ((%qtx1 %sent1) (bedrock chan_send_tx %qtx %m %rtx))
              ((%qrxs %sent1s) (seq %qrx %sent1))
              (%cqr1 (bedrock rx_close_tx %qrxs))
              ((%rrxs %cqr1s) (seq %rrx %cqr1))
              ((%rrx1 %ok1 %d1 %err1) (bedrock chan_recv %rrxs))
              (%crr1 (bedrock rx_close %rrx1))
              (%cqt1 (bedrock tx_close_tx %qtx1))
              (results %sent1s %cqr1s %ok1 %err1 %crr1 %cqt1))
            (arm 1 (%qe)
              (%rc (bedrock tx_close %rtx))
              (%rr (bedrock rx_close %rrx))
              (%f (const bool false))
              (%q1 (inject (sum () ((cap rx:tx) i64)) 0))
              (%q2 (inject (sum () ((cap tx:tx) i64)) 0))
              (results %rc %q1 %f %qe %rr %q2))))
        (results %s2 %sent0 %cqr0 %ok0 %err0 %crr0 %cqt0))
      (arm 1 (%re)
        (%a (inject (sum () ((cap tx) i64)) 0))
        (%b (inject (sum () ((cap rx:tx) i64)) 0))
        (%f2 (const bool false))
        (%c (inject (sum () ((cap rx) i64)) 0))
        (%d (inject (sum () ((cap tx:tx) i64)) 0))
        (results %s1 %a %b %f2 %re %c %d))))
  (results %s9 %sent %cqr %ok %err %crr %cqt))"#;

#[test]
fn a_dropped_queue_closes_the_tx_in_it() {
    let args = vec![HostArg::Cap(ResourceId::Sched)];
    let (r, h) = run_both(DROP_SRC, args, RecordingHost::default, &Lib::default());
    assert_eq!(sum_of(&r[1]), (0, vec![]), "the Tx went into the queue");
    assert_eq!(tag(&r[2]), 0);
    assert_eq!(r[3], HostResult::Bool(false));
    assert_eq!(r[4], HostResult::I64(EPIPE));
    assert_eq!(h.chans[0].live_tx, 0);
    assert!(h.carry_chans[0].queue.is_empty() && h.carry_chans[0].live_rx == 0);
}

// ---- timeout by fan-in -----------------------------------------------------------------------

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
fn a_timeout_arrives_by_fan_in() {
    let args = vec![
        HostArg::Cap(ResourceId::Sched),
        HostArg::Cap(ResourceId::Mono),
    ];
    let (r, h) = run_both(TIMER_SRC, args, RecordingHost::default, &Lib::default());
    assert_eq!(sum_of(&r[2]), (0, vec![]), "the timer took the Tx");
    assert_eq!(r[3], HostResult::Bytes(b"work".to_vec()));
    assert_eq!(r[4], HostResult::Bytes(b"timeout".to_vec()));
    assert_eq!(r[5], HostResult::Bool(false));
    assert_eq!(
        r[6],
        HostResult::I64(EPIPE),
        "the fired timer closed its Tx"
    );
    assert_eq!(tag(&r[7]), 0);
    assert_eq!(tag(&r[8]), 0);
    assert_eq!(h.timers.len(), 1);
    assert_eq!(h.timers[0].ms, 250);
    assert_eq!(h.timers[0].msg, b"timeout");
    assert!(h.timers[0].fired);
    assert_eq!(
        h.mono_ns, 250_000_000,
        "waiting for the timer advanced the clock"
    );
    assert_eq!(h.chans[0].live_tx, 0);

    // A negative delay is EINVAL and the Tx comes back in the hand-off sum.
    let neg = TIMER_SRC.replacen("(const i64 250)", "(const i64 -1)", 1);
    let args = vec![
        HostArg::Cap(ResourceId::Sched),
        HostArg::Cap(ResourceId::Mono),
    ];
    let (r, h) = run_both(&neg, args, RecordingHost::default, &Lib::default());
    assert_eq!(
        sum_of(&r[2]),
        (
            1,
            vec![HostResult::Cap(ResourceId::Tx), HostResult::I64(EINVAL)]
        )
    );
    assert_eq!(r[3], HostResult::Bytes(b"work".to_vec()));
    // The returned copy is still a live sender and no timer is pending: the second and third
    // receives deadlock instead of waiting.
    assert_eq!(r[4], HostResult::Bytes(Vec::new()));
    assert_eq!(r[6], HostResult::I64(EDEADLK));
    assert!(h.timers.is_empty());
}

// ---- failure arms hand the cap back ----------------------------------------------------------

/// Closes the receiver, then sends a live child: `EPIPE`, and the failure arm's `Child` is the
/// same cap (the host still knows its token), so waiting on it reaps the child.
const FAIL_SRC: &str = r#"(program [sched proc] ((%s (cap sched)) (%p (cap proc)) (%exe bytes)) -> ((cap sched) (cap proc) (sum (i64) ((cap child) i64)) i64 (sum () ((cap tx:child) i64)) (sum () ((cap rx:child) i64)))
  (%nb (const bytes #x""))
  ((%p1 %sp) (bedrock proc_spawn %p %exe %nb %nb))
  ((%s1 %ch) (bedrock chan_new_child %s))
  ((%w %err %ct %cr)
    (match %ch
      (arm 0 (%tx %rx)
        (%cr0 (bedrock rx_close_child %rx))
        ((%txs %cr0s) (seq %tx %cr0))
        ((%w0 %e0 %tx9)
          (match %sp
            (arm 0 (%c)
              ((%tx1 %sent) (bedrock chan_send_child %txs %nb %c))
              ((%w1 %e1)
                (match %sent
                  (arm 0 ()
                    (%z (const i64 0))
                    (%wz (inject (sum (i64) ((cap child) i64)) 0 %z))
                    (results %wz %z))
                  (arm 1 (%back %se)
                    (%wb (bedrock child_wait %back))
                    (results %wb %se))))
              (results %w1 %e1 %tx1))
            (arm 1 (%pe)
              (%wp (inject (sum (i64) ((cap child) i64)) 0 %pe))
              (results %wp %pe %txs))))
        (%ct0 (bedrock tx_close_child %tx9))
        (results %w0 %e0 %ct0 %cr0s))
      (arm 1 (%e)
        (%wq
          (match %sp
            (arm 0 (%c4)
              (%wc (bedrock child_wait %c4))
              (results %wc))
            (arm 1 (%pe4)
              (%wr (inject (sum (i64) ((cap child) i64)) 0 %pe4))
              (results %wr))))
        (%o1 (inject (sum () ((cap tx:child) i64)) 0))
        (%o2 (inject (sum () ((cap rx:child) i64)) 0))
        (results %wq %e %o1 %o2))))
  (results %s1 %p1 %w %err %ct %cr))"#;

#[test]
fn a_failed_send_hands_the_same_cap_back() {
    let args = vec![
        HostArg::Cap(ResourceId::Sched),
        HostArg::Cap(ResourceId::Proc),
        HostArg::Bytes(EXE.to_vec()),
    ];
    let (r, h) = run_both(FAIL_SRC, args, scripted, &Lib::default());
    assert_eq!(r[3], HostResult::I64(EPIPE));
    assert_eq!(
        sum_of(&r[2]),
        (0, vec![HostResult::I64(7)]),
        "the child was waited"
    );
    assert_eq!(tag(&r[4]), 0);
    assert_eq!(tag(&r[5]), 0);
    assert!(h.children.is_empty());
    assert_eq!(h.reaped_children.len(), 1);
}

/// Sends a root `Conn` the host has no state for: `EBADF`, and the cap comes back.
const EBADF_SRC: &str = r#"(program [sched] ((%s (cap sched)) (%c (cap conn))) -> ((cap sched) (sum () ((cap conn) i64)) (sum () ((cap tx:conn) i64)) (sum () ((cap rx:conn) i64)))
  ((%s1 %ch) (bedrock chan_new_conn %s))
  ((%sent %ct %cr)
    (match %ch
      (arm 0 (%tx %rx)
        (%m (const bytes #x""))
        ((%tx1 %sent0) (bedrock chan_send_conn %tx %m %c))
        ((%rxs %sent0s) (seq %rx %sent0))
        (%ct0 (bedrock tx_close_conn %tx1))
        (%cr0 (bedrock rx_close_conn %rxs))
        (results %sent0s %ct0 %cr0))
      (arm 1 (%e)
        (%b (inject (sum () ((cap conn) i64)) 1 %c %e))
        (%o1 (inject (sum () ((cap tx:conn) i64)) 0))
        (%o2 (inject (sum () ((cap rx:conn) i64)) 0))
        (results %b %o1 %o2))))
  (results %s1 %sent %ct %cr))"#;

#[test]
fn an_unknown_token_is_ebadf_and_comes_back() {
    let args = vec![
        HostArg::Cap(ResourceId::Sched),
        HostArg::Cap(ResourceId::Conn),
    ];
    let (r, h) = run_both(EBADF_SRC, args, RecordingHost::default, &Lib::default());
    assert_eq!(
        sum_of(&r[1]),
        (
            1,
            vec![HostResult::Cap(ResourceId::Conn), HostResult::I64(EBADF)]
        )
    );
    assert!(h.carry_chans[0].queue.is_empty());
}

// ---- a task's carrying end is reclaimed ------------------------------------------------------

/// A task that returns its `Tx:conn` unused: the host reclaims it.
const TASK_RETURNS_TX: &str = r#"(program [sched] ((%tx (cap tx:conn))) -> ((cap tx:conn))
  (results %tx))"#;

fn reclaim_root(task_hex: &str) -> String {
    format!(
        r#"(program [sched] ((%s (cap sched))) -> ((cap sched) (sum () ((cap tx:conn) i64)) (sum (bytes (cap conn)) (i64)) (sum () ((cap rx:conn) i64)))
  ((%s1 %ch) (bedrock chan_new_conn %s))
  ((%s3 %sp %got %rc)
    (match %ch
      (arm 0 (%tx %rx)
        ((%s2 %sp0) (spawn #{task_hex} [sched] ((cap tx:conn)) %s1 %tx))
        ((%sp1 %rx1) (seq %sp0 %rx))
        ((%rx2 %got0) (bedrock chan_recv_conn %rx1))
        (%rc0 (bedrock rx_close_conn %rx2))
        (results %s2 %sp1 %got0 %rc0))
      (arm 1 (%e)
        (%no (inject (sum () ((cap tx:conn) i64)) 0))
        (%ng (inject (sum (bytes (cap conn)) (i64)) 1 %e))
        (%nr (inject (sum () ((cap rx:conn) i64)) 0))
        (results %s1 %no %ng %nr))))
  (results %s3 %sp %got %rc))"#
    )
}

#[test]
fn a_tasks_returned_carrying_end_is_reclaimed() {
    let mut lib = Lib::default();
    let hex = lib.add(TASK_RETURNS_TX);
    let args = vec![HostArg::Cap(ResourceId::Sched)];
    let (r, h) = run_both(&reclaim_root(&hex), args, RecordingHost::default, &lib);
    assert_eq!(tag(&r[1]), 0, "the task started");
    assert_eq!(
        sum_of(&r[2]),
        (1, vec![HostResult::I64(EPIPE)]),
        "the reclaimed Tx:conn ended the stream"
    );
    assert_eq!(h.reclaimed.len(), 1);
    assert_eq!(h.reclaimed[0].0, ResourceId::TxOf(Carry::Conn));
    assert!(h.task_failures.is_empty(), "{:?}", h.task_failures);
}

// ---- RecordingHost directly: listener and file state move; errors ---------------------------

#[test]
fn recording_host_moves_listener_and_file_state() {
    let mut h = RecordingHost::default();
    // A listener with one pending connection travels; the receiver accepts it.
    let (ok, port, _) = h.net_listen(1, b"127.0.0.1", 0, 10);
    assert!(ok);
    assert_eq!(h.net_connect(1, b"127.0.0.1", port, 11), (true, 0));
    h.chan_new_carry(Carry::Listener, 2, 20, 21).unwrap();
    assert_eq!(h.chan_send_carry(Carry::Listener, 20, b"l", 10), Ok(()));
    assert!(!h.vnet_listeners.contains_key(&10));
    // Still bound while in flight.
    assert_eq!(h.net_listen(1, b"127.0.0.1", port, 12), (false, 0, 98));
    assert_eq!(
        h.chan_recv_carry(Carry::Listener, 21, 30),
        Ok(b"l".to_vec())
    );
    assert_eq!(h.net_accept(30, 31), (true, 0));
    assert_eq!(h.net_accept(10, 32), (false, 9), "the old token is gone");

    // The wrong kind, or an unknown end, is EBADF; a send after rx_close is EPIPE.
    assert_eq!(h.chan_send_carry(Carry::Conn, 20, b"", 31), Err(EBADF));
    assert_eq!(h.chan_send_carry(Carry::Listener, 99, b"", 30), Err(EBADF));
    assert_eq!(h.chan_send_carry(Carry::Listener, 20, b"", 99), Err(EBADF));
    assert_eq!(h.rx_close_carry(Carry::Listener, 21), Ok(()));
    assert_eq!(h.chan_send_carry(Carry::Listener, 20, b"", 30), Err(EPIPE));
    assert!(
        h.vnet_listeners.contains_key(&30),
        "a failed send keeps the state"
    );

    // A listener dropped with its queue unbinds its port.
    h.chan_new_carry(Carry::Listener, 2, 40, 41).unwrap();
    h.chan_send_carry(Carry::Listener, 40, b"", 30).unwrap();
    h.rx_close_carry(Carry::Listener, 41).unwrap();
    assert!(h.vnet_ports.is_empty());
    assert!(h.net_listen(1, b"127.0.0.1", port, 50).0);

    // A queued child is killed and reaped when its queue drops.
    let mut h = scripted();
    h.proc_spawn(1, 5, EXE, b"", b"").unwrap();
    h.chan_new_carry(Carry::Child, 2, 6, 7).unwrap();
    h.chan_send_carry(Carry::Child, 6, b"", 5).unwrap();
    assert!(h.children.is_empty());
    h.reclaim(&[(ResourceId::RxOf(Carry::Child), 7)]);
    assert_eq!(h.reaped_children.len(), 1);
    assert!(h.reaped_children[0].1.killed);

    // tx_dup counts senders: end of stream only after both are closed.
    let mut h = RecordingHost::default();
    h.chan_new_carry(Carry::File, 1, 2, 3).unwrap();
    h.tx_dup_carry(Carry::File, 2, 4).unwrap();
    h.tx_close_carry(Carry::File, 2).unwrap();
    assert_eq!(h.chan_recv_carry(Carry::File, 3, 9), Err(EDEADLK));
    h.tx_close_carry(Carry::File, 4).unwrap();
    assert_eq!(h.chan_recv_carry(Carry::File, 3, 9), Err(EPIPE));
    assert_eq!(h.tx_close_carry(Carry::File, 4), Err(EBADF));
    // chan_send_after: EINVAL for a negative delay, EBADF for an unknown Tx.
    h.chan_new(1, 10, 11).unwrap();
    assert_eq!(h.chan_send_after(1, -5, b"", 10), Err(EINVAL));
    assert_eq!(h.chan_send_after(1, 5, b"", 99), Err(EBADF));
    assert_eq!(h.chan_send_after(1, 5, b"x", 10), Ok(()));
    assert_eq!(h.chan_recv(11), Ok(b"x".to_vec()));
    assert_eq!(h.chan_recv(11), Err(EPIPE));
}

// ---- rx_dup on the recording host -----------------------------------------------------------

/// `rx_dup` and `rx_dup_F` count receivers: the queue survives until the last receiver is
/// closed, then it is reclaimed. Two receivers share one FIFO-unicast queue.
#[test]
fn rx_dup_counts_receivers_and_clears_only_on_the_last_close() {
    let mut h = RecordingHost::default();
    h.chan_new(1, 10, 11).unwrap();
    h.rx_dup(11, 12).unwrap();
    assert_eq!(h.chans[0].live_rx, 2);
    // One queue, two receivers.
    h.chan_send(10, b"a").unwrap();
    h.chan_send(10, b"b").unwrap();
    assert_eq!(h.chan_recv(11).unwrap(), b"a");
    assert_eq!(h.chan_recv(12).unwrap(), b"b");
    // The queue survives one receiver closing.
    h.chan_send(10, b"c").unwrap();
    h.rx_close(11).unwrap();
    assert_eq!(h.chans[0].live_rx, 1);
    assert!(
        !h.chans[0].queue.is_empty(),
        "queue survives while a receiver remains"
    );
    assert_eq!(h.chan_recv(12).unwrap(), b"c");
    // The last close drains the queue.
    h.chan_send(10, b"d").unwrap();
    h.rx_close(12).unwrap();
    assert_eq!(h.chans[0].live_rx, 0);
    assert!(
        h.chans[0].queue.is_empty(),
        "the last receiver close drains the queue"
    );
    assert_eq!(h.rx_dup(10, 99), Err(EBADF));
    assert_eq!(h.rx_dup(99, 13), Err(EBADF));

    // Carrying channels count receivers the same way.
    h.chan_new_carry(Carry::Conn, 2, 20, 21).unwrap();
    h.rx_dup_carry(Carry::Conn, 21, 22).unwrap();
    assert_eq!(h.carry_chans[0].live_rx, 2);
    assert_eq!(h.rx_dup_carry(Carry::Listener, 21, 23), Err(EBADF));
    h.rx_close_carry(Carry::Conn, 21).unwrap();
    assert_eq!(h.carry_chans[0].live_rx, 1);
    h.rx_close_carry(Carry::Conn, 22).unwrap();
    assert_eq!(h.carry_chans[0].live_rx, 0);
    assert!(h.carry_chans[0].queue.is_empty());
}
