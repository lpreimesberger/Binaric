//! v0.14 phase 2b: carrying channels (`Tx:F`/`Rx:F`, `rx_dup_F`) and typed channels
//! (`Tx<T>`/`Rx<T>`) on the `#![no_std]` VM, on the same queue as the `Bytes` channels. A cap
//! sent on a channel keeps its token and moves, on the ledger, from the sending task to the
//! channel and then to whoever receives it; if the queue is dropped first it is reclaimed.
//! Programs whose outcome does not depend on the schedule are also run on the std BIRC VM over
//! `RecordingHost` and must give the same results.

use binaric::bytecode::{compile_to_bytecode, vm_exec};
use binaric::embed_demo::embed_outputs_to_host;
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::interp::{HostArg, HostResult, InterpError, RecordingHost, SubgraphResolver};
use binaric::ir::{ResourceId, SubgraphHash};
use binaric::sexpr::parse_program;
use binaric_embed::{
    vm_exec as embed_exec, EmbedError, EmbedHost, HostArg as EArg, ResourceId as ERes,
    SliceResolver, VmScratch, XipImage,
};
use std::collections::HashMap;

const EPIPE: i64 = 32;
const EDEADLK: i64 = 35;

// ---- host and runners ------------------------------------------------------------------------

/// Embed host that records what the VM tells it: stdout lines, caps it was asked to close
/// (`cap_close`, a program using a cap) and caps it was handed back (`reclaim`, a cap nobody
/// holds any more), and failed tasks.
#[derive(Default)]
struct DevHost {
    lines: Vec<String>,
    closed: Vec<ERes>,
    reclaimed: Vec<ERes>,
    failures: Vec<(u32, EmbedError)>,
}

impl EmbedHost for DevHost {
    fn stdout_write(&mut self, msg: &str) {
        self.lines.push(msg.to_string());
    }
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
    fn cap_close(&mut self, resource: ERes, _token_id: u64) -> (bool, i64) {
        self.closed.push(resource);
        (true, 0)
    }
    fn reclaim(&mut self, resource: ERes, _token_id: u64) {
        self.reclaimed.push(resource);
    }
    fn task_failed(&mut self, seq: u32, err: EmbedError) {
        self.failures.push((seq, err));
    }
}

#[derive(Default)]
struct Lib(HashMap<SubgraphHash, CommittedProgram>);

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

fn hex(src: &str) -> String {
    SubgraphHash(commit(src).hash).to_hex()
}

fn exec_bytes(src: &str) -> Vec<u8> {
    compile_to_bytecode(&commit(src)).to_exec_bytes()
}

struct Run {
    res: Result<Vec<HostResult>, EmbedError>,
    host: DevHost,
}

/// Runs `root` (with subgraphs `libs`) on the device VM. Each task owns an eighth of the
/// `REGS` registers and the `STR` arena bytes.
fn run_in<const REGS: usize, const STR: usize>(
    root: &str,
    libs: &[String],
    eargs: &[EArg<'_>],
    fuel: u64,
) -> Run {
    let lib_bytes: Vec<Vec<u8>> = libs.iter().map(|s| exec_bytes(s)).collect();
    let xips: Vec<XipImage<'_>> = lib_bytes
        .iter()
        .map(|b| XipImage::validate(b, u64::MAX).expect("embed accepts the library image"))
        .collect();
    let bytes = exec_bytes(root);
    let xip = XipImage::validate(&bytes, u64::MAX).expect("embed accepts the root image");
    let mut scratch: VmScratch<REGS, STR> = VmScratch::new();
    let mut host = DevHost::default();
    let res = embed_exec(
        &xip,
        eargs,
        &mut host,
        &SliceResolver(&xips),
        &mut scratch,
        fuel,
    )
    .map(|outs| embed_outputs_to_host(&xip, &outs).expect("outputs convert"));
    Run { res, host }
}

fn run(root: &str, libs: &[String], eargs: &[EArg<'_>]) -> Run {
    run_in::<256, 2048>(root, libs, eargs, 100_000)
}

fn run_std(
    root: &str,
    libs: &[String],
    args: Vec<HostArg>,
) -> (
    Result<Vec<HostResult>, binaric::bytecode::VmError>,
    RecordingHost,
) {
    let mut map = Lib::default();
    for src in libs {
        let p = commit(src);
        map.0.insert(SubgraphHash(p.hash), p);
    }
    let mut rec = RecordingHost::default();
    let r = vm_exec(
        &compile_to_bytecode(&commit(root)),
        args,
        &mut rec,
        &map,
        100_000,
    );
    (r, rec)
}

fn sum_of(r: &HostResult) -> (u16, Vec<HostResult>) {
    match r {
        HostResult::Sum { tag, fields, .. } => (*tag, fields.clone()),
        other => panic!("expected a sum, got {other:?}"),
    }
}

fn bytes_of(r: &HostResult) -> Vec<u8> {
    match r {
        HostResult::Bytes(b) => b.clone(),
        o => panic!("not bytes: {o:?}"),
    }
}

fn int(r: &HostResult) -> i64 {
    match r {
        HostResult::I64(v) => *v,
        o => panic!("not an i64: {o:?}"),
    }
}

fn sched() -> [EArg<'static>; 1] {
    [EArg::Cap(ERes::Sched)]
}

// ---- single-task programs the std engines also run: same results -----------------------------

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

const COPY_LIFECYCLE_SRC: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) bool i64 bool i64 bool i64 (sum () ((cap (tx_t i64)) i64)) (sum () ((cap (tx_t i64)) i64)) (sum () ((cap (rx_t i64)) i64)) (sum () ((cap (rx_t i64)) i64)))
  ((%s1 %ch) (typed chan_new_t i64 %s))
  ((%ok0 %v0 %ok1 %v1 %ok2 %e2 %tc1 %tcd %rc1 %rcd)
    (match %ch
      (arm 0 (%tx %rx)
        ((%tx1 %dtx) (typed tx_dup_t i64 %tx))
        ((%rx1 %drx) (typed rx_dup_t i64 %rx))
        (%k10 (const i64 10))
        ((%tx2 %_sok0 %_serr0) (typed chan_send_t i64 %tx1 %k10))
        ((%tx2s %dtxs %rx1s %drxs) (seq %tx2 %dtx %rx1 %drx))
        (%tcd0
          (match %dtxs
            (arm 0 (%txd)
              (%k20 (const i64 20))
              ((%txd1 %_sok1 %_serr1) (typed chan_send_t i64 %txd %k20))
              (%c (typed tx_close_t i64 %txd1))
              (results %c))
            (arm 1 (%_ed)
              (%nc (inject (sum () ((cap (tx_t i64)) i64)) 0))
              (results %nc))))
        ((%tx3 %tcd1 %rx2 %drx2) (seq %tx2s %tcd0 %rx1s %drxs))
        (%tc10 (typed tx_close_t i64 %tx3))
        ((%rx3 %_tc1_keep %_tcd_keep) (seq %rx2 %tc10 %tcd1))
        ((%rx4 %a_ok0 %a_v0 %_ae0) (typed chan_recv_t i64 %rx3))
        ((%rx4s %drx3) (seq %rx4 %drx2))
        ((%a_ok1 %a_v1 %rcd0)
          (match %drx3
            (arm 0 (%rxd)
              ((%rxd1 %b_ok %b_v %_be) (typed chan_recv_t i64 %rxd))
              (%rcb (typed rx_close_t i64 %rxd1))
              (results %b_ok %b_v %rcb))
            (arm 1 (%_er)
              (%bf (const bool false))
              (%iz (const i64 0))
              (%nrc (inject (sum () ((cap (rx_t i64)) i64)) 0))
              (results %bf %iz %nrc))))
        ((%rx5 %rcd1) (seq %rx4s %rcd0))
        ((%rx6 %a_ok2 %_av2 %a_e2) (typed chan_recv_t i64 %rx5))
        (%rc10 (typed rx_close_t i64 %rx6))
        (results %a_ok0 %a_v0 %a_ok1 %a_v1 %a_ok2 %a_e2 %_tc1_keep %_tcd_keep %rc10 %rcd1))
      (arm 1 (%err)
        (%bf (const bool false))
        (%iz (const i64 0))
        (%nt1 (inject (sum () ((cap (tx_t i64)) i64)) 0))
        (%nt2 (inject (sum () ((cap (tx_t i64)) i64)) 0))
        (%nr1 (inject (sum () ((cap (rx_t i64)) i64)) 0))
        (%nr2 (inject (sum () ((cap (rx_t i64)) i64)) 0))
        (results %bf %iz %bf %iz %bf %err %nt1 %nt2 %nr1 %nr2))))
  (results %s1 %ok0 %v0 %ok1 %v1 %ok2 %e2 %tc1 %tcd %rc1 %rcd))"#;

const LINEAR_FANIN_SRC: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64 bytes bytes (sum () ((cap tx) i64)) (sum () ((cap tx) i64)) (sum () ((cap tx) i64)) (sum () ((cap tx) i64)) (sum () ((cap rx) i64)) (sum () ((cap (tx_t (sum ((cap tx)) (i64)))) i64)) (sum () ((cap (rx_t (sum ((cap tx)) (i64)))) i64)))
  ((%s1 %ich) (bedrock chan_new %s))
  ((%s2 %tch) (typed chan_new_t (sum ((cap tx)) (i64)) %s1))
  ((%stop %m0 %m1 %itc0 %itc1 %itc2 %itc3 %irc %ttc %trc)
    (match %ich
      (arm 0 (%itx %irx)
        ((%o_stop %o_m0 %o_m1 %o_c0 %o_c1 %o_c2 %o_c3 %o_irc %o_ttc %o_trc)
          (match %tch
            (arm 0 (%ttx %trx)
              (%ab (const bytes #x"6162"))
              ((%itx1 %_ab_ok %_ab_err) (bedrock chan_send %itx %ab))
              (%msg0 (inject (sum ((cap tx)) (i64)) 0 %itx1))
              ((%ttx1 %hs0) (typed chan_send_t (sum ((cap tx)) (i64)) %ttx %msg0))
              (%c_send0
                (match %hs0
                  (arm 0 () (%nc (inject (sum () ((cap tx) i64)) 0)) (results %nc))
                  (arm 1 (%ret0 %_se0)
                    (%cf
                      (match %ret0
                        (arm 0 (%leak_tx0)
                          (%xc (bedrock tx_close %leak_tx0))
                          (results %xc))
                        (arm 1 (%_sn0)
                          (%nc (inject (sum () ((cap tx) i64)) 0))
                          (results %nc))))
                    (results %cf))))
              (%k99 (const i64 99))
              (%msg1 (inject (sum ((cap tx)) (i64)) 1 %k99))
              ((%ttx2 %hs1) (typed chan_send_t (sum ((cap tx)) (i64)) %ttx1 %msg1))
              (%c_send1
                (match %hs1
                  (arm 0 () (%nc (inject (sum () ((cap tx) i64)) 0)) (results %nc))
                  (arm 1 (%ret1 %_se1)
                    (%cf
                      (match %ret1
                        (arm 0 (%leak_tx1)
                          (%xc (bedrock tx_close %leak_tx1))
                          (results %xc))
                        (arm 1 (%_sn1)
                          (%nc (inject (sum () ((cap tx) i64)) 0))
                          (results %nc))))
                    (results %cf))))
              ((%ttx_s %trx_s %c_send0_s %c_send1_s) (seq %ttx2 %trx %c_send0 %c_send1))
              ((%trx1 %got0) (typed chan_recv_t (sum ((cap tx)) (i64)) %trx_s))
              (%c_recv0
                (match %got0
                  (arm 0 (%val0)
                    (%c_inner
                      (match %val0
                        (arm 0 (%rec_tx)
                          (%cd (const bytes #x"6364"))
                          ((%rec_tx1 %_cd_ok %_cd_err) (bedrock chan_send %rec_tx %cd))
                          (%xc (bedrock tx_close %rec_tx1))
                          (results %xc))
                        (arm 1 (%_unexpected)
                          (%nc (inject (sum () ((cap tx) i64)) 0))
                          (results %nc))))
                    (results %c_inner))
                  (arm 1 (%_re0)
                    (%nc (inject (sum () ((cap tx) i64)) 0))
                    (results %nc))))
              ((%trx2 %got1) (typed chan_recv_t (sum ((cap tx)) (i64)) %trx1))
              ((%stop_val %c_recv1)
                (match %got1
                  (arm 0 (%val1)
                    ((%sv %cv)
                      (match %val1
                        (arm 0 (%leak_tx2)
                          (%iz (const i64 -1))
                          (%xc (bedrock tx_close %leak_tx2))
                          (results %iz %xc))
                        (arm 1 (%k)
                          (%nc (inject (sum () ((cap tx) i64)) 0))
                          (results %k %nc))))
                    (results %sv %cv))
                  (arm 1 (%re1)
                    (%nc (inject (sum () ((cap tx) i64)) 0))
                    (results %re1 %nc))))
              ((%irx_s %c_recv0_s) (seq %irx %c_recv0))
              ((%irx1 %_ok0 %d0 %_ie0) (bedrock chan_recv %irx_s))
              ((%irx2 %_ok1 %d1 %_ie1) (bedrock chan_recv %irx1))
              (%irc0 (bedrock rx_close %irx2))
              (%ttc0 (typed tx_close_t (sum ((cap tx)) (i64)) %ttx_s))
              (%trc0 (typed rx_close_t (sum ((cap tx)) (i64)) %trx2))
              (results %stop_val %d0 %d1 %c_send0_s %c_send1_s %c_recv0_s %c_recv1 %irc0 %ttc0 %trc0))
            (arm 1 (%te)
              (%cit (bedrock tx_close %itx))
              (%cir (bedrock rx_close %irx))
              (%nb (const bytes #x""))
              (%ntx0 (inject (sum () ((cap tx) i64)) 0))
              (%ntx1 (inject (sum () ((cap tx) i64)) 0))
              (%ntx2 (inject (sum () ((cap tx) i64)) 0))
              (%ntt (inject (sum () ((cap (tx_t (sum ((cap tx)) (i64)))) i64)) 0))
              (%ntr (inject (sum () ((cap (rx_t (sum ((cap tx)) (i64)))) i64)) 0))
              (results %te %nb %nb %cit %ntx0 %ntx1 %ntx2 %cir %ntt %ntr))))
        (results %o_stop %o_m0 %o_m1 %o_c0 %o_c1 %o_c2 %o_c3 %o_irc %o_ttc %o_trc))
      (arm 1 (%ie)
        ((%d0 %d1 %d2 %d3 %d4 %d5 %d6 %d7 %d8 %d9)
          (match %tch
            (arm 0 (%ttx %trx)
              (%ttc (typed tx_close_t (sum ((cap tx)) (i64)) %ttx))
              (%trc (typed rx_close_t (sum ((cap tx)) (i64)) %trx))
              (%nb (const bytes #x""))
              (%ntx0 (inject (sum () ((cap tx) i64)) 0))
              (%ntx1 (inject (sum () ((cap tx) i64)) 0))
              (%ntx2 (inject (sum () ((cap tx) i64)) 0))
              (%ntx3 (inject (sum () ((cap tx) i64)) 0))
              (%nrx (inject (sum () ((cap rx) i64)) 0))
              (results %ie %nb %nb %ntx0 %ntx1 %ntx2 %ntx3 %nrx %ttc %trc))
            (arm 1 (%_te)
              (%nb (const bytes #x""))
              (%ntx0 (inject (sum () ((cap tx) i64)) 0))
              (%ntx1 (inject (sum () ((cap tx) i64)) 0))
              (%ntx2 (inject (sum () ((cap tx) i64)) 0))
              (%ntx3 (inject (sum () ((cap tx) i64)) 0))
              (%nrx (inject (sum () ((cap rx) i64)) 0))
              (%ntt (inject (sum () ((cap (tx_t (sum ((cap tx)) (i64)))) i64)) 0))
              (%ntr (inject (sum () ((cap (rx_t (sum ((cap tx)) (i64)))) i64)) 0))
              (results %ie %nb %nb %ntx0 %ntx1 %ntx2 %ntx3 %nrx %ntt %ntr))))
        (results %d0 %d1 %d2 %d3 %d4 %d5 %d6 %d7 %d8 %d9))))
  (results %s2 %stop %m0 %m1 %itc0 %itc1 %itc2 %itc3 %irc %ttc %trc))"#;

/// A program run on the device and on std BIRC (`RecordingHost`) with the same results.
fn same_as_std(src: &str, args: &[ResourceId], eargs: &[EArg<'_>]) -> Vec<HostResult> {
    let dev = run(src, &[], eargs);
    let (std_res, _) = run_std(
        src,
        &[],
        args.iter().map(|r| HostArg::Cap(r.clone())).collect(),
    );
    let got = dev.res.expect("device run");
    assert_eq!(got, std_res.expect("std run"), "device != std");
    assert!(dev.host.failures.is_empty());
    got
}

#[test]
fn a_request_carries_its_reply_tx_inline() {
    let r = same_as_std(REQUEST_SRC, &[ResourceId::Sched], &sched());
    assert_eq!(bytes_of(&r[4]), b"re:req");
    assert_eq!(int(&r[6]), EPIPE, "the only reply Tx is closed");
}

#[test]
fn carrying_end_of_stream_and_deadlock_match_std() {
    let r = same_as_std(EOS_SRC, &[ResourceId::Sched], &sched());
    assert_eq!(sum_of(&r[1]), (1, vec![HostResult::I64(EDEADLK)]));
    assert_eq!(sum_of(&r[2]), (1, vec![HostResult::I64(EPIPE)]));
}

#[test]
fn a_copy_typed_channel_lifecycle_matches_std() {
    let r = same_as_std(COPY_LIFECYCLE_SRC, &[ResourceId::Sched], &sched());
    assert_eq!(r[2], HostResult::I64(10));
    assert_eq!(r[4], HostResult::I64(20));
    assert_eq!(r[6], HostResult::I64(EPIPE));
}

#[test]
fn a_linear_sum_message_carrying_a_tx_matches_std() {
    let r = same_as_std(LINEAR_FANIN_SRC, &[ResourceId::Sched], &sched());
    assert_eq!(int(&r[1]), 99, "the control arm");
    assert_eq!(bytes_of(&r[2]), b"ab");
    assert_eq!(bytes_of(&r[3]), b"cd");
}

// ---- tasks over carrying channels (device only: std runs a task inline at `spawn`) -----------

fn dev(root: &str, libs: &[&str], eargs: &[EArg<'_>]) -> Run {
    let libs: Vec<String> = libs.iter().map(|s| s.to_string()).collect();
    run(root, &libs, eargs)
}

/// The server of a `Tx:tx` request queue: takes one request (bytes + the reply Tx), answers
/// `re:` + the request on the reply Tx, closes it, and closes the queue.
const SERVER_SRC: &str = r#"(program [sched] ((%qrx (cap rx:tx))) -> ((sum () ((cap tx) i64)) (sum () ((cap rx:tx) i64)))
  ((%qrx1 %got) (bedrock chan_recv_tx %qrx))
  ((%tc) (match %got
    (arm 0 (%b %t)
      (%pre (const bytes #x"72653a"))
      (%msg (prim bytes_concat %pre %b))
      ((%t1 %ok %se) (bedrock chan_send %t %msg))
      (%tc1 (bedrock tx_close %t1))
      (results %tc1))
    (arm 1 (%ge)
      (%tc0 (inject (sum () ((cap tx) i64)) 0))
      (results %tc0))))
  (%qc (bedrock rx_close_tx %qrx1))
  (results %tc %qc))"#;

/// Root: a reply channel and a request queue (`Tx:tx`); the request carries the reply Tx; the
/// server task is spawned with the queue's Rx; the root then reads the reply (and the end of
/// stream that follows once the server has closed its Tx). Every failure arm hands back a
/// dummy so the result types agree.
fn request_root() -> String {
    format!(
        r#"(program [sched] ((%s (cap sched))) -> ((cap sched) bytes i64 (sum () ((cap tx:tx) i64)) (sum () ((cap rx) i64)) (sum () ((cap rx:tx) i64)) (sum () ((cap tx) i64)))
  ((%s1 %rch) (bedrock chan_new %s))
  ((%s9 %m1 %e2 %cqt %crr %sp9 %cx)
    (match %rch
      (arm 0 (%rtx %rrx)
        ((%s3 %qch) (bedrock chan_new_tx %s1))
        ((%s8 %mm %ee %cqt1 %crr1 %sp1 %cx1)
          (match %qch
            (arm 0 (%qtx %qrx)
              (%req (const bytes #x"726571"))
              ((%qtx1 %sent) (bedrock chan_send_tx %qtx %req %rtx))
              ((%s4 %sp) (spawn #{} [sched] ((cap rx:tx)) %s3 %qrx))
              ((%s5 %rrx0 %qtx2 %sent2 %sp2) (seq %s4 %rrx %qtx1 %sent %sp))
              ((%rrx1 %k1 %mm1 %xx1) (bedrock chan_recv %rrx0))
              ((%rrx2 %k2 %mm2 %xx2) (bedrock chan_recv %rrx1))
              ((%cx2) (match %sent2
                (arm 0 () (%d (inject (sum () ((cap tx) i64)) 0)) (results %d))
                (arm 1 (%back %be) (%c3 (bedrock tx_close %back)) (results %c3))))
              (%crr2 (bedrock rx_close %rrx2))
              (%cqt2 (bedrock tx_close_tx %qtx2))
              (results %s5 %mm1 %xx2 %cqt2 %crr2 %sp2 %cx2))
            (arm 1 (%qe)
              (%rc (bedrock tx_close %rtx))
              (%rr (bedrock rx_close %rrx))
              (%nb (const bytes #x""))
              (%z (const i64 0))
              (%q1 (inject (sum () ((cap tx:tx) i64)) 0))
              (%q3 (inject (sum () ((cap rx:tx) i64)) 0))
              (results %s3 %nb %z %q1 %rr %q3 %rc))))
        (results %s8 %mm %ee %cqt1 %crr1 %sp1 %cx1))
      (arm 1 (%re)
        (%nb2 (const bytes #x""))
        (%z2 (const i64 0))
        (%q1b (inject (sum () ((cap tx:tx) i64)) 0))
        (%q2b (inject (sum () ((cap rx) i64)) 0))
        (%q3b (inject (sum () ((cap rx:tx) i64)) 0))
        (%q4b (inject (sum () ((cap tx) i64)) 0))
        (results %s1 %nb2 %z2 %q1b %q2b %q3b %q4b))))
  (results %s9 %m1 %e2 %cqt %crr %sp9 %cx))"#,
        hex(SERVER_SRC)
    )
}

#[test]
fn a_task_serves_a_request_that_carries_its_reply_tx() {
    let r = dev(&request_root(), &[SERVER_SRC], &sched());
    let out = r.res.expect("run");
    assert!(r.host.failures.is_empty(), "{:?}", r.host.failures);
    assert_eq!(bytes_of(&out[1]), b"re:req");
    assert_eq!(int(&out[2]), EPIPE, "the server closed the only reply Tx");
}

/// Receives one file on a `Rx:file`, prints `label` + the name that came with it, and closes
/// the file (a use of the cap the receiving task now owns).
fn file_worker(label: &str) -> String {
    format!(
        r#"(program [fs io sched] ((%rx (cap rx:file)) (%o (cap stdout))) -> ((sum () ((cap file) i64)) (sum () ((cap rx:file) i64)) (cap stdout))
  ((%rx1 %got) (bedrock chan_recv_file %rx))
  ((%fc %o2) (match %got
    (arm 0 (%b %f)
      ((%okb %s) (prim str_from_bytes %b))
      (%l (const str "{label}"))
      (%m (prim str_concat %l %s))
      (%o1 (bedrock stdout_write %o %m))
      (%c (bedrock fs_close %f))
      (results %c %o1))
    (arm 1 (%e)
      (%d (inject (sum () ((cap file) i64)) 0))
      (results %d %o))))
  (%rc (bedrock rx_close_file %rx1))
  (results %fc %rc %o2))"#
    )
}

#[test]
fn a_file_moves_through_a_tx_file_and_is_used_by_the_receiving_task() {
    let w = file_worker("got:");
    let root = format!(
        r#"(program [fs io sched] ((%s (cap sched)) (%f (cap file)) (%o (cap stdout))) -> ((cap sched) (sum () ((cap file) i64)) (sum () ((cap tx:file) i64)) (sum () ((cap rx:file) (cap stdout) i64)) (sum () ((cap stdout) i64)))
  ((%s1 %ch) (bedrock chan_new_file %s))
  ((%s9 %sent %cl %sp %so) (match %ch
    (arm 0 (%tx %rx)
      (%nm (const bytes #x"6162"))
      ((%tx1 %sent1) (bedrock chan_send_file %tx %nm %f))
      ((%s2 %sp1) (spawn #{} [fs io sched] ((cap rx:file) (cap stdout)) %s1 %rx %o))
      ((%s3 %tx2 %sent2 %sp2) (seq %s2 %tx1 %sent1 %sp1))
      (%cl1 (bedrock tx_close_file %tx2))
      (%so0 (inject (sum () ((cap stdout) i64)) 0))
      (results %s3 %sent2 %cl1 %sp2 %so0))
    (arm 1 (%e)
      (%fb (inject (sum () ((cap file) i64)) 1 %f %e))
      (%c0 (inject (sum () ((cap tx:file) i64)) 0))
      (%s0 (inject (sum () ((cap rx:file) (cap stdout) i64)) 0))
      (%so1 (inject (sum () ((cap stdout) i64)) 1 %o %e))
      (results %s1 %fb %c0 %s0 %so1))))
  (results %s9 %sent %cl %sp %so))"#,
        hex(&w)
    );
    let eargs = [
        EArg::Cap(ERes::Sched),
        EArg::Cap(ERes::File),
        EArg::Cap(ERes::Stdout),
    ];
    let r = dev(&root, &[&w], &eargs);
    r.res.expect("run");
    assert!(r.host.failures.is_empty(), "{:?}", r.host.failures);
    assert_eq!(r.host.lines, vec!["got:ab"]);
    assert_eq!(
        r.host.closed,
        vec![ERes::File],
        "the receiver used the file"
    );
    // (The task's returned stdout is reclaimed at its end; the file is not.)
    assert!(
        !r.host.reclaimed.contains(&ERes::File),
        "{:?}",
        r.host.reclaimed
    );
}

#[test]
fn rx_dup_file_workers_share_one_queue_each_file_goes_to_one_worker() {
    let (w1, w2) = (file_worker("w1:"), file_worker("w2:"));
    let sp_ty = "(sum () ((cap rx:file) (cap stdout) i64))";
    let root = format!(
        r#"(program [fs io sched] ((%s (cap sched)) (%f1 (cap file)) (%f2 (cap file)) (%o1 (cap stdout)) (%o2 (cap stdout))) -> ((cap sched) (sum () ((cap file) i64)) (sum () ((cap file) i64)) (sum () ((cap tx:file) i64)) {sp_ty} {sp_ty} (sum () ((cap stdout) i64)) (sum () ((cap stdout) i64)) (sum () ((cap rx:file) i64)))
  ((%s1 %ch) (bedrock chan_new_file %s))
  ((%r0 %r1 %r2 %r3 %r4 %r5 %r6 %r7 %r8) (match %ch
    (arm 0 (%tx %rx)
      ((%rxo %dup) (bedrock rx_dup_file %rx))
      ((%q0 %q1 %q2 %q3 %q4 %q5 %q6 %q7 %q8) (match %dup
        (arm 0 (%rxd)
          ((%s2 %p1) (spawn #{h1} [fs io sched] ((cap rx:file) (cap stdout)) %s1 %rxo %o1))
          ((%s3 %p2) (spawn #{h2} [fs io sched] ((cap rx:file) (cap stdout)) %s2 %rxd %o2))
          (%n1 (const bytes #x"61"))
          (%n2 (const bytes #x"62"))
          ((%tx1 %se1) (bedrock chan_send_file %tx %n1 %f1))
          ((%tx2 %se2) (bedrock chan_send_file %tx1 %n2 %f2))
          (%cl (bedrock tx_close_file %tx2))
          (%so0 (inject (sum () ((cap stdout) i64)) 0))
          (%so0b (inject (sum () ((cap stdout) i64)) 0))
          (%rd0 (inject (sum () ((cap rx:file) i64)) 0))
          (results %s3 %se1 %se2 %cl %p1 %p2 %so0 %so0b %rd0))
        (arm 1 (%de)
          (%a1 (inject (sum () ((cap file) i64)) 1 %f1 %de))
          (%a2 (inject (sum () ((cap file) i64)) 1 %f2 %de))
          (%p0 (inject {sp_ty} 0))
          (%p0b (inject {sp_ty} 0))
          (%sa (inject (sum () ((cap stdout) i64)) 1 %o1 %de))
          (%sb (inject (sum () ((cap stdout) i64)) 1 %o2 %de))
          (%rr (bedrock rx_close_file %rxo))
          (%tc (bedrock tx_close_file %tx))
          (results %s1 %a1 %a2 %tc %p0 %p0b %sa %sb %rr))))
      (results %q0 %q1 %q2 %q3 %q4 %q5 %q6 %q7 %q8))
    (arm 1 (%e)
      (%a1 (inject (sum () ((cap file) i64)) 1 %f1 %e))
      (%a2 (inject (sum () ((cap file) i64)) 1 %f2 %e))
      (%c0 (inject (sum () ((cap tx:file) i64)) 0))
      (%p0 (inject {sp_ty} 0))
      (%p0b (inject {sp_ty} 0))
      (%sa (inject (sum () ((cap stdout) i64)) 1 %o1 %e))
      (%sb (inject (sum () ((cap stdout) i64)) 1 %o2 %e))
      (%rd0 (inject (sum () ((cap rx:file) i64)) 0))
      (results %s1 %a1 %a2 %c0 %p0 %p0b %sa %sb %rd0))))
  (results %r0 %r1 %r2 %r3 %r4 %r5 %r6 %r7 %r8))"#,
        h1 = hex(&w1),
        h2 = hex(&w2)
    );
    let eargs = [
        EArg::Cap(ERes::Sched),
        EArg::Cap(ERes::File),
        EArg::Cap(ERes::File),
        EArg::Cap(ERes::Stdout),
        EArg::Cap(ERes::Stdout),
    ];
    let r = dev(&root, &[&w1, &w2], &eargs);
    r.res.expect("run");
    assert!(r.host.failures.is_empty(), "{:?}", r.host.failures);
    // The queue hands each file to one worker, in order: the first worker to run takes the first.
    assert_eq!(r.host.lines, vec!["w1:a", "w2:b"]);
    assert_eq!(r.host.closed, vec![ERes::File, ERes::File]);
    assert!(!r.host.reclaimed.contains(&ERes::File));
}

/// Sends a file into a `Tx:file` queue and then closes the only receiver without reading it:
/// the queue is dropped with a cap inside, so the cap goes back to the host (`reclaim`).
#[test]
fn closing_the_last_rx_reclaims_the_caps_still_queued() {
    let root = r#"(program [fs sched] ((%s (cap sched)) (%f (cap file))) -> ((cap sched) (sum () ((cap file) i64)) (sum () ((cap tx:file) i64)) (sum () ((cap rx:file) i64)))
  ((%s1 %ch) (bedrock chan_new_file %s))
  ((%s9 %sent %c1 %c2) (match %ch
    (arm 0 (%tx %rx)
      (%nm (const bytes #x"6162"))
      ((%tx1 %sent1) (bedrock chan_send_file %tx %nm %f))
      (%cl1 (bedrock tx_close_file %tx1))
      ((%rxs %cl1s) (seq %rx %cl1))
      (%cl2 (bedrock rx_close_file %rxs))
      (results %s1 %sent1 %cl1s %cl2))
    (arm 1 (%e)
      (%fb (inject (sum () ((cap file) i64)) 1 %f %e))
      (%d1 (inject (sum () ((cap tx:file) i64)) 0))
      (%d2 (inject (sum () ((cap rx:file) i64)) 0))
      (results %s1 %fb %d1 %d2))))
  (results %s9 %sent %c1 %c2))"#;
    let eargs = [EArg::Cap(ERes::Sched), EArg::Cap(ERes::File)];
    let r = dev(root, &[], &eargs);
    r.res.expect("run");
    assert_eq!(
        (&r.host.reclaimed, &r.host.closed),
        (&vec![ERes::File], &vec![])
    );
    assert!(r.host.closed.is_empty(), "nobody used the file");
}

/// Caps still queued when the run ends are reclaimed too, and the ledger balances.
#[test]
fn caps_still_queued_at_the_end_of_the_run_are_reclaimed() {
    let root = r#"(program [fs sched] ((%s (cap sched)) (%f (cap file))) -> ((cap sched) (sum () ((cap file) i64)) (sum () ((cap tx:file) i64)) (sum ((cap rx:file)) (i64)))
  ((%s1 %ch) (bedrock chan_new_file %s))
  ((%s9 %sent %c1 %held) (match %ch
    (arm 0 (%tx %rx)
      (%nm (const bytes #x"6162"))
      ((%tx1 %sent1) (bedrock chan_send_file %tx %nm %f))
      (%cl1 (bedrock tx_close_file %tx1))
      (%h (inject (sum ((cap rx:file)) (i64)) 0 %rx))
      (results %s1 %sent1 %cl1 %h))
    (arm 1 (%e)
      (%fb (inject (sum () ((cap file) i64)) 1 %f %e))
      (%d1 (inject (sum () ((cap tx:file) i64)) 0))
      (%h2 (inject (sum ((cap rx:file)) (i64)) 1 %e))
      (results %s1 %fb %d1 %h2))))
  (results %s9 %sent %c1 %held))"#;
    let eargs = [EArg::Cap(ERes::Sched), EArg::Cap(ERes::File)];
    let r = dev(root, &[], &eargs);
    r.res.expect("run");
    assert!(
        r.host.reclaimed.contains(&ERes::File),
        "{:?}",
        r.host.reclaimed
    );
}

/// A `Tx` queued on a `Tx:tx` channel whose last receiver goes away is closed with the queue,
/// so the reader of the Bytes channel sees end of stream (`EPIPE`), neither a hang nor
/// `EDEADLK`. The std engines agree.
#[test]
fn a_queued_tx_counts_as_closed_when_its_queue_is_dropped() {
    let root = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64 (sum () ((cap tx) i64)) (sum () ((cap tx:tx) i64)) (sum () ((cap rx:tx) i64)) (sum () ((cap rx) i64)))
  ((%s1 %rch) (bedrock chan_new %s))
  ((%s9 %err %sent %c1 %c2 %c3) (match %rch
    (arm 0 (%rtx %rrx)
      ((%s2 %qch) (bedrock chan_new_tx %s1))
      ((%s8 %e8 %t8 %c18 %c28 %c38) (match %qch
        (arm 0 (%qtx %qrx)
          (%req (const bytes #x"78"))
          ((%qtx1 %sent1) (bedrock chan_send_tx %qtx %req %rtx))
          (%cl1 (bedrock tx_close_tx %qtx1))
          ((%qrxs %sent1s) (seq %qrx %sent1))
          (%cl2 (bedrock rx_close_tx %qrxs))
          ((%rrx0 %cl2s) (seq %rrx %cl2))
          ((%rrx1 %ok %m %err0) (bedrock chan_recv %rrx0))
          (%cl3 (bedrock rx_close %rrx1))
          (results %s2 %err0 %sent1s %cl1 %cl2s %cl3))
        (arm 1 (%qe)
          (%x1 (bedrock tx_close %rtx))
          (%x2 (bedrock rx_close %rrx))
          (%z (const i64 0))
          (%d1 (inject (sum () ((cap tx:tx) i64)) 0))
          (%d2 (inject (sum () ((cap rx:tx) i64)) 0))
          (results %s2 %z %x1 %d1 %d2 %x2))))
      (results %s8 %e8 %t8 %c18 %c28 %c38))
    (arm 1 (%e)
      (%z (const i64 0))
      (%d0 (inject (sum () ((cap tx) i64)) 0))
      (%d1 (inject (sum () ((cap tx:tx) i64)) 0))
      (%d2 (inject (sum () ((cap rx:tx) i64)) 0))
      (%d3 (inject (sum () ((cap rx) i64)) 0))
      (results %s1 %z %d0 %d1 %d2 %d3))))
  (results %s9 %err %sent %c1 %c2 %c3))"#;
    let r = same_as_std(root, &[ResourceId::Sched], &sched());
    assert_eq!(int(&r[1]), EPIPE);
}

// ---- typed channels between tasks ------------------------------------------------------------

/// A copy message with three arms of different shapes (`Sum[(Bool,I64),(I64,I64,I64),()]`).
const FAN_T: &str = "(sum (bool i64) (i64 i64 i64) ())";

fn tx_sum(t: &str) -> String {
    format!("(sum () ((cap (tx_t {t})) i64))")
}

/// A task that sends the given message (an `inject` expression body) on its `Tx<T>` and closes.
fn fan_sender(body: &str) -> String {
    format!(
        r#"(program [sched] ((%tx (cap (tx_t {FAN_T})))) -> ({})
  {body}
  ((%tx1 %ok %e) (typed chan_send_t {FAN_T} %tx %m))
  (%c (typed tx_close_t {FAN_T} %tx1))
  (results %c))"#,
        tx_sum(FAN_T)
    )
}

/// One `chan_recv_t` of `FAN_T` followed by a `match` that folds the arm to an i64: `Bool,I64`
/// gives its I64, `I64,I64,I64` its middle one, `()` gives 77.
fn fan_recv(n: usize, rx_in: &str) -> String {
    format!(
        r#"((%rx{n} %ok{n} %v{n} %e{n}) (typed chan_recv_t {FAN_T} {rx_in}))
  (%r{n} (match %v{n}
    (arm 0 (%ab{n} %av{n}) (results %av{n}))
    (arm 1 (%ba{n} %bb{n} %bc{n}) (results %bb{n}))
    (arm 2 () (%k{n} (const i64 77)) (results %k{n}))))"#
    )
}

/// The results of a failure arm: `sched`, four i64, three spawn sums, three closes of the
/// listed live `Tx` (the rest dummies), and the close of `rx` (or a dummy).
fn fan_fail(sched: &str, txs: &[&str], rx: Option<&str>, err: &str) -> String {
    let t = tx_sum(FAN_T);
    let mut s = String::new();
    let mut res = vec![sched.to_string(), err.to_string()];
    s += "(%z (const i64 0))\n";
    for _ in 0..3 {
        res.push("%z".into());
    }
    for i in 0..3 {
        s += &format!("(%dsp{i} (inject {t} 0))\n");
        res.push(format!("%dsp{i}"));
    }
    for i in 0..3 {
        if let Some(tx) = txs.get(i) {
            s += &format!("(%dcl{i} (typed tx_close_t {FAN_T} {tx}))\n");
        } else {
            s += &format!("(%dcl{i} (inject {t} 0))\n");
        }
        res.push(format!("%dcl{i}"));
    }
    match rx {
        Some(rx) => s += &format!("(%drx (typed rx_close_t {FAN_T} {rx}))\n"),
        None => s += &format!("(%drx (inject (sum () ((cap (rx_t {FAN_T})) i64)) 0))\n"),
    }
    res.push("%drx".into());
    format!("{s}(results {})", res.join(" "))
}

fn names(prefix: &str) -> String {
    (0..12)
        .map(|i| format!("%{prefix}{i}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Root: a typed channel with three senders (the original `Tx<T>` and two dups), each handed
/// to a task; the root parks in its first receive and reads the three messages (and then end
/// of stream) in spawn order.
fn fan_root(hashes: [&str; 3]) -> String {
    let t = tx_sum(FAN_T);
    let rxs = format!("(sum () ((cap (rx_t {FAN_T})) i64))");
    let ty = format!("(cap sched) i64 i64 i64 i64 {t} {t} {t} {t} {t} {t} {rxs}");
    let f0 = fan_fail("%s1", &[], None, "%e0");
    let f1 = fan_fail("%s1", &["%tx1"], Some("%rx"), "%e1");
    let f2 = fan_fail("%s1", &["%tx2", "%txa"], Some("%rx"), "%e2");
    let spawn = |n: usize, prev: &str, cur: &str, tx: &str| {
        format!(
            "((%s{cur} %p{n}) (spawn #{} [sched] ((cap (tx_t {FAN_T}))) %s{prev} {tx}))\n",
            hashes[n - 1]
        )
    };
    let mut inner = String::new();
    inner += &spawn(1, "1", "2", "%tx2");
    inner += &spawn(2, "2", "3", "%txa");
    inner += &spawn(3, "3", "4", "%txb");
    inner += "((%rxs %s4s %p1s %p2s %p3s) (seq %rx %s4 %p1 %p2 %p3))\n";
    inner += &fan_recv(1, "%rxs");
    inner += "\n";
    inner += &fan_recv(2, "%rx1");
    inner += "\n";
    inner += &fan_recv(3, "%rx2");
    inner += &format!("\n((%rx4 %ok4 %v4 %e4) (typed chan_recv_t {FAN_T} %rx3))\n");
    inner += &format!("(%rcl (typed rx_close_t {FAN_T} %rx4))\n");
    for i in 0..3 {
        inner += &format!("(%dcl{i} (inject {t} 0))\n");
    }
    inner += "(results %s4s %r1 %r2 %r3 %e4 %p1s %p2s %p3s %dcl0 %dcl1 %dcl2 %rcl)";
    let (o, q, w) = (names("o"), names("q"), names("w"));
    format!(
        r#"(program [sched] ((%s (cap sched))) -> ({ty})
  ((%s1 %ch) (typed chan_new_t {FAN_T} %s))
  (({o}) (match %ch
    (arm 0 (%tx %rx)
      ((%tx1 %d1) (typed tx_dup_t {FAN_T} %tx))
      (({q}) (match %d1
        (arm 0 (%txa)
          ((%tx2 %d2) (typed tx_dup_t {FAN_T} %tx1))
          (({w}) (match %d2
            (arm 0 (%txb)
              {inner})
            (arm 1 (%e2)
              {f2})))
          (results {w}))
        (arm 1 (%e1)
          {f1})))
      (results {q}))
    (arm 1 (%e0)
      {f0})))
  (results {o}))"#
    )
}

#[test]
fn three_tasks_fan_in_typed_sum_messages_into_one_rx() {
    let a = fan_sender(&format!(
        "(%b (const bool true))\n  (%v (const i64 7))\n  (%m (inject {FAN_T} 0 %b %v))"
    ));
    let b = fan_sender(&format!(
        "(%x (const i64 1))\n  (%y (const i64 22))\n  (%z (const i64 3))\n  (%m (inject {FAN_T} 1 %x %y %z))"
    ));
    let c = fan_sender(&format!("(%m (inject {FAN_T} 2))"));
    let root = fan_root([&hex(&a), &hex(&b), &hex(&c)]);
    // The senders run in spawn order, each to its end, when the root parks in its first
    // receive; the std VM runs them inline at `spawn`: the same order, the same results.
    let dev = run(&root, &[a.clone(), b.clone(), c.clone()], &sched());
    let (std_res, _) = run_std(&root, &[a, b, c], vec![HostArg::Cap(ResourceId::Sched)]);
    let got = dev.res.expect("device run");
    assert_eq!(got, std_res.expect("std run"), "device != std");
    assert!(dev.host.failures.is_empty(), "{:?}", dev.host.failures);
    let ints: Vec<i64> = (1..5).map(|i| int(&got[i])).collect();
    assert_eq!(ints, vec![7, 22, 77, EPIPE]);
}

const LIN_T: &str = "(sum ((cap tx)) (i64))";

/// Receives a linear message (`Sum[(Cap<Tx>),(I64)]`), answers "hi" on the `Tx` it carried.
fn lin_server() -> String {
    format!(
        r#"(program [sched] ((%rx (cap (rx_t {LIN_T})))) -> ((sum () ((cap (rx_t {LIN_T})) i64)) (sum () ((cap tx) i64)))
  ((%rx1 %got) (typed chan_recv_t {LIN_T} %rx))
  (%tcl
    (match %got
      (arm 0 (%val)
        (%c
          (match %val
            (arm 0 (%t)
              (%hi (const bytes #x"6869"))
              ((%t1 %ok %e) (bedrock chan_send %t %hi))
              (%xc (bedrock tx_close %t1))
              (results %xc))
            (arm 1 (%n)
              (%nc (inject (sum () ((cap tx) i64)) 0))
              (results %nc))))
        (results %c))
      (arm 1 (%re)
        (%nc (inject (sum () ((cap tx) i64)) 0))
        (results %nc))))
  (%rcl (typed rx_close_t {LIN_T} %rx1))
  (results %rcl %tcl))"#
    )
}

#[test]
fn a_linear_sum_message_carries_a_tx_to_a_task_that_answers_on_it() {
    let server = lin_server();
    let sps = format!("(sum () ((cap (rx_t {LIN_T})) i64))");
    let txt = format!("(sum () ((cap (tx_t {LIN_T})) i64))");
    let ctx = "(sum () ((cap tx) i64))";
    let crx = "(sum () ((cap rx) i64))";
    let root = format!(
        r#"(program [sched] ((%s (cap sched))) -> ((cap sched) bytes i64 {sps} {txt} {ctx} {crx})
  ((%s1 %ich) (bedrock chan_new %s))
  ((%r0 %r1 %r2 %r3 %r4 %r5 %r6) (match %ich
    (arm 0 (%itx %irx)
      ((%s2 %tch) (typed chan_new_t {LIN_T} %s1))
      ((%q0 %q1 %q2 %q3 %q4 %q5 %q6) (match %tch
        (arm 0 (%ttx %trx)
          ((%s3 %sp) (spawn #{} [sched] ((cap (rx_t {LIN_T}))) %s2 %trx))
          (%msg (inject {LIN_T} 0 %itx))
          ((%ttx1 %hs) (typed chan_send_t {LIN_T} %ttx %msg))
          (%cs
            (match %hs
              (arm 0 () (%nc (inject {ctx} 0)) (results %nc))
              (arm 1 (%ret %se)
                (%cf
                  (match %ret
                    (arm 0 (%leak) (%xc (bedrock tx_close %leak)) (results %xc))
                    (arm 1 (%sn) (%nc (inject {ctx} 0)) (results %nc))))
                (results %cf))))
          (%tcl (typed tx_close_t {LIN_T} %ttx1))
          ((%irxs %s3s %sps %tcls %css) (seq %irx %s3 %sp %tcl %cs))
          ((%irx1 %ok %m %err) (bedrock chan_recv %irxs))
          (%rcl (bedrock rx_close %irx1))
          (results %s3s %m %err %sps %tcls %css %rcl))
        (arm 1 (%e2)
          (%c1 (bedrock tx_close %itx))
          (%c2 (bedrock rx_close %irx))
          (%nb (const bytes #x""))
          (%d1 (inject {sps} 0))
          (%d2 (inject {txt} 0))
          (results %s2 %nb %e2 %d1 %d2 %c1 %c2))))
      (results %q0 %q1 %q2 %q3 %q4 %q5 %q6))
    (arm 1 (%e1)
      (%nb (const bytes #x""))
      (%d1 (inject {sps} 0))
      (%d2 (inject {txt} 0))
      (%d3 (inject {ctx} 0))
      (%d4 (inject {crx} 0))
      (results %s1 %nb %e1 %d1 %d2 %d3 %d4))))
  (results %r0 %r1 %r2 %r3 %r4 %r5 %r6))"#,
        hex(&server)
    );
    let r = dev(&root, &[&server], &sched());
    let out = r.res.expect("run");
    assert!(r.host.failures.is_empty(), "{:?}", r.host.failures);
    assert_eq!(bytes_of(&out[1]), b"hi", "the Tx crossed the typed channel");
    assert_eq!(int(&out[2]), 0);
}

/// A copy message with a string in one arm: every send serializes it into the queue heap and
/// every receive copies it back into the receiver's arena and sum pool.
#[test]
fn ten_thousand_typed_messages_run_in_bounded_memory() {
    let t = "(sum (i64 str) (i64))";
    let txs = format!("(sum () ((cap (tx_t {t})) i64))");
    let rxs = format!("(sum () ((cap (rx_t {t})) i64))");
    let root = format!(
        r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64 i64 {txs} {rxs})
  ((%s1 %ch) (typed chan_new_t {t} %s))
  ((%o0 %o1 %o2 %o3 %o4) (match %ch
    (arm 0 (%tx %rx)
      (%z (const i64 0))
      ((%rxf %txf %n %acc)
        (theta ((%r (cap (rx_t {t})) %rx) (%t (cap (tx_t {t})) %tx) (%i i64 %z) (%a i64 %z))
          (%txt (prim i64_to_str %i))
          (%msg (inject {t} 0 %i %txt))
          ((%t1 %sok %se) (typed chan_send_t {t} %t %msg))
          ((%r0 %t2) (seq %r %t1))
          ((%r1 %ok %g %e) (typed chan_recv_t {t} %r0))
          (%v (match %g
            (arm 0 (%vi %vs) (results %vi))
            (arm 1 (%w) (results %w))))
          (%a1 (prim add %a %v))
          (%k1 (const i64 1))
          (%j (prim add %i %k1))
          (%lim (const i64 10000))
          (%c0 (prim lt %j %lim))
          (%c (prim and %c0 %ok))
          (results %c %r1 %t2 %j %a1)))
      (%rcl (typed rx_close_t {t} %rxf))
      (%tcl (typed tx_close_t {t} %txf))
      (results %s1 %n %acc %tcl %rcl))
    (arm 1 (%e)
      (%z (const i64 0))
      (%d1 (inject {txs} 0))
      (%d2 (inject {rxs} 0))
      (results %s1 %z %e %d1 %d2))))
  (results %o0 %o1 %o2 %o3 %o4))"#
    );
    // The default scratch: 16 registers, 128 bytes of arena and 8 sum slots per task.
    let r = run_in::<128, 1024>(&root, &[], &sched(), 10_000_000);
    let out = r.res.expect("runs forever in bounded memory");
    assert!(r.host.failures.is_empty());
    assert_eq!(int(&out[1]), 10_000);
    assert_eq!(
        int(&out[2]),
        (0..10_000i64).sum::<i64>(),
        "every message arrived intact"
    );
    // Std agrees (a bigger scratch is not needed there).
    let (std_res, _) = run_std(&root, &[], vec![HostArg::Cap(ResourceId::Sched)]);
    assert_eq!(out, std_res.unwrap());
}

/// A realistic message (64 bytes of payload next to a tag) fits one task's slice at the default
/// `<128,1024>` scratch: 128 bytes of arena, of which 64 hold the message once decoded.
#[test]
fn a_sixty_four_byte_typed_message_fits_the_default_slice() {
    let t = "(sum (bytes) (i64))";
    let payload: String = (0..64u8).map(|b| format!("{b:02x}")).collect();
    let txs = format!("(sum () ((cap (tx_t {t})) i64))");
    let rxs = format!("(sum () ((cap (rx_t {t})) i64))");
    let root = format!(
        r#"(program [sched] ((%s (cap sched))) -> ((cap sched) bytes bool {txs} {rxs})
  ((%s1 %ch) (typed chan_new_t {t} %s))
  ((%o0 %o1 %o2 %o3 %o4) (match %ch
    (arm 0 (%tx %rx)
      (%p (const bytes #x"{payload}"))
      (%msg (inject {t} 0 %p))
      ((%tx1 %sok %se) (typed chan_send_t {t} %tx %msg))
      ((%rxs %txs) (seq %rx %tx1))
      ((%rx1 %ok %g %e) (typed chan_recv_t {t} %rxs))
      (%got (match %g
        (arm 0 (%b) (results %b))
        (arm 1 (%w) (%nb (const bytes #x"")) (results %nb))))
      (%tcl (typed tx_close_t {t} %txs))
      (%rcl (typed rx_close_t {t} %rx1))
      (results %s1 %got %ok %tcl %rcl))
    (arm 1 (%e)
      (%nb (const bytes #x""))
      (%f (const bool false))
      (%d1 (inject {txs} 0))
      (%d2 (inject {rxs} 0))
      (results %s1 %nb %f %d1 %d2))))
  (results %o0 %o1 %o2 %o3 %o4))"#
    );
    let r = run_in::<128, 1024>(&root, &[], &sched(), 100_000);
    let out = r.res.expect("fits");
    assert_eq!(bytes_of(&out[1]), (0..64u8).collect::<Vec<_>>());
    assert_eq!(out[2], HostResult::Bool(true));
}
