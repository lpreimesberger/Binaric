//! v0.9b channels between `par` branches, end to end through the engines: a producer
//! branch feeds a consumer branch (concurrent on `OsHost`, sequential on `RecordingHost`),
//! and two branches each waiting on the other get `EDEADLK` instead of hanging.

use binaric::bytecode::{compile_to_bytecode, vm_exec};
use binaric::hash::canonicalize_and_hash;
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult, RecordingHost,
};
use binaric::ir::ResourceId;
use binaric::os_host::OsHost;
use binaric::sexpr::parse_program;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

const EPIPE: i64 = 32;
const EDEADLK: i64 = 35;

#[derive(Clone, Copy, Debug)]
enum Engine {
    Interp,
    Birc,
}

fn run(src: &str, engine: Engine, host: &mut dyn HostEnv) -> Vec<HostResult> {
    let prog = canonicalize_and_hash(&parse_program(src).unwrap_or_else(|e| panic!("{e}")))
        .unwrap_or_else(|e| panic!("{e:?}"));
    let args = vec![HostArg::Cap(ResourceId::Sched)];
    match engine {
        Engine::Interp => exec_with_resolver(&prog, args, host, &EmptyResolver, 10_000).unwrap(),
        Engine::Birc => vm_exec(
            &compile_to_bytecode(&prog),
            args,
            host,
            &EmptyResolver,
            10_000,
        )
        .unwrap(),
    }
}

fn on_os_host(src: &'static str, engine: Engine) -> Vec<HostResult> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut host = OsHost::new();
        let _ = tx.send(run(src, engine, &mut host));
    });
    rx.recv_timeout(Duration::from_secs(30))
        .unwrap_or_else(|_| panic!("{engine:?}: hung"))
}

fn tag(r: &HostResult) -> u16 {
    match r {
        HostResult::Sum { tag, .. } => *tag,
        o => panic!("not a sum: {o:?}"),
    }
}

/// Branch 0 sends "a", "b" and closes its `Tx`; branch 1 receives three times.
const PIPELINE: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) bytes bytes i64 (sum () ((cap tx) i64)) (sum () ((cap rx) i64)))
  ((%s1 %ch) (bedrock chan_new %s))
  ((%d0 %d1 %e2 %tc %rc)
    (match %ch
      (arm 0 (%tx %rx)
        ((%tc0 %a %b %e %rc0)
          (par
            (branch
              (%ma (const bytes #x"61"))
              ((%tx1 %ok1 %er1) (bedrock chan_send %tx %ma))
              (%mb (const bytes #x"62"))
              ((%tx2 %ok2 %er2) (bedrock chan_send %tx1 %mb))
              (%c (bedrock tx_close %tx2))
              (results %c))
            (branch
              ((%rx1 %k0 %g0 %x0) (bedrock chan_recv %rx))
              ((%rx2 %k1 %g1 %x1) (bedrock chan_recv %rx1))
              ((%rx3 %k2 %g2 %x2) (bedrock chan_recv %rx2))
              (%r (bedrock rx_close %rx3))
              (results %g0 %g1 %x2 %r))))
        (results %a %b %e %tc0 %rc0))
      (arm 1 (%err)
        (%nb (const bytes #x""))
        (%nt (inject (sum () ((cap tx) i64)) 0))
        (%nr (inject (sum () ((cap rx) i64)) 0))
        (results %nb %nb %err %nt %nr))))
  (results %s1 %d0 %d1 %e2 %tc %rc))"#;

fn check_pipeline(r: &[HostResult], what: &str) {
    assert_eq!(r[1], HostResult::Bytes(b"a".to_vec()), "{what}");
    assert_eq!(r[2], HostResult::Bytes(b"b".to_vec()), "{what}");
    assert_eq!(r[3], HostResult::I64(EPIPE), "{what}: end of stream");
    assert_eq!(tag(&r[4]), 0, "{what}");
    assert_eq!(tag(&r[5]), 0, "{what}");
}

#[test]
fn producer_branch_feeds_consumer_branch_on_both_schedules() {
    for engine in [Engine::Interp, Engine::Birc] {
        check_pipeline(
            &on_os_host(PIPELINE, engine),
            &format!("{engine:?} concurrent"),
        );
        let mut rec = RecordingHost::default();
        check_pipeline(
            &run(PIPELINE, engine, &mut rec),
            &format!("{engine:?} sequential"),
        );
    }
}

/// Two channels; each branch receives on one before sending on the other. Nobody can
/// ever send, so both receives must come back `EDEADLK` rather than hang.
const CROSSED: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64 i64 (sum () ((cap rx) i64)) (sum () ((cap tx) i64)) (sum () ((cap rx) i64)) (sum () ((cap tx) i64)))
  ((%s1 %c1) (bedrock chan_new %s))
  ((%s2 %c2) (bedrock chan_new %s1))
  ((%ea %eb %y1 %y2 %y3 %y4)
    (match %c1
      (arm 0 (%t1 %r1)
        ((%xa %xb %w1 %w2 %w3 %w4)
          (match %c2
            (arm 0 (%t2 %r2)
              ((%pa %z1 %z2 %pb %z3 %z4)
                (par
                  (branch
                    ((%r1b %ok %g %e) (bedrock chan_recv %r1))
                    (%m (const bytes #x"78"))
                    ((%t2b %ok2 %e2) (bedrock chan_send %t2 %m))
                    (%q1 (bedrock rx_close %r1b))
                    (%q2 (bedrock tx_close %t2b))
                    (results %e %q1 %q2))
                  (branch
                    ((%r2b %okb %gb %eb2) (bedrock chan_recv %r2))
                    (%mb (const bytes #x"79"))
                    ((%t1b %okb2 %eb3) (bedrock chan_send %t1 %mb))
                    (%q3 (bedrock rx_close %r2b))
                    (%q4 (bedrock tx_close %t1b))
                    (results %eb2 %q3 %q4))))
              (results %pa %pb %z1 %z2 %z3 %z4))
            (arm 1 (%f2)
              (%v1 (bedrock rx_close %r1))
              (%v2 (bedrock tx_close %t1))
              (%nr (inject (sum () ((cap rx) i64)) 0))
              (%nt (inject (sum () ((cap tx) i64)) 0))
              (results %f2 %f2 %v1 %nt %nr %v2))))
        (results %xa %xb %w1 %w2 %w3 %w4))
      (arm 1 (%f1)
        ((%u3 %u4)
          (match %c2
            (arm 0 (%t3 %r3)
              (%v3 (bedrock rx_close %r3))
              (%v4 (bedrock tx_close %t3))
              (results %v3 %v4))
            (arm 1 (%f3)
              (%nr2 (inject (sum () ((cap rx) i64)) 0))
              (%nt2 (inject (sum () ((cap tx) i64)) 0))
              (results %nr2 %nt2))))
        (%nr3 (inject (sum () ((cap rx) i64)) 0))
        (%nt3 (inject (sum () ((cap tx) i64)) 0))
        (results %f1 %f1 %nr3 %nt3 %u3 %u4))))
  (results %s2 %ea %eb %y1 %y2 %y3 %y4))"#;

#[test]
fn crossed_receives_deadlock_with_edeadlk_not_a_hang() {
    for engine in [Engine::Interp, Engine::Birc] {
        let r = on_os_host(CROSSED, engine);
        assert_eq!(r[1], HostResult::I64(EDEADLK), "{engine:?}");
        assert_eq!(r[2], HostResult::I64(EDEADLK), "{engine:?}");
        let mut rec = RecordingHost::default();
        let r = run(CROSSED, engine, &mut rec);
        assert_eq!(r[1], HostResult::I64(EDEADLK), "{engine:?} sequential");
    }
}
