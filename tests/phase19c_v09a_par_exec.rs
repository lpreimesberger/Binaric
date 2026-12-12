//! v0.9a `par`, execution: interp and BIRC run the branches concurrently on a host that forks
//! (`OsHost`) and sequentially on one that does not (`RecordingHost`), with the same results
//! and the same fuel. Includes a server branch and a client branch talking over loopback in
//! one program (which deadlocks on a sequential schedule), errors (every child still joins
//! back), out-of-fuel, nested `par` and `par` in a `match` arm.

use binaric::bytecode::{compile_to_bytecode, vm_exec, BytecodeImage, Instr, VmError};
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult, InterpError, RecordingHost,
};
use binaric::ir::ResourceId;
use binaric::os_host::OsHost;
use binaric::sexpr::parse_program;
use std::io::Read;
use std::net::TcpListener;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

#[derive(Clone, Copy, Debug)]
enum Engine {
    Interp,
    Birc,
}

const ENGINES: [Engine; 2] = [Engine::Interp, Engine::Birc];

/// An engine error, folded so both engines compare.
#[derive(Debug, PartialEq, Eq)]
enum Fail {
    OutOfFuel,
    Other(String),
}

fn commit(src: &str) -> CommittedProgram {
    canonicalize_and_hash(&parse_program(src).unwrap_or_else(|e| panic!("{e}\n{src}")))
        .unwrap_or_else(|e| panic!("{e:?}\n{src}"))
}

fn run(
    prog: &CommittedProgram,
    engine: Engine,
    args: Vec<HostArg>,
    host: &mut dyn HostEnv,
    fuel: u64,
) -> Result<Vec<HostResult>, Fail> {
    match engine {
        Engine::Interp => {
            exec_with_resolver(prog, args, host, &EmptyResolver, fuel).map_err(|e| match e {
                InterpError::OutOfFuel => Fail::OutOfFuel,
                other => Fail::Other(other.to_string()),
            })
        }
        Engine::Birc => {
            let image = compile_to_bytecode(prog);
            // Every image goes through the binary encoding and the validator first.
            let image = BytecodeImage::from_bytes(&image.to_bytes()).expect("image round-trips");
            vm_exec(&image, args, host, &EmptyResolver, fuel).map_err(|e| match e {
                VmError::OutOfFuel(_) => Fail::OutOfFuel,
                other => Fail::Other(other.to_string()),
            })
        }
    }
}

/// Two pure branches; `%n` (a copy) reaches both.
const PURE: &str = r#"(program [] ((%n i64)) -> (i64 i64 i64)
  (%one (const i64 1))
  ((%a %b %c)
    (par
      (branch
        (%s (prim add %n %one))
        (results %s))
      (branch
        (%d (prim mul %n %n))
        (%e (prim sub %n %one))
        (results %d %e))))
  (results %a %b %c))"#;

#[test]
fn pure_branches_return_in_branch_order_on_both_engines() {
    let prog = commit(PURE);
    for engine in ENGINES {
        let mut host = OsHost::new();
        let r = run(&prog, engine, vec![HostArg::I64(6)], &mut host, 100).unwrap();
        assert_eq!(
            r,
            vec![HostResult::I64(7), HostResult::I64(36), HostResult::I64(5)],
            "{engine:?}"
        );
        // Sequential schedule, same answer.
        let mut rec = RecordingHost::default();
        let r2 = run(&prog, engine, vec![HostArg::I64(6)], &mut rec, 100).unwrap();
        assert_eq!(r, r2, "{engine:?}");
    }
}

#[test]
fn birc_compiles_par_branches_to_their_own_frames() {
    let image = compile_to_bytecode(&commit(PURE));
    let root_return = image
        .code
        .iter()
        .position(|i| matches!(i, Instr::Return { .. }))
        .unwrap();
    let par = image
        .code
        .iter()
        .find_map(|i| match i {
            Instr::Par { branches } => Some(branches.clone()),
            _ => None,
        })
        .expect("a Par instruction");
    assert_eq!(par.len(), 2);
    for b in &par {
        // Frames come after the root frame's Return.
        assert!(b.entry_pc as usize > root_return);
        assert!(b.nregs as usize >= b.args.len());
        assert!(b.nregs <= image.num_regs);
    }
    assert_eq!(par[0].dsts.len(), 1);
    assert_eq!(par[1].dsts.len(), 2);
    // Byte-level round trip.
    let back = BytecodeImage::from_bytes(&image.to_bytes()).unwrap();
    assert_eq!(back, image);
    let mut bad = image.clone();
    for i in &mut bad.code {
        if let Instr::Par { branches } = i {
            branches[0].entry_pc = 10_000;
        }
    }
    assert!(BytecodeImage::from_bytes(&bad.to_bytes()).is_err());
}

/// Branch 0 holds the stdout cap and writes; branch 1 is pure.
const STDOUT_AND_PURE: &str = r#"(program [io] ((%out (cap stdout)) (%n i64)) -> ((cap stdout) i64 i64)
  (%one (const i64 1))
  ((%o2 %a %b)
    (par
      (branch
        (%msg (const str "hi"))
        (%o1 (bedrock stdout_write %out %msg))
        (%msg2 (const str "there"))
        (%o3 (bedrock stdout_write %o1 %msg2))
        (results %o3 %n))
      (branch
        (%s (prim add %n %one))
        (results %s))))
  (results %o2 %a %b))"#;

#[test]
fn stdout_branch_and_pure_branch_on_os_host() {
    let prog = commit(STDOUT_AND_PURE);
    for engine in ENGINES {
        let mut host = OsHost::new();
        let args = vec![HostArg::Cap(ResourceId::Stdout), HostArg::I64(41)];
        let r = run(&prog, engine, args, &mut host, 100).unwrap();
        assert_eq!(
            r,
            vec![
                HostResult::Cap(ResourceId::Stdout),
                HostResult::I64(41),
                HostResult::I64(42)
            ],
            "{engine:?}"
        );
        assert_eq!(host.lines, vec!["hi".to_string(), "there".to_string()]);
    }
}

/// Branch 0 writes stdout twice, branch 1 bumps a KV counter: caps on both sides.
const STDOUT_AND_KV: &str = r#"(program [io kv] ((%out (cap stdout)) (%kv (cap kv))) -> ((cap stdout) (cap kv) i64)
  ((%o %k %v)
    (par
      (branch
        (%m1 (const str "a"))
        (%o1 (bedrock stdout_write %out %m1))
        (%m2 (const str "b"))
        (%o2 (bedrock stdout_write %o1 %m2))
        (results %o2))
      (branch
        (%key (const str "count"))
        ((%kv1 %cur) (bedrock kv_get %kv %key))
        (%one (const i64 1))
        (%next (prim add %cur %one))
        (%kv2 (bedrock kv_put %kv1 %key %next))
        ((%kv3 %got) (bedrock kv_get %kv2 %key))
        (results %kv3 %got))))
  (results %o %k %v))"#;

#[test]
fn host_that_cannot_fork_runs_branches_sequentially_with_the_same_results() {
    let prog = commit(STDOUT_AND_KV);
    let args = || {
        vec![
            HostArg::Cap(ResourceId::Stdout),
            HostArg::Cap(ResourceId::Kv),
        ]
    };
    for engine in ENGINES {
        let mut os = OsHost::new();
        os.kv.insert("count".into(), 4);
        let concurrent = run(&prog, engine, args(), &mut os, 100).unwrap();

        // `RecordingHost` keeps the default `par_fork` (`None`): the sequential schedule.
        let mut rec = RecordingHost::default();
        rec.kv.insert("count".into(), 4);
        let sequential = run(&prog, engine, args(), &mut rec, 100).unwrap();

        assert_eq!(concurrent, sequential, "{engine:?}");
        assert_eq!(concurrent[2], HostResult::I64(5));
        assert_eq!(os.lines, vec!["a".to_string(), "b".to_string()]);
        assert_eq!(rec.lines, os.lines);
        assert_eq!(os.kv.get("count"), Some(&5));
        assert_eq!(rec.kv.get("count"), Some(&5));
    }
}

/// A counted loop of `n` iterations, as a branch body (`tag` keeps names unique).
fn counted_loop(tag: &str, n: i64) -> String {
    format!(
        r#"(%z{tag} (const i64 0))
        (%r{tag}
          (theta ((%i{tag} i64 %z{tag}))
            (%one{tag} (const i64 1))
            (%j{tag} (prim add %i{tag} %one{tag}))
            (%lim{tag} (const i64 {n}))
            (%c{tag} (prim lt %j{tag} %lim{tag}))
            (results %c{tag} %j{tag})))"#
    )
}

/// Branch 0 (stdout) loops `a` times, branch 1 (kv) loops `b` times.
fn loops_src(a: i64, b: i64) -> String {
    format!(
        r#"(program [io kv] ((%out (cap stdout)) (%kv (cap kv))) -> ((cap stdout) (cap kv) i64 i64)
  ((%o %x %k %y)
    (par
      (branch
        {l0}
        (%m (const str "loop"))
        (%o1 (bedrock stdout_write %out %m))
        (results %o1 %r0))
      (branch
        {l1}
        (%key (const str "n"))
        (%kv1 (bedrock kv_put %kv %key %r1))
        (results %kv1 %r1))))
  (results %o %k %x %y))"#,
        l0 = counted_loop("0", a),
        l1 = counted_loop("1", b),
    )
}

/// Same, with no `par`: just the one loop (to measure its fuel alone).
fn single_loop_src(n: i64) -> String {
    format!(
        r#"(program [] () -> (i64)
  {l}
  (results %r0))"#,
        l = counted_loop("0", n)
    )
}

fn min_fuel(
    prog: &CommittedProgram,
    engine: Engine,
    host: &mut dyn FnMut() -> Box<dyn HostEnv>,
    args: &dyn Fn() -> Vec<HostArg>,
) -> u64 {
    for fuel in 0..200 {
        let mut h = host();
        match run(prog, engine, args(), h.as_mut(), fuel) {
            Ok(_) => return fuel,
            Err(Fail::OutOfFuel) => continue,
            Err(e) => panic!("{engine:?}: {e:?}"),
        }
    }
    panic!("{engine:?}: never finished within 200 fuel");
}

#[test]
fn fuel_is_the_sum_of_the_branches_on_both_schedules() {
    let prog = commit(&loops_src(3, 5));
    let caps = || {
        vec![
            HostArg::Cap(ResourceId::Stdout),
            HostArg::Cap(ResourceId::Kv),
        ]
    };
    for engine in ENGINES {
        let concurrent = min_fuel(&prog, engine, &mut || Box::new(OsHost::new()), &caps);
        let sequential = min_fuel(
            &prog,
            engine,
            &mut || Box::new(RecordingHost::default()),
            &caps,
        );
        assert_eq!(concurrent, sequential, "{engine:?}");
        let alone3 = min_fuel(
            &commit(&single_loop_src(3)),
            engine,
            &mut || Box::new(RecordingHost::default()),
            &Vec::new,
        );
        let alone5 = min_fuel(
            &commit(&single_loop_src(5)),
            engine,
            &mut || Box::new(RecordingHost::default()),
            &Vec::new,
        );
        assert!(alone3 > 0 && alone5 > alone3, "{engine:?}");
        assert_eq!(concurrent, alone3 + alone5, "{engine:?}");

        // One short of the sum fails, even though each branch alone fits.
        let mut os = OsHost::new();
        assert_eq!(
            run(&prog, engine, caps(), &mut os, concurrent - 1),
            Err(Fail::OutOfFuel),
            "{engine:?}"
        );
    }
}

#[test]
fn out_of_fuel_inside_one_branch_errors() {
    let src = r#"(program [io] ((%out (cap stdout)) (%x i64)) -> ((cap stdout) i64)
  ((%o %r)
    (par
      (branch
        (%m (const str "fine"))
        (%o1 (bedrock stdout_write %out %m))
        (results %o1))
      (branch
        (%res
          (theta ((%t i64 %x))
            (%always (const bool true))
            (results %always %t)))
        (results %res))))
  (results %o %r))"#;
    let prog = commit(src);
    for engine in ENGINES {
        let mut os = OsHost::new();
        let args = vec![HostArg::Cap(ResourceId::Stdout), HostArg::I64(1)];
        assert_eq!(
            run(&prog, engine, args, &mut os, 50),
            Err(Fail::OutOfFuel),
            "{engine:?}"
        );
        // Branch 0 still ran to completion and its child joined back.
        assert_eq!(os.lines, vec!["fine".to_string()]);

        let mut rec = RecordingHost::default();
        let args = vec![HostArg::Cap(ResourceId::Stdout), HostArg::I64(1)];
        assert_eq!(run(&prog, engine, args, &mut rec, 50), Err(Fail::OutOfFuel));
        assert_eq!(rec.lines, vec!["fine".to_string()]);
    }
}

/// Runs `f` on a thread and fails the test if it takes longer than `secs`.
fn with_timeout<T: Send + 'static>(secs: u64, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_secs(secs))
        .expect("par program hung (branches not concurrent?)")
}

/// One program: listen on an ephemeral port, then a server branch (accept, read, answer,
/// close) and a client branch (connect, write, read, close) at the same time. Sequentially,
/// branch 0 blocks in `net_accept` forever.
const LOOPBACK: &str = r#"(program [net] ((%n (cap net))) -> ((cap net) bytes (sum () ((cap conn) i64)) (sum () ((cap listener) i64)) bytes (sum () ((cap conn) i64)))
  (%host (const bytes #x"3132372e302e302e31"))
  (%zero (const i64 0))
  ((%n1 %lsum) (bedrock net_listen %n %host %zero))
  ((%nf %sgot %scs %lcs %cgot %ccs)
    (match %lsum
      (arm 0 (%l %port)
        ((%sg %sc %lc %n2 %cg %cc)
          (par
            (branch
              ((%l1 %asum) (bedrock net_accept %l))
              ((%sg1 %sc1)
                (match %asum
                  (arm 0 (%sconn)
                    (%sm (const i64 64))
                    ((%sconn1 %srok %sdata %srerr) (bedrock conn_read %sconn %sm))
                    (%pong (const bytes #x"706f6e67"))
                    ((%sconn2 %swok %swn) (bedrock conn_write %sconn1 %pong))
                    (%sclose (bedrock conn_close %sconn2))
                    (results %sdata %sclose))
                  (arm 1 (%aerr)
                    (%semp (const bytes #x""))
                    (%snone (inject (sum () ((cap conn) i64)) 0))
                    (results %semp %snone))))
              (%lclose (bedrock listener_close %l1))
              (results %sg1 %sc1 %lclose))
            (branch
              ((%n3 %csum) (bedrock net_connect %n1 %host %port))
              ((%cg1 %cc1)
                (match %csum
                  (arm 0 (%cconn)
                    (%ping (const bytes #x"70696e67"))
                    ((%cconn1 %cwok %cwn) (bedrock conn_write %cconn %ping))
                    (%cm (const i64 64))
                    ((%cconn2 %crok %cdata %crerr) (bedrock conn_read %cconn1 %cm))
                    (%cclose (bedrock conn_close %cconn2))
                    (results %cdata %cclose))
                  (arm 1 (%cerr)
                    (%cemp (const bytes #x""))
                    (%cnone (inject (sum () ((cap conn) i64)) 0))
                    (results %cemp %cnone))))
              (results %n3 %cg1 %cc1))))
        (results %n2 %sg %sc %lc %cg %cc))
      (arm 1 (%lerr)
        (%e1 (const bytes #x""))
        (%nc1 (inject (sum () ((cap conn) i64)) 0))
        (%nl1 (inject (sum () ((cap listener) i64)) 0))
        (%nc2 (inject (sum () ((cap conn) i64)) 0))
        (results %n1 %e1 %nc1 %nl1 %e1 %nc2))))
  (results %nf %sgot %scs %lcs %cgot %ccs))"#;

#[test]
fn server_and_client_branches_talk_over_loopback_in_one_program() {
    for engine in ENGINES {
        let r = with_timeout(30, move || {
            let prog = commit(LOOPBACK);
            let mut host = OsHost::new();
            run(
                &prog,
                engine,
                vec![HostArg::Cap(ResourceId::Net)],
                &mut host,
                1_000,
            )
        })
        .unwrap_or_else(|e| panic!("{engine:?}: {e:?}"));
        assert_eq!(r[0], HostResult::Cap(ResourceId::Net));
        assert_eq!(r[1], HostResult::Bytes(b"ping".to_vec()), "{engine:?}");
        assert_eq!(r[4], HostResult::Bytes(b"pong".to_vec()), "{engine:?}");
        for i in [2, 3, 5] {
            assert!(
                matches!(r[i], HostResult::Sum { tag: 0, .. }),
                "{engine:?}: result {i} did not close cleanly: {:?}",
                r[i]
            );
        }
    }
}

#[test]
fn a_failing_branch_still_joins_every_child_back() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let missing = "99".repeat(32);
    // Connect (net = token 1, conn = token 2), then a par: branch 0 writes on the conn and
    // returns it, branch 1 calls a subgraph no resolver has (a runtime error).
    let src = format!(
        r#"(program [net] ((%n (cap net)) (%port i64) (%x i64)) -> ((cap net) (sum () ((cap conn) i64)) i64)
  (%host (const bytes #x"3132372e302e302e31"))
  ((%n1 %csum) (bedrock net_connect %n %host %port))
  ((%cs %v)
    (match %csum
      (arm 0 (%c)
        ((%c2 %r)
          (par
            (branch
              (%hello (const bytes #x"68656c6c6f"))
              ((%c1 %wok %wn) (bedrock conn_write %c %hello))
              (results %c1))
            (branch
              (%y (call #{missing} [] (i64) -> (i64) %x))
              (results %y))))
        (%cc (bedrock conn_close %c2))
        (results %cc %r))
      (arm 1 (%e)
        (%none (inject (sum () ((cap conn) i64)) 0))
        (results %none %e))))
  (results %n1 %cs %v))"#
    );
    let prog = commit(&src);
    for engine in ENGINES {
        let mut host = OsHost::new();
        let args = vec![
            HostArg::Cap(ResourceId::Net),
            HostArg::I64(i64::from(port)),
            HostArg::I64(3),
        ];
        let err = run(&prog, engine, args, &mut host, 100).unwrap_err();
        assert!(
            matches!(&err, Fail::Other(m) if m.contains("unresolved subgraph call")),
            "{engine:?}: {err:?}"
        );
        // The conn's stream came back to the parent host at the join: it is still usable.
        assert_eq!(host.conn_write(2, b"!"), (true, 1), "{engine:?}");
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut got = Vec::new();
        while got.len() < 6 {
            let mut buf = [0u8; 16];
            let n = peer.read(&mut buf).unwrap();
            assert!(n > 0, "peer closed early");
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, b"hello!", "{engine:?}");
    }
}

const NESTED: &str = r#"(program [io] ((%out (cap stdout)) (%n i64)) -> ((cap stdout) i64 i64)
  ((%o %x %y)
    (par
      (branch
        (%m (const str "outer"))
        ((%o1 %i)
          (par
            (branch
              (%o2 (bedrock stdout_write %out %m))
              (results %o2))
            (branch
              (%k (prim mul %n %n))
              (results %k))))
        (results %o1 %i))
      (branch
        (results %n))))
  (results %o %x %y))"#;

const IN_MATCH: &str = r#"(program [io] ((%out (cap stdout)) (%s (sum (i64) ()))) -> ((cap stdout) i64)
  ((%o %r)
    (match %s
      (arm 0 (%v)
        ((%o1 %w)
          (par
            (branch
              (%m (const str "some"))
              (%o2 (bedrock stdout_write %out %m))
              (results %o2))
            (branch
              (%d (prim add %v %v))
              (results %d))))
        (results %o1 %w))
      (arm 1 ()
        (%z (const i64 0))
        (results %out %z))))
  (results %o %r))"#;

#[test]
fn nested_par_and_par_in_a_match_arm_execute() {
    let nested = commit(NESTED);
    let in_match = commit(IN_MATCH);
    let some = |v: i64| HostArg::Sum {
        variants: vec![vec![binaric::ir::Type::I64], vec![]],
        tag: 0,
        fields: vec![HostArg::I64(v)],
    };
    for engine in ENGINES {
        for forks in [true, false] {
            let mut os = OsHost::new();
            let mut rec = RecordingHost::default();
            let host: &mut dyn HostEnv = if forks { &mut os } else { &mut rec };
            let r = run(
                &nested,
                engine,
                vec![HostArg::Cap(ResourceId::Stdout), HostArg::I64(5)],
                host,
                100,
            )
            .unwrap();
            assert_eq!(
                r,
                vec![
                    HostResult::Cap(ResourceId::Stdout),
                    HostResult::I64(25),
                    HostResult::I64(5)
                ],
                "{engine:?} forks={forks}"
            );
            let r = run(
                &in_match,
                engine,
                vec![HostArg::Cap(ResourceId::Stdout), some(21)],
                host,
                100,
            )
            .unwrap();
            assert_eq!(
                r,
                vec![HostResult::Cap(ResourceId::Stdout), HostResult::I64(42)],
                "{engine:?} forks={forks}"
            );
            let lines = if forks { &os.lines } else { &rec.lines };
            assert_eq!(
                lines,
                &vec!["outer".to_string(), "some".to_string()],
                "{engine:?} forks={forks}"
            );
        }
    }
}
