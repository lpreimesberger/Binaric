//! v0.9b `spawn`, execution: interp and BIRC run a detached task on its own thread on a host
//! that forks (`OsHost`, the concurrent schedule) and inline, to completion, inside `spawn` on
//! one that does not (`RecordingHost`, the sequential schedule). Covers a task feeding a
//! channel, reclaim of a task's returned caps, a per-connection echo server (three handlers
//! at once, proven concurrent), task failure (unresolvable target, out of fuel), refusal
//! (`EAGAIN` hands the arguments back), fuel (a task is not charged back), a task spawning a
//! subtask, and `spawn` inside a `par` branch.

use binaric::bytecode::{compile_to_bytecode, vm_exec, BytecodeImage, VmError};
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::interp::{
    exec_with_resolver, HostArg, HostEnv, HostResult, InterpError, RecordingHost, SubgraphResolver,
};
use binaric::ir::{ResourceId, SubgraphHash, Type};
use binaric::os_host::OsHost;
use binaric::sexpr::parse_program;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

const EAGAIN: i64 = 11;
const EPIPE: i64 = 32;

#[derive(Clone, Copy, Debug)]
enum Engine {
    Interp,
    Birc,
}

const ENGINES: [Engine; 2] = [Engine::Interp, Engine::Birc];

#[derive(Debug, PartialEq, Eq)]
enum Fail {
    OutOfFuel,
    Other(String),
}

/// The subgraphs a run may call or spawn, by hash.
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
    host: &mut dyn HostEnv,
    lib: &Lib,
    fuel: u64,
) -> Result<Vec<HostResult>, Fail> {
    match engine {
        Engine::Interp => exec_with_resolver(prog, args, host, lib, fuel).map_err(|e| match e {
            InterpError::OutOfFuel => Fail::OutOfFuel,
            other => Fail::Other(other.to_string()),
        }),
        Engine::Birc => {
            let image = compile_to_bytecode(prog);
            let image = BytecodeImage::from_bytes(&image.to_bytes()).expect("image round-trips");
            vm_exec(&image, args, host, lib, fuel).map_err(|e| match e {
                VmError::OutOfFuel(_) => Fail::OutOfFuel,
                other => Fail::Other(other.to_string()),
            })
        }
    }
}

/// Runs `f` on a thread and fails the test if it takes longer than `secs`.
fn with_timeout<T: Send + 'static>(secs: u64, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_secs(secs))
        .expect("spawn program hung (or panicked)")
}

fn sum_tag(r: &HostResult) -> u16 {
    match r {
        HostResult::Sum { tag, .. } => *tag,
        other => panic!("expected a sum, got {other:?}"),
    }
}

// ---- a task feeding a channel ----------------------------------------------------------

/// Sends "hi" and closes its `Tx`, returning the close sum (the host reclaims it).
const SENDER_CLOSES: &str = r#"(program [sched] ((%tx (cap tx))) -> ((sum () ((cap tx) i64)))
  (%m (const bytes #x"6869"))
  ((%tx1 %ok %err) (bedrock chan_send %tx %m))
  (%c (bedrock tx_close %tx1))
  (results %c))"#;

/// Sends "hi" and returns its `Tx` still open: the host's reclaim closes it.
const SENDER_RETURNS_TX: &str = r#"(program [sched] ((%tx (cap tx))) -> ((cap tx) i64)
  (%m (const bytes #x"6869"))
  ((%tx1 %ok %err) (bedrock chan_send %tx %m))
  (results %tx1 %err))"#;

/// Makes a channel, spawns `task` with its `Tx`, then (after the spawn) receives twice: the
/// message, then end of stream once the task's `Tx` is closed or reclaimed.
fn chan_root(task_hex: &str) -> String {
    format!(
        r#"(program [sched] ((%s (cap sched))) -> ((cap sched) (sum () ((cap tx) i64)) bool bytes i64 i64 (sum () ((cap rx) i64)))
  ((%s1 %ch) (bedrock chan_new %s))
  ((%s3 %sp %ok %data %err %err2 %rc)
    (match %ch
      (arm 0 (%tx %rx)
        ((%s2 %sp0) (spawn #{task_hex} [sched] ((cap tx)) %s1 %tx))
        ((%sp1 %rx1) (seq %sp0 %rx))
        ((%rx2 %ok0 %data0 %err0) (bedrock chan_recv %rx1))
        ((%rx3 %ok1 %data1 %err1) (bedrock chan_recv %rx2))
        (%rc0 (bedrock rx_close %rx3))
        (results %s2 %sp1 %ok0 %data0 %err0 %err1 %rc0))
      (arm 1 (%e)
        (%no (inject (sum () ((cap tx) i64)) 0))
        (%f (const bool false))
        (%nb (const bytes #x""))
        (%nr (inject (sum () ((cap rx) i64)) 0))
        (results %s1 %no %f %nb %e %e %nr))))
  (results %s3 %sp %ok %data %err %err2 %rc))"#
    )
}

fn check_chan_results(r: &[HostResult], what: &str) {
    assert_eq!(r[0], HostResult::Cap(ResourceId::Sched), "{what}");
    assert_eq!(sum_tag(&r[1]), 0, "{what}: spawn started");
    assert_eq!(r[2], HostResult::Bool(true), "{what}");
    assert_eq!(r[3], HostResult::Bytes(b"hi".to_vec()), "{what}");
    assert_eq!(r[4], HostResult::I64(0), "{what}");
    assert_eq!(r[5], HostResult::I64(EPIPE), "{what}: end of stream");
    assert_eq!(sum_tag(&r[6]), 0, "{what}: rx closed");
}

#[test]
fn a_task_feeds_a_channel_on_both_schedules() {
    for task in [SENDER_CLOSES, SENDER_RETURNS_TX] {
        let mut lib = Lib::default();
        let hex = lib.add(task);
        let prog = commit(&chan_root(&hex));
        for engine in ENGINES {
            // Concurrent: the root's first recv waits for the task's send.
            let (prog2, lib2) = (prog.clone(), lib.clone());
            let (r, failures) = with_timeout(30, move || {
                let mut host = OsHost::new();
                let args = vec![HostArg::Cap(ResourceId::Sched)];
                let r = run(&prog2, engine, args, &mut host, &lib2, 10_000);
                (r, host.task_failures.clone())
            });
            let r = r.unwrap_or_else(|e| panic!("{engine:?}: {e:?}"));
            check_chan_results(&r, &format!("{engine:?} OsHost"));
            assert!(failures.is_empty(), "{failures:?}");

            // Sequential: the task runs inside `spawn`, so the message is already queued.
            let mut rec = RecordingHost::default();
            let args = vec![HostArg::Cap(ResourceId::Sched)];
            let r = run(&prog, engine, args, &mut rec, &lib, 10_000)
                .unwrap_or_else(|e| panic!("{engine:?}: {e:?}"));
            check_chan_results(&r, &format!("{engine:?} RecordingHost"));
            assert!(rec.task_failures.is_empty());
            if task == SENDER_RETURNS_TX {
                // The task's returned Tx was reclaimed (that is what ended the stream).
                assert_eq!(rec.reclaimed.len(), 1, "{:?}", rec.reclaimed);
                assert_eq!(rec.reclaimed[0].0, ResourceId::Tx);
            } else {
                assert!(rec.reclaimed.is_empty(), "{:?}", rec.reclaimed);
            }
        }
    }
}

// ---- per-connection echo server --------------------------------------------------------

/// Reads one line, writes it back, closes; returns the close sum for the host to reclaim.
const ECHO_HANDLER: &str = r#"(program [net] ((%c (cap conn))) -> ((sum () ((cap conn) i64)))
  (%m (const i64 64))
  ((%c1 %ok %data %err) (bedrock conn_read %c %m))
  ((%c2 %wok %wn) (bedrock conn_write %c1 %data))
  (%cl (bedrock conn_close %c2))
  (results %cl))"#;

/// Listens on `%port`, accepts three connections in a loop and spawns a handler for each.
/// The loop carries the last spawn's sum: a refused spawn (tag 1, the conn handed back)
/// stops the loop and is returned, so no capability is ever dropped.
fn echo_server(handler_hex: &str) -> String {
    format!(
        r#"(program [net sched] ((%n (cap net)) (%s (cap sched)) (%port i64)) -> ((cap net) (cap sched) i64 (sum () ((cap conn) i64)) (sum () ((cap listener) i64)))
  (%host (const bytes #x"3132372e302e302e31"))
  ((%n1 %lsum) (bedrock net_listen %n %host %port))
  ((%sf %count %pend %lc)
    (match %lsum
      (arm 0 (%l %bound)
        (%z (const i64 0))
        (%p0 (inject (sum () ((cap conn) i64)) 0))
        ((%lf %s9 %i9 %pend9)
          (theta ((%ll (cap listener) %l) (%ss (cap sched) %s) (%i i64 %z) (%pp (sum () ((cap conn) i64)) %p0))
            ((%ll2 %ss2 %i2 %pp2 %go)
              (match %pp
                (arm 0 ()
                  ((%ll1 %asum) (bedrock net_accept %ll))
                  ((%ss1 %i1 %pp1 %go1)
                    (match %asum
                      (arm 0 (%conn)
                        ((%ssx %sp) (spawn #{handler_hex} [net] ((cap conn)) %ss %conn))
                        (%one (const i64 1))
                        (%ix (prim add %i %one))
                        (%three (const i64 3))
                        (%more (prim lt %ix %three))
                        (results %ssx %ix %sp %more))
                      (arm 1 (%aerr)
                        (%pz (inject (sum () ((cap conn) i64)) 0))
                        (%stop (const bool false))
                        (results %ss %i %pz %stop))))
                  (results %ll1 %ss1 %i1 %pp1 %go1))
                (arm 1 (%pc %pe)
                  (%again (inject (sum () ((cap conn) i64)) 1 %pc %pe))
                  (%halt (const bool false))
                  (results %ll %ss %i %again %halt))))
            (results %go %ll2 %ss2 %i2 %pp2)))
        (%lcl (bedrock listener_close %lf))
        (results %s9 %i9 %pend9 %lcl))
      (arm 1 (%lerr)
        (%zz (const i64 0))
        (%np (inject (sum () ((cap conn) i64)) 0))
        (%nl (inject (sum () ((cap listener) i64)) 0))
        (results %s %zz %np %nl))))
  (results %n1 %sf %count %pend %lc))"#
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
        thread::sleep(Duration::from_millis(10));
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
fn per_connection_echo_server_serves_clients_concurrently() {
    let mut lib = Lib::default();
    let hex = lib.add(ECHO_HANDLER);
    let prog = commit(&echo_server(&hex));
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
            let r = run(&prog2, engine, args, &mut host, &lib2, 100_000);
            (r, host.task_failures.clone())
        });
        let echoes = with_timeout(30, move || {
            // Client 1 connects first but says nothing until client 2 has been served: a
            // sequential schedule would block in handler 1's read and never accept client 2.
            let mut c1 = connect(port);
            let mut c2 = connect(port);
            let e2 = echo(&mut c2, b"two\n");
            let e1 = echo(&mut c1, b"one\n");
            let mut c3 = connect(port);
            let e3 = echo(&mut c3, b"three\n");
            (e1, e2, e3)
        });
        assert_eq!(echoes.0, b"one\n", "{engine:?}");
        assert_eq!(echoes.1, b"two\n", "{engine:?}");
        assert_eq!(echoes.2, b"three\n", "{engine:?}");
        let (r, failures) = with_timeout(30, move || server.join().unwrap());
        let r = r.unwrap_or_else(|e| panic!("{engine:?}: {e:?}"));
        assert_eq!(r[0], HostResult::Cap(ResourceId::Net));
        assert_eq!(r[1], HostResult::Cap(ResourceId::Sched));
        assert_eq!(r[2], HostResult::I64(3), "{engine:?}: three connections");
        assert_eq!(sum_tag(&r[3]), 0, "{engine:?}: no spawn refused");
        assert_eq!(sum_tag(&r[4]), 0, "{engine:?}: listener closed");
        assert!(failures.is_empty(), "{engine:?}: {failures:?}");
    }
}

// ---- failure, refusal, fuel ------------------------------------------------------------

/// Spawns `task` on `%n` (i64) and returns its sum and `%n + 1`.
fn copy_root(task_hex: &str) -> String {
    format!(
        r#"(program [sched] ((%s (cap sched)) (%n i64)) -> ((cap sched) (sum () (i64 i64)) i64)
  ((%s1 %sp) (spawn #{task_hex} [] (i64) %s %n))
  (%one (const i64 1))
  (%m (prim add %n %one))
  (results %s1 %sp %m))"#
    )
}

/// Loops `n` times (about `n` fuel) and returns the count.
fn looper(n: i64) -> String {
    format!(
        r#"(program [] ((%x i64)) -> (i64)
  (%z (const i64 0))
  (%r
    (theta ((%i i64 %z))
      (%one (const i64 1))
      (%j (prim add %i %one))
      (%lim (const i64 {n}))
      (%c (prim lt %j %lim))
      (results %c %j)))
  (results %r))"#
    )
}

#[test]
fn task_failure_is_reported_and_does_not_change_the_result() {
    let mut lib = Lib::default();
    let hex = lib.add(&looper(1_000));
    let missing = "99".repeat(32);
    for (target, what) in [(hex, "out of fuel"), (missing, "unresolved")] {
        let prog = commit(&copy_root(&target));
        let args = || vec![HostArg::Cap(ResourceId::Sched), HostArg::I64(4)];
        for engine in ENGINES {
            let mut rec = RecordingHost::default();
            let r = run(&prog, engine, args(), &mut rec, &lib, 100)
                .unwrap_or_else(|e| panic!("{engine:?} {what}: {e:?}"));
            assert_eq!(
                sum_tag(&r[1]),
                0,
                "{engine:?} {what}: the spawn itself succeeded"
            );
            assert_eq!(r[2], HostResult::I64(5));
            assert_eq!(rec.task_failures.len(), 1, "{engine:?} {what}");
            assert_eq!(rec.task_failures[0].0, 0, "seq of the first task");

            let mut os = OsHost::new();
            let r2 = run(&prog, engine, args(), &mut os, &lib, 100)
                .unwrap_or_else(|e| panic!("{engine:?} {what}: {e:?}"));
            assert_eq!(r, r2, "{engine:?} {what}");
            assert_eq!(os.task_failures.len(), 1, "{engine:?} {what}");
            assert_eq!(os.task_failures[0].0, 0);
        }
    }
}

/// A host that refuses every task.
struct Refusing;

impl HostEnv for Refusing {
    fn stdout_write(&mut self, _msg: &str) {}
    fn spawn_allowed(&mut self) -> Result<(), i64> {
        Err(EAGAIN)
    }
}

#[test]
fn a_refused_spawn_hands_every_argument_back() {
    let mut lib = Lib::default();
    let hex = lib.add(&looper(3));
    let prog = commit(&copy_root(&hex));
    let sum_ty = vec![vec![], vec![Type::I64, Type::I64]];
    for engine in ENGINES {
        let args = vec![HostArg::Cap(ResourceId::Sched), HostArg::I64(4)];
        let r = run(&prog, engine, args, &mut Refusing, &lib, 100).unwrap();
        assert_eq!(
            r[1],
            HostResult::Sum {
                variants: sum_ty.clone(),
                tag: 1,
                fields: vec![HostResult::I64(4), HostResult::I64(EAGAIN)],
            },
            "{engine:?}"
        );
    }

    // A cap argument comes back too: `OsHost` at its task limit refuses with `EAGAIN`.
    let mut lib = Lib::default();
    let hex = lib.add(SENDER_CLOSES);
    let src = format!(
        r#"(program [sched] ((%s (cap sched))) -> ((cap sched) (sum () ((cap tx) i64)) (sum () ((cap rx) i64)))
  ((%s1 %ch) (bedrock chan_new %s))
  ((%s3 %sp %rc)
    (match %ch
      (arm 0 (%tx %rx)
        ((%s2 %sp0) (spawn #{hex} [sched] ((cap tx)) %s1 %tx))
        (%rc0 (bedrock rx_close %rx))
        (results %s2 %sp0 %rc0))
      (arm 1 (%e)
        (%no (inject (sum () ((cap tx) i64)) 0))
        (%nr (inject (sum () ((cap rx) i64)) 0))
        (results %s1 %no %nr))))
  (results %s3 %sp %rc))"#
    );
    let prog = commit(&src);
    for engine in ENGINES {
        let mut os = OsHost::new();
        os.task_limit = 0;
        let r = run(
            &prog,
            engine,
            vec![HostArg::Cap(ResourceId::Sched)],
            &mut os,
            &lib,
            100,
        )
        .unwrap();
        let HostResult::Sum { tag, fields, .. } = &r[1] else {
            panic!("{r:?}");
        };
        assert_eq!(*tag, 1, "{engine:?}");
        assert_eq!(
            fields,
            &vec![HostResult::Cap(ResourceId::Tx), HostResult::I64(EAGAIN)]
        );
        assert!(os.task_failures.is_empty());
    }
}

#[test]
fn a_task_is_not_charged_to_its_spawner() {
    // The task loops ~40 times and the root ~40 more after the spawn. Together they would
    // exceed 60 fuel; the task starts with what is left at the spawn and is not charged back.
    let mut lib = Lib::default();
    let hex = lib.add(&looper(40));
    let src = format!(
        r#"(program [sched] ((%s (cap sched)) (%n i64)) -> ((cap sched) (sum () (i64 i64)) i64)
  ((%s1 %sp) (spawn #{hex} [] (i64) %s %n))
  ((%sp1 %n1) (seq %sp %n))
  (%z (const i64 0))
  (%r
    (theta ((%i i64 %z))
      (%one (const i64 1))
      (%j (prim add %i %one))
      (%lim (const i64 40))
      (%c (prim lt %j %lim))
      (results %c %j)))
  (%out (prim add %r %n1))
  (results %s1 %sp1 %out))"#
    );
    let prog = commit(&src);
    for engine in ENGINES {
        let args = || vec![HostArg::Cap(ResourceId::Sched), HostArg::I64(2)];
        let mut rec = RecordingHost::default();
        let r = run(&prog, engine, args(), &mut rec, &lib, 60).unwrap();
        assert_eq!(r[2], HostResult::I64(42), "{engine:?}");
        assert!(rec.task_failures.is_empty(), "{:?}", rec.task_failures);
        let mut os = OsHost::new();
        assert_eq!(run(&prog, engine, args(), &mut os, &lib, 60).unwrap(), r);
        assert!(os.task_failures.is_empty(), "{:?}", os.task_failures);
        // Spawn itself costs 1: with the root's loop alone needing ~40, too little fuel for
        // the root still fails the run.
        let mut rec = RecordingHost::default();
        assert_eq!(
            run(&prog, engine, args(), &mut rec, &lib, 20),
            Err(Fail::OutOfFuel),
            "{engine:?}"
        );
    }
}

// ---- tasks spawning tasks, spawn inside par -------------------------------------------

#[test]
fn a_task_holding_sched_spawns_a_subtask() {
    let mut lib = Lib::default();
    let leaf = lib.add(SENDER_CLOSES);
    // The middle task gets a second `Cap<Sched>` and the `Tx`, and spawns the leaf.
    let middle = lib.add(&format!(
        r#"(program [sched] ((%s (cap sched)) (%tx (cap tx))) -> ((cap sched) (sum () ((cap tx) i64)))
  ((%s1 %sp) (spawn #{leaf} [sched] ((cap tx)) %s %tx))
  (results %s1 %sp))"#
    ));
    let src = format!(
        r#"(program [sched] ((%s (cap sched)) (%s2 (cap sched))) -> ((cap sched) (sum () ((cap sched) (cap tx) i64)) bool bytes i64 i64 (sum () ((cap rx) i64)) (sum () ((cap sched))))
  ((%s1 %ch) (bedrock chan_new %s))
  ((%s3 %sp %ok %data %err %err2 %rc %left)
    (match %ch
      (arm 0 (%tx %rx)
        ((%sa %sp0) (spawn #{middle} [sched] ((cap sched) (cap tx)) %s1 %s2 %tx))
        ((%sp1 %rx1) (seq %sp0 %rx))
        ((%rx2 %ok0 %data0 %err0) (bedrock chan_recv %rx1))
        ((%rx3 %ok1 %data1 %err1) (bedrock chan_recv %rx2))
        (%rc0 (bedrock rx_close %rx3))
        (%none (inject (sum () ((cap sched))) 0))
        (results %sa %sp1 %ok0 %data0 %err0 %err1 %rc0 %none))
      (arm 1 (%e)
        (%no (inject (sum () ((cap sched) (cap tx) i64)) 0))
        (%f (const bool false))
        (%nb (const bytes #x""))
        (%nr (inject (sum () ((cap rx) i64)) 0))
        (%back (inject (sum () ((cap sched))) 1 %s2))
        (results %s1 %no %f %nb %e %e %nr %back))))
  (results %s3 %sp %ok %data %err %err2 %rc %left))"#
    );
    let prog = commit(&src);
    let args = || {
        vec![
            HostArg::Cap(ResourceId::Sched),
            HostArg::Cap(ResourceId::Sched),
        ]
    };
    for engine in ENGINES {
        let (prog2, lib2) = (prog.clone(), lib.clone());
        let (r, failures) = with_timeout(30, move || {
            let mut os = OsHost::new();
            let r = run(&prog2, engine, args(), &mut os, &lib2, 10_000);
            (r, os.task_failures.clone())
        });
        let r = r.unwrap_or_else(|e| panic!("{engine:?}: {e:?}"));
        check_chan_results(&r, &format!("{engine:?} OsHost"));
        assert!(failures.is_empty(), "{failures:?}");

        let mut rec = RecordingHost::default();
        let r = run(&prog, engine, args(), &mut rec, &lib, 10_000).unwrap();
        check_chan_results(&r, &format!("{engine:?} RecordingHost"));
        assert!(rec.task_failures.is_empty(), "{:?}", rec.task_failures);
        assert_eq!(sum_tag(&r[7]), 0);
        // The middle task's results (its sched cap) were reclaimed.
        assert!(
            rec.reclaimed.iter().any(|c| c.0 == ResourceId::Sched),
            "{:?}",
            rec.reclaimed
        );
    }
}

#[test]
fn spawn_inside_a_par_branch() {
    let mut lib = Lib::default();
    let hex = lib.add(SENDER_CLOSES);
    // Branch 0 spawns the sender; branch 1 receives. Sequentially branch 0 (and its inline
    // task) runs first; concurrently branch 1 waits for the task's message.
    let src = format!(
        r#"(program [sched] ((%s (cap sched))) -> ((cap sched) (sum () ((cap tx) i64)) bool bytes (sum () ((cap rx) i64)))
  ((%s1 %ch) (bedrock chan_new %s))
  ((%s3 %sp %ok %data %rc)
    (match %ch
      (arm 0 (%tx %rx)
        ((%s2 %sp0 %ok0 %data0 %rc0)
          (par
            (branch
              ((%sb %spb) (spawn #{hex} [sched] ((cap tx)) %s1 %tx))
              (results %sb %spb))
            (branch
              ((%rx1 %okb %datab %errb) (bedrock chan_recv %rx))
              (%rcb (bedrock rx_close %rx1))
              (results %okb %datab %rcb))))
        (results %s2 %sp0 %ok0 %data0 %rc0))
      (arm 1 (%e)
        (%no (inject (sum () ((cap tx) i64)) 0))
        (%f (const bool false))
        (%nb (const bytes #x""))
        (%nr (inject (sum () ((cap rx) i64)) 0))
        (results %s1 %no %f %nb %nr))))
  (results %s3 %sp %ok %data %rc))"#
    );
    let prog = commit(&src);
    for engine in ENGINES {
        let (prog2, lib2) = (prog.clone(), lib.clone());
        let r = with_timeout(30, move || {
            let mut os = OsHost::new();
            run(
                &prog2,
                engine,
                vec![HostArg::Cap(ResourceId::Sched)],
                &mut os,
                &lib2,
                10_000,
            )
        })
        .unwrap_or_else(|e| panic!("{engine:?}: {e:?}"));
        let mut rec = RecordingHost::default();
        let r2 = run(
            &prog,
            engine,
            vec![HostArg::Cap(ResourceId::Sched)],
            &mut rec,
            &lib,
            10_000,
        )
        .unwrap_or_else(|e| panic!("{engine:?}: {e:?}"));
        for (r, what) in [(r, "OsHost"), (r2, "RecordingHost")] {
            assert_eq!(sum_tag(&r[1]), 0, "{engine:?} {what}");
            assert_eq!(r[2], HostResult::Bool(true), "{engine:?} {what}");
            assert_eq!(r[3], HostResult::Bytes(b"hi".to_vec()), "{engine:?} {what}");
            assert_eq!(sum_tag(&r[4]), 0, "{engine:?} {what}");
        }
    }
}
