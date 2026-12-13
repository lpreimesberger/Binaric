//! v0.9b `spawn` on the `#![no_std]` VM (`binaric-embed`): it validates opcode 34 at load.
//! Since v0.14 phase 2 a spawned task is made ready and runs when the spawner parks or ends
//! (run until block); before, it ran inline inside `spawn`. Every program is also run on the
//! std BIRC VM over `RecordingHost` (which does not fork, so it runs the task inline):
//! results, stdout, reclaimed caps and task failures must agree wherever the program's
//! output does not depend on the order of spawner and task, and the places where the device
//! schedule differs are asserted separately (the order tasks end in; fuel, which the device
//! charges to every task).

use binaric::bytecode::{compile_to_bytecode, vm_exec, BytecodeImage, Instr, VmError};
use binaric::embed_demo::embed_outputs_to_host;
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::interp::{HostArg, HostResult, InterpError, RecordingHost, SubgraphResolver};
use binaric::ir::{ResourceId, SubgraphHash};
use binaric::sexpr::parse_program;
use binaric_embed::{
    vm_exec as embed_exec, EmbedError, EmbedHost, HostArg as EArg, ResourceId as ERes,
    SliceResolver, VmScratch, XipImage, OP_SPAWN,
};
use std::collections::HashMap;

#[derive(Debug, PartialEq, Eq)]
enum Fail {
    OutOfFuel,
    Other(String),
}

/// Embed host recording stdout, reclaimed caps and task failures.
#[derive(Default)]
struct EHost {
    lines: Vec<String>,
    reclaimed: Vec<ERes>,
    failures: Vec<(u32, EmbedError)>,
}

impl EmbedHost for EHost {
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

fn exec_bytes(prog: &CommittedProgram) -> Vec<u8> {
    let image = compile_to_bytecode(prog);
    BytecodeImage::from_bytes(&image.to_bytes()).expect("std validator accepts the image");
    image.to_exec_bytes()
}

/// Runs `root` (with subgraphs `lib`) on BIRC over `RecordingHost` and on the embed VM, asserts
/// they agree, and returns both hosts.
fn both(
    root: &str,
    lib: &[&str],
    args: Vec<HostArg>,
    eargs: &[EArg<'_>],
    fuel: u64,
) -> (Result<Vec<HostResult>, Fail>, RecordingHost, EHost) {
    both_impl(root, lib, args, eargs, fuel, true)
}

/// `both`, with `same_failures` false when the program's task failures legitimately differ:
/// the device has one fuel counter for the whole run, std gives each task a copy.
fn both_impl(
    root: &str,
    lib: &[&str],
    args: Vec<HostArg>,
    eargs: &[EArg<'_>],
    fuel: u64,
    same_failures: bool,
) -> (Result<Vec<HostResult>, Fail>, RecordingHost, EHost) {
    let mut map = Lib::default();
    let mut lib_bytes = Vec::new();
    for src in lib {
        let p = commit(src);
        lib_bytes.push(exec_bytes(&p));
        map.0.insert(SubgraphHash(p.hash), p);
    }
    let prog = commit(root);
    let bytes = exec_bytes(&prog);
    assert!(
        compile_to_bytecode(&prog)
            .to_exec_bytes()
            .contains(&OP_SPAWN),
        "the root spawns"
    );

    let mut rec = RecordingHost::default();
    let r1 =
        vm_exec(&compile_to_bytecode(&prog), args, &mut rec, &map, fuel).map_err(|e| match e {
            VmError::OutOfFuel(_) => Fail::OutOfFuel,
            other => Fail::Other(other.to_string()),
        });

    let xips: Vec<XipImage<'_>> = lib_bytes
        .iter()
        .map(|b| XipImage::validate(b, u64::MAX).expect("embed accepts the task image"))
        .collect();
    let xip = XipImage::validate(&bytes, u64::MAX).expect("embed accepts the spawning image");
    let mut eh = EHost::default();
    let mut scratch: VmScratch<128, 1024> = VmScratch::new();
    let r2 = match embed_exec(
        &xip,
        eargs,
        &mut eh,
        &SliceResolver(&xips),
        &mut scratch,
        fuel,
    ) {
        Ok(outs) => Ok(embed_outputs_to_host(&xip, &outs).expect("outputs convert")),
        Err(EmbedError::OutOfFuel { .. }) => Err(Fail::OutOfFuel),
        Err(other) => Err(Fail::Other(format!("{other:?}"))),
    };
    match (&r1, &r2) {
        (Ok(a), Ok(b)) => assert_eq!(a, b, "BIRC != embed"),
        (Err(Fail::OutOfFuel), e) => assert_eq!(e, &Err(Fail::OutOfFuel)),
        _ => panic!("BIRC {r1:?} != embed {r2:?}"),
    }
    assert_eq!(rec.lines, eh.lines, "stdout differs");
    if same_failures {
        assert_eq!(
            rec.task_failures.len(),
            eh.failures.len(),
            "task failures differ: {:?} vs {:?}",
            rec.task_failures,
            eh.failures
        );
    }
    (r1, rec, eh)
}

/// Prints `%m` and returns the stdout cap (the host reclaims it).
const PRINTER: &str = r#"(program [io] ((%o (cap stdout)) (%m str)) -> ((cap stdout))
  (%o1 (bedrock stdout_write %o %m))
  (results %o1))"#;

fn hex(src: &str) -> String {
    SubgraphHash(commit(src).hash).to_hex()
}

/// Prints "a", hands stdout to a printer task (which prints "b"), returns the spawn sum.
fn print_root(task: &str) -> String {
    format!(
        r#"(program [io sched] ((%s (cap sched)) (%out (cap stdout))) -> ((cap sched) (sum () ((cap stdout) str i64)))
  (%a (const str "a"))
  (%o1 (bedrock stdout_write %out %a))
  (%b (const str "b"))
  ((%s1 %sp) (spawn #{} [io] ((cap stdout) str) %s %o1 %b))
  (results %s1 %sp))"#,
        hex(task)
    )
}

fn sched_out_args() -> (Vec<HostArg>, [EArg<'static>; 2]) {
    (
        vec![
            HostArg::Cap(ResourceId::Sched),
            HostArg::Cap(ResourceId::Stdout),
        ],
        [EArg::Cap(ERes::Sched), EArg::Cap(ERes::Stdout)],
    )
}

#[test]
fn a_task_runs_after_its_spawner_and_its_caps_are_reclaimed() {
    let (args, eargs) = sched_out_args();
    let (r, rec, eh) = both(&print_root(PRINTER), &[PRINTER], args, &eargs, 1_000);
    let r = r.unwrap();
    assert!(matches!(&r[1], HostResult::Sum { tag: 0, .. }), "{r:?}");
    assert_eq!(eh.lines, vec!["a", "b"]);
    assert_eq!(rec.reclaimed.len(), 1);
    assert_eq!(rec.reclaimed[0].0, ResourceId::Stdout);
    assert_eq!(eh.reclaimed, vec![ERes::Stdout]);
}

#[test]
fn a_failing_task_is_reported_and_the_root_still_returns() {
    // The task prints, then loops past the fuel it was given.
    let looping = r#"(program [io] ((%o (cap stdout)) (%m str)) -> ((cap stdout))
  (%o1 (bedrock stdout_write %o %m))
  (%z (const i64 0))
  (%r
    (theta ((%i i64 %z))
      (%one (const i64 1))
      (%j (prim add %i %one))
      (%lim (const i64 1000))
      (%c (prim lt %j %lim))
      (results %c %j)))
  (results %o1))"#;
    let (args, eargs) = sched_out_args();
    let (r, rec, eh) = both(&print_root(looping), &[looping], args, &eargs, 100);
    assert!(matches!(&r.unwrap()[1], HostResult::Sum { tag: 0, .. }));
    assert_eq!(eh.lines, vec!["a", "b"]);
    assert_eq!(rec.task_failures[0].0, 0);
    assert!(matches!(
        eh.failures[..],
        [(0, EmbedError::OutOfFuel { .. })]
    ));
    // The embed VM reclaims a failed task's live caps too (its ledger must stay exact).
    assert_eq!(eh.reclaimed, vec![ERes::Stdout]);

    // Unresolvable target: same story, nothing printed by the task.
    let (args, eargs) = sched_out_args();
    let (r, _rec, eh) = both(&print_root(PRINTER), &[], args, &eargs, 100);
    assert!(r.is_ok());
    assert_eq!(eh.lines, vec!["a"]);
    assert!(matches!(eh.failures[..], [(0, EmbedError::CalleeNotFound)]));
}

#[test]
fn a_task_is_charged_to_the_one_fuel_counter() {
    let looper = r#"(program [] ((%x i64)) -> (i64)
  (%z (const i64 0))
  (%r
    (theta ((%i i64 %z))
      (%one (const i64 1))
      (%j (prim add %i %one))
      (%lim (const i64 40))
      (%c (prim lt %j %lim))
      (results %c %j)))
  (results %r))"#;
    let root = format!(
        r#"(program [sched] ((%s (cap sched)) (%n i64)) -> ((cap sched) (sum () (i64 i64)) i64)
  ((%s1 %sp) (spawn #{} [] (i64) %s %n))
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
  (results %s1 %sp1 %out))"#,
        hex(looper)
    );
    let args = || vec![HostArg::Cap(ResourceId::Sched), HostArg::I64(2)];
    let eargs = [EArg::Cap(ERes::Sched), EArg::I64(2)];
    // A 40-step loop costs 40 (each pass through its back-edge test is charged). std: the
    // task starts with a copy of the spawner's fuel (60 - 1 for the spawn), so both finish.
    // The device has one counter: the root finishes first (the task has not run yet) and
    // leaves 60 - 1 - 40 = 19, which the task then runs out of (it needs 40). The root's results are the same; the task is a
    // failed task.
    let (r, rec, eh) = both_impl(&root, &[looper], args(), &eargs, 60, false);
    assert_eq!(r.unwrap()[2], HostResult::I64(42));
    assert!(rec.task_failures.is_empty());
    assert!(matches!(
        eh.failures[..],
        [(0, EmbedError::OutOfFuel { .. })]
    ));
    // With 1 + 40 + 40 = 81 units both agree: no failures anywhere.
    let (r, _, eh) = both(&root, &[looper], args(), &eargs, 81);
    assert_eq!(r.unwrap()[2], HostResult::I64(42));
    assert!(eh.failures.is_empty());
    let (r, _, eh) = both_impl(&root, &[looper], args(), &eargs, 80, false);
    assert!(r.is_ok());
    assert_eq!(eh.failures.len(), 1);
    // The root out of fuel is the run's error, on both. (std's task has already run inline
    // and failed on its own copy; the device never started it: the run ended first.)
    let (r, rec, eh) = both_impl(&root, &[looper], args(), &eargs, 20, false);
    assert_eq!(rec.task_failures.len(), 1);
    assert!(eh.failures.is_empty());
    assert_eq!(r, Err(Fail::OutOfFuel));
}

#[test]
fn nested_spawns_and_spawn_inside_par() {
    // A middle task with a second sched cap spawns the printer.
    let middle = format!(
        r#"(program [io sched] ((%s (cap sched)) (%o (cap stdout)) (%m str)) -> ((cap sched) (sum () ((cap stdout) str i64)))
  ((%s1 %sp) (spawn #{} [io] ((cap stdout) str) %s %o %m))
  (results %s1 %sp))"#,
        hex(PRINTER)
    );
    let root = format!(
        r#"(program [io sched] ((%s (cap sched)) (%s2 (cap sched)) (%out (cap stdout))) -> ((cap sched) (sum () ((cap sched) (cap stdout) str i64)))
  (%m (const str "deep"))
  ((%s1 %sp) (spawn #{} [io sched] ((cap sched) (cap stdout) str) %s %s2 %out %m))
  (results %s1 %sp))"#,
        hex(&middle)
    );
    let args = vec![
        HostArg::Cap(ResourceId::Sched),
        HostArg::Cap(ResourceId::Sched),
        HostArg::Cap(ResourceId::Stdout),
    ];
    let eargs = [
        EArg::Cap(ERes::Sched),
        EArg::Cap(ERes::Sched),
        EArg::Cap(ERes::Stdout),
    ];
    let (r, rec, eh) = both(&root, &[PRINTER, &middle], args, &eargs, 1_000);
    assert!(r.is_ok());
    assert_eq!(eh.lines, vec!["deep"]);
    // Run until block: the middle task ends first (it only spawns the printer) and gives
    // back its sched cap; then the printer prints and ends, giving back stdout. Run inline,
    // as std does, the inner task ends first.
    assert_eq!(eh.reclaimed, vec![ERes::Sched, ERes::Stdout]);
    let rec_kinds: Vec<ResourceId> = rec.reclaimed.iter().map(|c| c.0.clone()).collect();
    assert_eq!(rec_kinds, vec![ResourceId::Stdout, ResourceId::Sched]);

    // Spawn in a par branch; the other branch is pure.
    let root = format!(
        r#"(program [io sched] ((%s (cap sched)) (%out (cap stdout)) (%n i64)) -> ((cap sched) (sum () ((cap stdout) str i64)) i64)
  ((%s1 %sp %k)
    (par
      (branch
        (%m (const str "branch"))
        ((%sb %spb) (spawn #{} [io] ((cap stdout) str) %s %out %m))
        (results %sb %spb))
      (branch
        (%kk (prim mul %n %n))
        (results %kk))))
  (results %s1 %sp %k))"#,
        hex(PRINTER)
    );
    let args = vec![
        HostArg::Cap(ResourceId::Sched),
        HostArg::Cap(ResourceId::Stdout),
        HostArg::I64(7),
    ];
    let eargs = [
        EArg::Cap(ERes::Sched),
        EArg::Cap(ERes::Stdout),
        EArg::I64(7),
    ];
    let (r, _, eh) = both(&root, &[PRINTER], args, &eargs, 1_000);
    assert_eq!(r.unwrap()[2], HostResult::I64(49));
    assert_eq!(eh.lines, vec!["branch"]);
}

#[test]
fn malformed_spawn_encodings_are_refused_at_load() {
    let root = print_root(PRINTER);
    let prog = commit(&root);
    let image = compile_to_bytecode(&prog);
    let bytes = image.to_exec_bytes();
    XipImage::validate(&bytes, u64::MAX).expect("well-formed");
    let at = image
        .code
        .iter()
        .position(|i| matches!(i, Instr::Spawn { .. }))
        .expect("a spawn");
    let pos = image.instr_byte_offsets()[at] as usize;
    assert_eq!(bytes[pos], OP_SPAWN);
    // Encoding: opcode, u16 target_idx, u16 sum_idx, u16-counted args, sched_dst, sum_dst.
    let corrupt = |off: usize, val: u8| {
        let mut bad = bytes.clone();
        bad[pos + off] = val;
        XipImage::validate(&bad, u64::MAX).err()
    };
    assert_eq!(corrupt(1, 0xff), Some(EmbedError::CallIdxOutOfBounds));
    assert_eq!(corrupt(3, 0xff), Some(EmbedError::SumIdxOutOfBounds));
    // One argument register fewer than the target takes.
    let argc = bytes[pos + 5];
    assert!(corrupt(5, argc - 1).is_some());
}
