//! v0.14 phase 1: the embed VM runs on an explicit frame stack instead of recursing in Rust.
//! The refactor must not change anything a program can see, so these scenarios pin a
//! fingerprint (result or error, host effects in order, instruction/call counts, register and
//! arena peaks, and the least fuel that succeeds) captured from the recursive VM before the
//! change. They cover the corners the frame stack now owns: the depth limit counted across
//! call/par/spawn, an error unwinding through call and par frames to a spawned task's
//! boundary, and fuel running out exactly at a `Return`.

use binaric::bytecode::compile_to_bytecode;
use binaric::embed_demo::embed_outputs_to_host;
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::ir::SubgraphHash;
use binaric::sexpr::parse_program;
use binaric_embed::{
    vm_exec as embed_exec, EmbedError, EmbedHost, HostArg as EArg, ResourceId as ERes,
    SliceResolver, VmScratch, XipImage,
};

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

/// Everything observable about one run.
fn run_once(root: &str, libs: &[String], args: &[EArg<'_>], fuel: u64) -> (String, EHost) {
    let lib_bytes: Vec<Vec<u8>> = libs.iter().map(|s| exec_bytes(s)).collect();
    let xips: Vec<XipImage<'_>> = lib_bytes
        .iter()
        .map(|b| XipImage::validate(b, u64::MAX).expect("lib image validates"))
        .collect();
    let bytes = exec_bytes(root);
    let xip = XipImage::validate(&bytes, u64::MAX).expect("root image validates");
    let mut host = EHost::default();
    // v0.14 phase 2: each task owns 1/MAX_TASKS of the register file and arena, so the task
    // scenarios (a task seven calls deep needs 30 registers) run on a scratch big enough for
    // that slice. The non-spawn scenarios do not care about capacity: their numbers are
    // unchanged from the recursive VM.
    let mut scratch: VmScratch<256, 2048> = VmScratch::new();
    let r = embed_exec(
        &xip,
        args,
        &mut host,
        &SliceResolver(&xips),
        &mut scratch,
        fuel,
    );
    let shown = match r {
        Ok(outs) => format!("{:?}", embed_outputs_to_host(&xip, &outs).unwrap()),
        Err(e) => format!("Err({e:?})"),
    };
    let fp = format!(
        "{shown} | instrs={} calls={} regs={} str={}",
        scratch.instrs_executed,
        scratch.calls_executed,
        scratch.peak_regs_used,
        scratch.peak_str_used
    );
    (fp, host)
}

/// Fingerprint at ample fuel, plus the least fuel that does not end in `OutOfFuel` and what
/// one unit less does (the error and its pc).
fn fingerprint(root: &str, libs: &[String], args: &[EArg<'_>]) -> String {
    let (fp, host) = run_once(root, libs, args, 1_000);
    let mut min = 0;
    while run_once(root, libs, args, min).0.contains("OutOfFuel") {
        min += 1;
        assert!(min < 1_000, "never succeeds");
    }
    let below = if min > 0 {
        run_once(root, libs, args, min - 1).0
    } else {
        "-".into()
    };
    // Every small fuel too: tasks run on whatever the spawner has left, so the sweep reaches
    // OutOfFuel inside nested frames of a task. Folded to a digest to keep the table short.
    let mut digest: u64 = 0xcbf2_9ce4_8422_2325;
    for fuel in 0..16 {
        let (fp, h) = run_once(root, libs, args, fuel);
        for b in format!(
            "{fuel}:{fp}:{:?}:{:?}:{:?}",
            h.lines, h.reclaimed, h.failures
        )
        .bytes()
        {
            digest = (digest ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        }
    }
    format!(
        "{fp} | lines={:?} reclaimed={:?} failures={:?} | min_fuel={min} below={} | sweep={digest:016x}",
        host.lines,
        host.reclaimed,
        host.failures,
        below.split(" | ").next().unwrap()
    )
}

/// Fails with `CalleeNotFound` one frame down: its own callee is not in the library.
const BAD: &str = r#"(program [] ((%n i64)) -> (i64)
  (%r (call #9999999999999999999999999999999999999999999999999999999999999999 [] (i64) -> (i64) %n))
  (results %r))"#;

/// `m` nested callees: `libs[0]` adds 1, each next one calls the one before and adds 1.
fn chain_libs(m: usize) -> Vec<String> {
    let mut libs = vec![r#"(program [] ((%n i64)) -> (i64)
  (%one (const i64 1))
  (%r (prim add %n %one))
  (results %r))"#
        .to_string()];
    for _ in 1..m {
        let below = hex(libs.last().unwrap());
        libs.push(format!(
            r#"(program [] ((%n i64)) -> (i64)
  (%one (const i64 1))
  (%c (call #{below} [] (i64) -> (i64) %n))
  (%r (prim add %c %one))
  (results %r))"#
        ));
    }
    libs
}

/// `frames` frames in all: the root plus `frames - 1` nested callees.
fn chain(frames: usize) -> (String, Vec<String>) {
    let libs = chain_libs(frames - 1);
    let top = hex(libs.last().unwrap());
    let root = format!(
        r#"(program [] ((%n i64)) -> (i64)
  (%c (call #{top} [] (i64) -> (i64) %n))
  (results %c))"#
    );
    (root, libs)
}

/// An instruction defining `%v{levels}`: `levels` nested one-branch `par`s (a branch is one
/// frame) around `leaf`, which defines `%v0`.
fn par_nest(levels: usize, leaf: &str) -> String {
    if levels == 0 {
        return leaf.to_string();
    }
    format!(
        "(%v{levels} (par (branch {} (results %v{}))))",
        par_nest(levels - 1, leaf),
        levels - 1
    )
}

fn par_root(levels: usize, leaf: &str) -> String {
    format!(
        "(program [] ((%n i64)) -> (i64)\n  {}\n  (results %v{levels}))",
        par_nest(levels, leaf)
    )
}

const N: [EArg<'static>; 1] = [EArg::I64(5)];
const SCHED_OUT: [EArg<'static>; 2] = [EArg::Cap(ERes::Sched), EArg::Cap(ERes::Stdout)];

/// Prints "a", then hands stdout and "b" to `task` (which must take `((cap stdout) str)`).
fn spawner(task: &str) -> String {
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

/// A task that prints, then runs `body` (defining `%y`, an i64) and returns `%y` too.
fn task(body: &str) -> String {
    format!(
        r#"(program [io] ((%o (cap stdout)) (%m str)) -> ((cap stdout) i64)
  (%o1 (bedrock stdout_write %o %m))
  (%five (const i64 5))
  {body}
  (results %o1 %y))"#
    )
}

fn scenarios() -> Vec<(String, String, Vec<String>, Vec<EArg<'static>>)> {
    let v = std::cell::RefCell::new(Vec::new());
    let add = |name: &str, root: String, libs: Vec<String>, args: &[EArg<'static>]| {
        v.borrow_mut()
            .push((name.to_string(), root, libs, args.to_vec()));
    };
    for frames in [2, 8, 9, 10] {
        let (root, libs) = chain(frames);
        add(&format!("calls {frames}"), root, libs, &N);
    }
    for levels in [1, 8, 9] {
        add(
            &format!("par nest {levels}"),
            par_root(levels, "(%v0 (prim add %n %n))"),
            vec![],
            &N,
        );
    }
    // par frames and call frames share one depth budget: 1 + 3 branches + callees.
    for callees in [5, 6] {
        let libs = chain_libs(callees);
        let top = hex(libs.last().unwrap());
        add(
            &format!("par 3 + {callees} callees"),
            par_root(3, &format!("(%v0 (call #{top} [] (i64) -> (i64) %n))")),
            libs,
            &N,
        );
    }
    // Several branches; a later branch calls, and results land in the parent's registers.
    let libs = chain_libs(2);
    let top = hex(libs.last().unwrap());
    add(
        "par wide",
        format!(
            r#"(program [] ((%n i64)) -> (i64 i64 i64)
  ((%a %b %c)
    (par
      (branch (%x (prim add %n %n)) (results %x))
      (branch (%y (call #{top} [] (i64) -> (i64) %n)) (results %y))
      (branch (%z (prim mul %n %n)) (results %z))))
  (results %a %b %c))"#
        ),
        libs,
        &N,
    );
    // A call whose callee pars, and a par branch whose callee pars again.
    let inner = par_root(2, "(%v0 (prim add %n %n))");
    let inner_h = hex(&inner);
    add(
        "call into par",
        format!(
            r#"(program [] ((%n i64)) -> (i64)
  (%c (call #{inner_h} [] (i64) -> (i64) %n))
  (results %c))"#
        ),
        vec![inner.clone()],
        &N,
    );
    add(
        "par into call into par",
        par_root(2, &format!("(%v0 (call #{inner_h} [] (i64) -> (i64) %n))")),
        vec![inner],
        &N,
    );
    // Errors without a task around them: they reach the root unchanged.
    let bad_h = hex(BAD);
    add(
        "error in call in par",
        par_root(2, &format!("(%v0 (call #{bad_h} [] (i64) -> (i64) %n))")),
        vec![BAD.to_string()],
        &N,
    );
    // Tasks.
    let spawn_case = |name: &str, body: String, libs: Vec<String>| {
        let t = task(&body);
        let mut all = vec![t.clone()];
        all.extend(libs);
        (name.to_string(), spawner(&t), all, SCHED_OUT.to_vec())
    };
    let push = |c: (String, String, Vec<String>, Vec<EArg<'static>>)| v.borrow_mut().push(c);
    push(spawn_case(
        "task ok",
        "(%y (prim add %five %five))".into(),
        vec![],
    ));
    // A task has its own frame stack (phase 2): its base frame plus 8 callees fit, the 9th
    // callee is one too many. (Before phase 2 a task stacked on its spawner's frames, so the
    // limit was 7 callees.)
    for callees in [7, 8, 9] {
        let libs = chain_libs(callees);
        let top = hex(libs.last().unwrap());
        push(spawn_case(
            &format!("task calls {callees} deep"),
            format!("(%y (call #{top} [] (i64) -> (i64) %five))"),
            libs,
        ));
    }
    let bad_h = hex(BAD);
    push(spawn_case(
        "task: call in par branch fails",
        format!("(%y (par (branch (%q (call #{bad_h} [] (i64) -> (i64) %five)) (results %q))))"),
        vec![BAD.to_string()],
    ));
    let libs = chain_libs(3);
    let top = hex(libs.last().unwrap());
    push(spawn_case(
        "task: call in par branch ok",
        format!("(%y (par (branch (%q (call #{top} [] (i64) -> (i64) %five)) (results %q))))"),
        libs,
    ));
    // A task that spawns another task which fails; the middle task and root carry on.
    let inner_task = task(&format!(
        "(%y (par (branch (%q (call #{bad_h} [] (i64) -> (i64) %five)) (results %q))))"
    ));
    let middle = format!(
        r#"(program [io sched] ((%s (cap sched)) (%o (cap stdout)) (%m str)) -> ((cap sched) (sum () ((cap stdout) str i64)))
  ((%s1 %sp) (spawn #{} [io] ((cap stdout) str) %s %o %m))
  (results %s1 %sp))"#,
        hex(&inner_task)
    );
    add(
        "nested spawn, inner fails",
        format!(
            r#"(program [io sched] ((%s (cap sched)) (%s2 (cap sched)) (%out (cap stdout))) -> ((cap sched) (sum () ((cap sched) (cap stdout) str i64)))
  (%m (const str "deep"))
  ((%s1 %sp) (spawn #{} [io sched] ((cap sched) (cap stdout) str) %s %s2 %out %m))
  (results %s1 %sp))"#,
            hex(&middle)
        ),
        vec![middle, inner_task, BAD.to_string()],
        &[
            EArg::Cap(ERes::Sched),
            EArg::Cap(ERes::Sched),
            EArg::Cap(ERes::Stdout),
        ],
    );
    v.into_inner()
}

/// Captured from the recursive VM (v0.13) before phase 1 replaced the recursion.
const GOLDEN: &[(&str, &str)] = &[
    (
        "calls 2",
        r#"[I64(6)] | instrs=5 calls=1 regs=5 str=0 | lines=[] reclaimed=[] failures=[] | min_fuel=1 below=Err(OutOfFuel { pc: 0 }) | sweep=96f6012ec5426a4d"#,
    ),
    (
        "calls 8",
        r#"[I64(12)] | instrs=29 calls=7 regs=23 str=0 | lines=[] reclaimed=[] failures=[] | min_fuel=7 below=Err(OutOfFuel { pc: 1 }) | sweep=f1c18dc96cf0c42d"#,
    ),
    (
        "calls 9",
        r#"[I64(13)] | instrs=33 calls=8 regs=26 str=0 | lines=[] reclaimed=[] failures=[] | min_fuel=8 below=Err(OutOfFuel { pc: 1 }) | sweep=d4cafe3873e08a88"#,
    ),
    (
        "calls 10",
        r#"Err(CallDepthExceeded { pc: 0 }) | instrs=17 calls=9 regs=26 str=0 | lines=[] reclaimed=[] failures=[] | min_fuel=9 below=Err(OutOfFuel { pc: 1 }) | sweep=21ef1a5cd0073857"#,
    ),
    (
        "par nest 1",
        r#"[I64(10)] | instrs=4 calls=0 regs=4 str=0 | lines=[] reclaimed=[] failures=[] | min_fuel=0 below=- | sweep=1a481c8ff23b49d1"#,
    ),
    (
        "par nest 8",
        r#"[I64(10)] | instrs=18 calls=0 regs=18 str=0 | lines=[] reclaimed=[] failures=[] | min_fuel=0 below=- | sweep=618dec4a555d62dd"#,
    ),
    (
        "par nest 9",
        r#"Err(CallDepthExceeded { pc: 0 }) | instrs=9 calls=0 regs=18 str=0 | lines=[] reclaimed=[] failures=[] | min_fuel=0 below=- | sweep=03daf068ecad72cd"#,
    ),
    (
        "par 3 + 5 callees",
        r#"[I64(10)] | instrs=27 calls=5 regs=23 str=0 | lines=[] reclaimed=[] failures=[] | min_fuel=5 below=Err(OutOfFuel { pc: 1 }) | sweep=3ff5131bfb039884"#,
    ),
    (
        "par 3 + 6 callees",
        r#"Err(CallDepthExceeded { pc: 0 }) | instrs=14 calls=6 regs=23 str=0 | lines=[] reclaimed=[] failures=[] | min_fuel=6 below=Err(OutOfFuel { pc: 1 }) | sweep=6489b9cd328b6b78"#,
    ),
    (
        "par wide",
        r#"[I64(10), I64(7), I64(25)] | instrs=15 calls=2 regs=12 str=0 | lines=[] reclaimed=[] failures=[] | min_fuel=2 below=Err(OutOfFuel { pc: 1 }) | sweep=906e8b00f5c6072c"#,
    ),
    (
        "call into par",
        r#"[I64(10)] | instrs=8 calls=1 regs=8 str=0 | lines=[] reclaimed=[] failures=[] | min_fuel=1 below=Err(OutOfFuel { pc: 0 }) | sweep=1350734bb1e533f8"#,
    ),
    (
        "par into call into par",
        r#"[I64(10)] | instrs=12 calls=1 regs=12 str=0 | lines=[] reclaimed=[] failures=[] | min_fuel=1 below=Err(OutOfFuel { pc: 2 }) | sweep=a625afe5882d9352"#,
    ),
    (
        "error in call in par",
        r#"Err(CalleeNotFound) | instrs=4 calls=2 regs=8 str=0 | lines=[] reclaimed=[] failures=[] | min_fuel=2 below=Err(OutOfFuel { pc: 0 }) | sweep=10244998ad75f0ab"#,
    ),
    (
        "task ok",
        r#"[Cap(Sched), Sum { variants: [[], [Cap(Stdout), Str, I64]], tag: 0, fields: [] }] | instrs=9 calls=0 regs=5 str=1 | lines=["a", "b"] reclaimed=[Stdout] failures=[] | min_fuel=1 below=Err(OutOfFuel { pc: 3 }) | sweep=806371a2649d8eb9"#,
    ),
    (
        "task calls 7 deep",
        r#"[Cap(Sched), Sum { variants: [[], [Cap(Stdout), Str, I64]], tag: 0, fields: [] }] | instrs=36 calls=7 regs=25 str=1 | lines=["a", "b"] reclaimed=[Stdout] failures=[] | min_fuel=1 below=Err(OutOfFuel { pc: 3 }) | sweep=d9187776ac9d26fc"#,
    ),
    (
        "task calls 8 deep",
        r#"[Cap(Sched), Sum { variants: [[], [Cap(Stdout), Str, I64]], tag: 0, fields: [] }] | instrs=40 calls=8 regs=28 str=1 | lines=["a", "b"] reclaimed=[Stdout] failures=[] | min_fuel=1 below=Err(OutOfFuel { pc: 3 }) | sweep=57f5faad504011b4"#,
    ),
    (
        "task calls 9 deep",
        r#"[Cap(Sched), Sum { variants: [[], [Cap(Stdout), Str, I64]], tag: 0, fields: [] }] | instrs=24 calls=9 regs=28 str=1 | lines=["a", "b"] reclaimed=[Stdout] failures=[(0, CallDepthExceeded { pc: 0 })] | min_fuel=1 below=Err(OutOfFuel { pc: 3 }) | sweep=e29ec93db7696e04"#,
    ),
    (
        "task: call in par branch fails",
        r#"[Cap(Sched), Sum { variants: [[], [Cap(Stdout), Str, I64]], tag: 0, fields: [] }] | instrs=10 calls=2 regs=8 str=1 | lines=["a", "b"] reclaimed=[Stdout] failures=[(0, CalleeNotFound)] | min_fuel=1 below=Err(OutOfFuel { pc: 3 }) | sweep=75182a7b50f2924f"#,
    ),
    (
        "task: call in par branch ok",
        r#"[Cap(Sched), Sum { variants: [[], [Cap(Stdout), Str, I64]], tag: 0, fields: [] }] | instrs=22 calls=3 regs=15 str=1 | lines=["a", "b"] reclaimed=[Stdout] failures=[] | min_fuel=1 below=Err(OutOfFuel { pc: 3 }) | sweep=dc66e540fd0ca858"#,
    ),
    (
        "nested spawn, inner fails",
        r#"[Cap(Sched), Sum { variants: [[], [Cap(Sched), Cap(Stdout), Str, I64]], tag: 0, fields: [] }] | instrs=10 calls=2 regs=8 str=4 | lines=["deep"] reclaimed=[Sched, Stdout] failures=[(1, CalleeNotFound)] | min_fuel=1 below=Err(OutOfFuel { pc: 1 }) | sweep=4103553dd743f5a4"#,
    ),
];

#[test]
fn frame_stack_changes_nothing_a_program_can_see() {
    let all = scenarios();
    assert_eq!(all.len(), GOLDEN.len());
    let mut diffs = Vec::new();
    for ((name, root, libs, args), (gname, want)) in all.iter().zip(GOLDEN) {
        assert_eq!(name, gname);
        let got = fingerprint(root, libs, args);
        if &got != want {
            diffs.push(format!("{name}\n  want {want}\n  got  {got}"));
        }
    }
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
}

/// Host that records how deep the native stack is whenever the program writes to stdout.
struct SpHost {
    base: usize,
    used: Vec<usize>,
}

impl EmbedHost for SpHost {
    fn stdout_write(&mut self, _msg: &str) {
        let here = 0u8;
        let sp = std::hint::black_box(&here) as *const u8 as usize;
        self.used.push(self.base.saturating_sub(sp));
    }
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
}

/// Native stack the VM holds while a program prints from `frames` frames down.
fn stack_at_print(root: &str, libs: &[String]) -> usize {
    stack_at_print_with(root, libs, &[EArg::Cap(ERes::Stdout)])
}

fn stack_at_print_with(root: &str, libs: &[String], eargs: &[EArg<'_>]) -> usize {
    let lib_bytes: Vec<Vec<u8>> = libs.iter().map(|s| exec_bytes(s)).collect();
    let xips: Vec<XipImage<'_>> = lib_bytes
        .iter()
        .map(|b| XipImage::validate(b, u64::MAX).unwrap())
        .collect();
    let bytes = exec_bytes(root);
    let xip = XipImage::validate(&bytes, u64::MAX).unwrap();
    // The scratch is static memory on a device: measure from just below it, so what is left is
    // the VM's own native stack.
    let mut scratch: VmScratch<256, 1024> = VmScratch::new();
    let here = 0u8;
    let base = std::hint::black_box(&here) as *const u8 as usize;
    let mut host = SpHost {
        base,
        used: Vec::new(),
    };
    embed_exec(
        &xip,
        eargs,
        &mut host,
        &SliceResolver(&xips),
        &mut scratch,
        1_000,
    )
    .expect("runs");
    assert_eq!(host.used.len(), 1);
    host.used[0]
}

const PRINT_LEAF: &str = r#"(program [io] ((%o (cap stdout))) -> ((cap stdout))
  (%m (const str "x"))
  (%o1 (bedrock stdout_write %o %m))
  (results %o1))"#;

/// A root that calls down `frames - 1` callees, the last of which prints.
fn print_chain(frames: usize) -> (String, Vec<String>) {
    let mut libs = vec![PRINT_LEAF.to_string()];
    for _ in 2..frames {
        let below = hex(libs.last().unwrap());
        libs.push(format!(
            r#"(program [io] ((%o (cap stdout))) -> ((cap stdout))
  (%c (call #{below} [io] ((cap stdout)) -> ((cap stdout)) %o))
  (results %c))"#
        ));
    }
    let top = hex(libs.last().unwrap());
    let root = format!(
        r#"(program [io] ((%o (cap stdout))) -> ((cap stdout))
  (%c (call #{top} [io] ((cap stdout)) -> ((cap stdout)) %o))
  (results %c))"#
    );
    (root, libs)
}

/// The native stack at the deepest legal point is the same as one call down: depth lives in
/// the frame stack, not in Rust recursion. (Release builds: debug frames are not comparable.)
#[test]
fn native_stack_does_not_grow_with_call_depth() {
    let (r2, l2) = print_chain(2);
    let (r9, l9) = print_chain(9);
    let shallow = stack_at_print(&r2, &l2);
    let deep = stack_at_print(&r9, &l9);
    let par_deep = stack_at_print(
        &format!(
            "(program [io] ((%o (cap stdout))) -> ((cap stdout))\n  (%m (const str \"x\"))\n  {}\n  (results %v8))",
            par_nest(8, "(%v0 (bedrock stdout_write %o %m))")
        ),
        &[],
    );
    println!(
        "native stack at print: 1 call {shallow} B, 8 calls {deep} B, 8 nested pars {par_deep} B"
    );
    // Slack for alignment only; before phase 1 each level cost over a kilobyte.
    assert!(deep <= shallow + 64, "{shallow} B vs {deep} B");
    assert!(par_deep <= shallow + 64, "{shallow} B vs {par_deep} B");
}

/// A task eight calls deep: the scheduler (with its table of tasks) is on the native stack
/// too, but only once a program spawns or parks, and the depth is still in the frame stacks.
#[test]
fn native_stack_with_a_task_eight_calls_deep() {
    let (r2, l2) = print_chain(2);
    let shallow = stack_at_print(&r2, &l2);
    let (task, mut libs) = print_chain(9);
    let root = format!(
        r#"(program [io sched] ((%s (cap sched)) (%o (cap stdout))) -> ((cap sched) (sum () ((cap stdout) i64)))
  ((%s1 %sp) (spawn #{} [io] ((cap stdout)) %s %o))
  (results %s1 %sp))"#,
        hex(&task)
    );
    libs.push(task);
    let in_task = stack_at_print_with(&root, &libs, &SCHED_OUT);
    println!("native stack at print: no task {shallow} B, task 8 calls deep {in_task} B");
    // Eight task slots of frame stacks and the scheduler state: a fixed cost, not per call.
    // (Release builds only: debug frames are not comparable.)
    if !cfg!(debug_assertions) {
        assert!(in_task <= shallow + 8192, "{shallow} B vs {in_task} B");
    }
}

/// `Return` costs no fuel: a chain of eight calls runs on exactly eight units, and one fewer
/// fails at the `Call` (not at a `Return`) with the calls so far already made.
#[test]
fn fuel_runs_out_at_a_call_never_at_a_return() {
    let (root, libs) = chain(9);
    let (ok, _) = run_once(&root, &libs, &N, 8);
    assert!(ok.starts_with("[I64(13)]"), "{ok}");
    let (short, _) = run_once(&root, &libs, &N, 7);
    assert!(short.starts_with("Err(OutOfFuel"), "{short}");
    assert!(short.contains("calls=7"), "{short}");
}
