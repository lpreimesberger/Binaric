//! v0.9a `par` on the `#![no_std]` VM (`binaric-embed`): it validates `Par` at load and runs
//! the branch frames in index order. Every program here is compiled once to BIRC and run on
//! the std VM (on a host that does not fork, so also sequentially) and on the embed VM, which
//! must agree on results, host effects and fuel. Malformed `Par` encodings are refused at load.

use binaric::bytecode::{compile_to_bytecode, vm_exec, BytecodeImage, Instr, VmError};
use binaric::embed_demo::embed_outputs_to_host;
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::interp::{EmptyResolver, HostArg, HostResult, RecordingHost};
use binaric::ir::{ResourceId, Type};
use binaric::sexpr::parse_program;
use binaric_embed::{
    vm_exec as embed_exec, EmbedError, EmbedHost, HostArg as EArg, ResourceId as ERes,
    SliceResolver, ValType, VmScratch, XipImage,
};
use std::collections::BTreeMap;

/// Both engines' errors, folded so they compare.
#[derive(Debug, PartialEq, Eq)]
enum Fail {
    OutOfFuel,
    Other(String),
}

/// Embed host with the effects these programs use.
#[derive(Default)]
struct EHost {
    lines: Vec<String>,
    kv: BTreeMap<String, i64>,
    gpio_writes: Vec<(u16, bool)>,
}

impl EmbedHost for EHost {
    fn stdout_write(&mut self, msg: &str) {
        self.lines.push(msg.to_string());
    }
    fn kv_get(&mut self, key: &str) -> i64 {
        self.kv.get(key).copied().unwrap_or(0)
    }
    fn kv_put(&mut self, key: &str, val: i64) {
        self.kv.insert(key.to_string(), val);
    }
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
    fn gpio_set(&mut self, pin: u16, level: bool) {
        self.gpio_writes.push((pin, level));
    }
}

fn commit(src: &str) -> CommittedProgram {
    canonicalize_and_hash(&parse_program(src).unwrap_or_else(|e| panic!("{e}\n{src}")))
        .unwrap_or_else(|e| panic!("{e:?}\n{src}"))
}

/// The BIRC exec bytes of `prog`, after a round trip through the std decoder.
fn exec_bytes(prog: &CommittedProgram) -> Vec<u8> {
    let image = compile_to_bytecode(prog);
    BytecodeImage::from_bytes(&image.to_bytes()).expect("std validator accepts the image");
    image.to_exec_bytes()
}

fn run_birc(
    prog: &CommittedProgram,
    args: Vec<HostArg>,
    host: &mut RecordingHost,
    fuel: u64,
) -> Result<Vec<HostResult>, Fail> {
    let image = compile_to_bytecode(prog);
    vm_exec(&image, args, host, &EmptyResolver, fuel).map_err(|e| match e {
        VmError::OutOfFuel(_) => Fail::OutOfFuel,
        other => Fail::Other(other.to_string()),
    })
}

fn run_embed(
    bytes: &[u8],
    args: &[EArg<'_>],
    host: &mut EHost,
    fuel: u64,
) -> Result<Vec<HostResult>, Fail> {
    let xip = XipImage::validate(bytes, u64::MAX).expect("embed validator accepts the image");
    let mut scratch: VmScratch<128, 1024> = VmScratch::new();
    match embed_exec(&xip, args, host, &SliceResolver(&[]), &mut scratch, fuel) {
        Ok(outs) => Ok(embed_outputs_to_host(&xip, &outs).expect("outputs convert")),
        Err(EmbedError::OutOfFuel { .. }) => Err(Fail::OutOfFuel),
        Err(other) => Err(Fail::Other(format!("{other:?}"))),
    }
}

/// Runs on both VMs, asserts equal results and stdout lines, returns BIRC's result and hosts.
fn both(
    src: &str,
    args: Vec<HostArg>,
    eargs: &[EArg<'_>],
    fuel: u64,
) -> (Result<Vec<HostResult>, Fail>, RecordingHost, EHost) {
    let prog = commit(src);
    let bytes = exec_bytes(&prog);
    let mut rec = RecordingHost::default();
    let r1 = run_birc(&prog, args, &mut rec, fuel);
    let mut eh = EHost::default();
    let r2 = run_embed(&bytes, eargs, &mut eh, fuel);
    // Errors differ in wording between the VMs; agreement means both failed the same way.
    match (&r1, &r2) {
        (Ok(a), Ok(b)) => assert_eq!(a, b, "BIRC != embed"),
        (Err(Fail::OutOfFuel), e) => assert_eq!(e, &Err(Fail::OutOfFuel)),
        (Err(Fail::Other(_)), Err(Fail::Other(_))) => {}
        _ => panic!("BIRC {r1:?} != embed {r2:?}"),
    }
    assert_eq!(rec.lines, eh.lines, "stdout differs");
    (r1, rec, eh)
}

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
fn pure_branches_agree_with_birc() {
    for n in [-3, 0, 6, 1 << 20] {
        let (r, _, _) = both(PURE, vec![HostArg::I64(n)], &[EArg::I64(n)], 100);
        assert_eq!(
            r.unwrap(),
            vec![
                HostResult::I64(n + 1),
                HostResult::I64(n * n),
                HostResult::I64(n - 1)
            ]
        );
    }
}

/// Branch 0 returns a constant string of the image and a formatted one; branch 1 returns
/// bytes. Values made inside a branch frame must survive into the parent.
const STRINGS: &str = r#"(program [] ((%n i64)) -> (str str bytes)
  ((%a %b %c)
    (par
      (branch
        (%s (const str "branch"))
        (%t (prim i64_to_str %n))
        (results %s %t))
      (branch
        (%x (const bytes #x"cafe"))
        (results %x))))
  (results %a %b %c))"#;

#[test]
fn strings_and_bytes_cross_the_branch_boundary() {
    let (r, _, _) = both(STRINGS, vec![HostArg::I64(42)], &[EArg::I64(42)], 100);
    assert_eq!(
        r.unwrap(),
        vec![
            HostResult::Str("branch".into()),
            HostResult::Str("42".into()),
            HostResult::Bytes(vec![0xca, 0xfe]),
        ]
    );
}

/// A `Buf` (linear, in the arena) is made in the parent, mutated in branch 0, and frozen there.
const BUF: &str = r#"(program [] ((%n i64)) -> (bool bytes i64)
  (%k3 (const i64 3))
  (%k0 (const i64 0))
  ((%ok %b) (prim buf_new %k3 %k0))
  ((%frozen %d)
    (par
      (branch
        (%i (const i64 1))
        ((%b1 %okset) (prim buf_set %b %i %n))
        (%f (prim buf_freeze %b1))
        (results %f))
      (branch
        (%dd (prim add %n %n))
        (results %dd))))
  (results %ok %frozen %d))"#;

#[test]
fn a_buf_moves_into_a_branch() {
    let (r, _, _) = both(BUF, vec![HostArg::I64(7)], &[EArg::I64(7)], 100);
    assert_eq!(
        r.unwrap(),
        vec![
            HostResult::Bool(true),
            HostResult::Bytes(vec![0, 7, 0]),
            HostResult::I64(14)
        ]
    );
}

/// Branch 0 holds a pin cap and drives the GPIO, branch 1 holds stdout and writes, branch 2
/// holds the KV cap: three caps in three branches, each returned.
const CAPS: &str = r#"(program [io kv hw] ((%p (cap pin:5)) (%out (cap stdout)) (%kv (cap kv))) -> ((cap pin:5) (cap stdout) (cap kv) i64)
  ((%p2 %o2 %k2 %v)
    (par
      (branch
        (%hi (const bool true))
        (%lo (const bool false))
        (%p1 (periph gpio_set 5 %p %hi))
        (%p3 (periph gpio_set 5 %p1 %lo))
        (results %p3))
      (branch
        (%m1 (const str "a"))
        (%o1 (bedrock stdout_write %out %m1))
        (%m2 (const str "b"))
        (%o3 (bedrock stdout_write %o1 %m2))
        (results %o3))
      (branch
        (%key (const str "count"))
        ((%kv1 %cur) (bedrock kv_get %kv %key))
        (%one (const i64 1))
        (%next (prim add %cur %one))
        (%kv2 (bedrock kv_put %kv1 %key %next))
        ((%kv3 %got) (bedrock kv_get %kv2 %key))
        (results %kv3 %got))))
  (results %p2 %o2 %k2 %v))"#;

#[test]
fn branches_holding_caps_do_host_calls() {
    let args = vec![
        HostArg::Cap(ResourceId::Pin(5)),
        HostArg::Cap(ResourceId::Stdout),
        HostArg::Cap(ResourceId::Kv),
    ];
    let eargs = [
        EArg::Cap(ERes::Pin(5)),
        EArg::Cap(ERes::Stdout),
        EArg::Cap(ERes::Kv),
    ];
    let (r, rec, eh) = both(CAPS, args, &eargs, 100);
    assert_eq!(
        r.unwrap(),
        vec![
            HostResult::Cap(ResourceId::Pin(5)),
            HostResult::Cap(ResourceId::Stdout),
            HostResult::Cap(ResourceId::Kv),
            HostResult::I64(1),
        ]
    );
    assert_eq!(eh.lines, vec!["a".to_string(), "b".to_string()]);
    assert_eq!(eh.gpio_writes, vec![(5, true), (5, false)]);
    assert_eq!(eh.gpio_writes, rec.gpio_writes);
    assert_eq!(eh.kv.get("count"), Some(&1));
    assert_eq!(rec.kv.get("count"), Some(&1));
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
fn nested_par_and_par_in_a_match_arm() {
    let (r, _, eh) = both(
        NESTED,
        vec![HostArg::Cap(ResourceId::Stdout), HostArg::I64(5)],
        &[EArg::Cap(ERes::Stdout), EArg::I64(5)],
        100,
    );
    assert_eq!(
        r.unwrap(),
        vec![
            HostResult::Cap(ResourceId::Stdout),
            HostResult::I64(25),
            HostResult::I64(5)
        ]
    );
    assert_eq!(eh.lines, vec!["outer".to_string()]);

    let bytes = exec_bytes(&commit(IN_MATCH));
    let sum_idx = match XipImage::validate(&bytes, u64::MAX).unwrap().arg_types[1] {
        ValType::Sum(i) => u16::from(i),
        other => panic!("arg 1 is {other:?}"),
    };
    for (tag, v, expect, lines) in [(0u16, 21, 42, vec!["some".to_string()]), (1, 0, 0, vec![])] {
        let fields = [HostArg::I64(v)];
        let efields = [EArg::I64(v)];
        let n = if tag == 0 { 1 } else { 0 };
        let (r, _, eh) = both(
            IN_MATCH,
            vec![
                HostArg::Cap(ResourceId::Stdout),
                HostArg::Sum {
                    variants: vec![vec![Type::I64], vec![]],
                    tag,
                    fields: fields[..n].to_vec(),
                },
            ],
            &[
                EArg::Cap(ERes::Stdout),
                EArg::Sum {
                    sum_idx,
                    tag,
                    fields: &efields[..n],
                },
            ],
            100,
        );
        assert_eq!(
            r.unwrap(),
            vec![HostResult::Cap(ResourceId::Stdout), HostResult::I64(expect)]
        );
        assert_eq!(eh.lines, lines);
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

fn loops_src(a: i64, b: i64) -> String {
    format!(
        r#"(program [io] ((%out (cap stdout))) -> ((cap stdout) i64 i64)
  ((%o %x %y)
    (par
      (branch
        {l0}
        (%m (const str "loop"))
        (%o1 (bedrock stdout_write %out %m))
        (results %o1 %r0))
      (branch
        {l1}
        (results %r1))))
  (results %o %x %y))"#,
        l0 = counted_loop("0", a),
        l1 = counted_loop("1", b),
    )
}

#[test]
fn fuel_matches_birc_exactly() {
    let src = loops_src(4, 9);
    let prog = commit(&src);
    let bytes = exec_bytes(&prog);
    let min = |embed: bool| {
        (0..500)
            .find(|&fuel| {
                if embed {
                    run_embed(
                        &bytes,
                        &[EArg::Cap(ERes::Stdout)],
                        &mut EHost::default(),
                        fuel,
                    )
                    .is_ok()
                } else {
                    let args = vec![HostArg::Cap(ResourceId::Stdout)];
                    run_birc(&prog, args, &mut RecordingHost::default(), fuel).is_ok()
                }
            })
            .expect("finishes within 500 fuel")
    };
    let need = min(false);
    assert!(need > 0);
    assert_eq!(min(true), need, "embed needs different fuel than BIRC");
    // Every fuel level gives the same outcome on both (success, or out of fuel).
    for fuel in 0..need + 3 {
        let (r, _, _) = both(
            &src,
            vec![HostArg::Cap(ResourceId::Stdout)],
            &[EArg::Cap(ERes::Stdout)],
            fuel,
        );
        assert_eq!(r.is_ok(), fuel >= need, "fuel {fuel}");
    }
}

#[test]
fn infinite_branch_runs_out_of_fuel_after_earlier_branches() {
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
    let (r, _, eh) = both(
        src,
        vec![HostArg::Cap(ResourceId::Stdout), HostArg::I64(1)],
        &[EArg::Cap(ERes::Stdout), EArg::I64(1)],
        50,
    );
    assert_eq!(r, Err(Fail::OutOfFuel));
    assert_eq!(eh.lines, vec!["fine".to_string()]);
}

/// The embed VM stops a `par` at the first failing branch (documented at `exec_par`): the
/// lowest-index error is returned, as on std, but later branches do not run.
#[test]
fn first_failing_branch_stops_the_par_on_embed() {
    let missing = "99".repeat(32);
    let src = format!(
        r#"(program [io] ((%out (cap stdout)) (%x i64)) -> ((cap stdout) i64)
  ((%r %o)
    (par
      (branch
        (%y (call #{missing} [] (i64) -> (i64) %x))
        (results %y))
      (branch
        (%m (const str "later"))
        (%o1 (bedrock stdout_write %out %m))
        (results %o1))))
  (results %o %r))"#
    );
    let prog = commit(&src);
    let mut rec = RecordingHost::default();
    let args = vec![HostArg::Cap(ResourceId::Stdout), HostArg::I64(3)];
    assert!(matches!(
        run_birc(&prog, args, &mut rec, 100),
        Err(Fail::Other(_))
    ));
    assert_eq!(rec.lines, vec!["later".to_string()]);
    let mut eh = EHost::default();
    let r = run_embed(
        &exec_bytes(&prog),
        &[EArg::Cap(ERes::Stdout), EArg::I64(3)],
        &mut eh,
        100,
    );
    assert_eq!(r, Err(Fail::Other("CalleeNotFound".into())));
    assert!(eh.lines.is_empty());
}

#[test]
fn branch_windows_past_the_register_file_are_refused_not_panics() {
    let bytes = exec_bytes(&commit(NESTED));
    let xip = XipImage::validate(&bytes, u64::MAX).unwrap();
    // Root frame fits, the nested branch windows do not.
    assert!(xip.num_regs as usize <= 8, "num_regs {}", xip.num_regs);
    let mut scratch: VmScratch<8, 256> = VmScratch::new();
    let r = embed_exec(
        &xip,
        &[EArg::Cap(ERes::Stdout), EArg::I64(2)],
        &mut EHost::default(),
        &SliceResolver(&[]),
        &mut scratch,
        100,
    );
    assert_eq!(
        r.err(),
        Some(EmbedError::CapacityExceeded("VmScratch register file"))
    );
}

/// Edits the first `Par` of `PURE`'s image with `f` and returns the embed validator's verdict.
fn validate_edited(f: impl FnOnce(&mut Vec<binaric::bytecode::ParBranch>, u16)) -> EmbedError {
    let mut image = compile_to_bytecode(&commit(PURE));
    let num_regs = image.num_regs;
    for i in &mut image.code {
        if let Instr::Par { branches } = i {
            f(branches, num_regs);
            break;
        }
    }
    let bytes = image.to_exec_bytes();
    XipImage::validate(&bytes, u64::MAX).expect_err("malformed Par must be refused")
}

#[test]
fn malformed_par_is_refused_at_load() {
    assert_eq!(
        validate_edited(|b, _| b[0].entry_pc = 10_000),
        EmbedError::JumpOutOfBounds
    );
    assert_eq!(
        validate_edited(|b, _| {
            let first = b[0].clone();
            b.resize(65, first);
        }),
        EmbedError::CapacityExceeded("Par branches")
    );
    assert_eq!(
        validate_edited(|b, _| b.clear()),
        EmbedError::CapacityExceeded("Par branches")
    );
    assert_eq!(
        validate_edited(|b, n| b[1].nregs = n + 1),
        EmbedError::RegOutOfBounds
    );
    assert_eq!(
        validate_edited(|b, n| b[0].args = vec![0; n as usize + 1]),
        EmbedError::ArgMismatch
    );
    assert_eq!(
        validate_edited(|b, n| b[1].dsts[0] = n),
        EmbedError::RegOutOfBounds
    );
    // 64 branches is the limit, not past it.
    let mut image = compile_to_bytecode(&commit(PURE));
    for i in &mut image.code {
        if let Instr::Par { branches } = i {
            let first = branches[0].clone();
            branches.resize(64, first);
        }
    }
    XipImage::validate(&image.to_exec_bytes(), u64::MAX).expect("64 branches validate");
}

#[test]
fn branch_return_arity_mismatch_is_a_runtime_error() {
    let mut image = compile_to_bytecode(&commit(PURE));
    for i in &mut image.code {
        if let Instr::Par { branches } = i {
            branches[1].dsts.pop();
        }
    }
    let bytes = image.to_exec_bytes();
    let mut eh = EHost::default();
    let r = run_embed(&bytes, &[EArg::I64(1)], &mut eh, 100);
    assert_eq!(r, Err(Fail::Other("ArgMismatch".into())));
}
