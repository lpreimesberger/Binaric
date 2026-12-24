//! Regression tests for in-place linear `Value::Buf` moves in both desktop engines
//! (interpreter and BIRC VM).

use std::collections::BTreeMap;

use binaric::bytecode::{compile_to_bytecode, vm_exec, Instr, VmError};
use binaric::hash::canonicalize_and_hash;
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg, HostResult, InterpError, RecordingHost,
    SubgraphResolver,
};
use binaric::ir::{PrimOp, SubgraphHash};
use binaric::sexpr::{
    parse_program, parse_program_with_resolver, CallTargetResolver, ResolvedCallTarget,
};

fn run_both(tag: &str, src: &str, args: Vec<HostArg>) -> Vec<HostResult> {
    let prog = canonicalize_and_hash(&parse_program(src).expect(tag)).expect(tag);
    let bc = compile_to_bytecode(&prog);
    let mut h1 = RecordingHost::default();
    let r1 = exec_with_resolver(&prog, args.clone(), &mut h1, &EmptyResolver, 100_000)
        .unwrap_or_else(|e| panic!("{tag} interp failed: {e}"));
    let mut h2 = RecordingHost::default();
    let r2 = vm_exec(&bc, args, &mut h2, &EmptyResolver, 100_000)
        .unwrap_or_else(|e| panic!("{tag} VM failed: {e}"));
    assert_eq!(r1, r2, "{tag}: interp != VM");
    r1
}

#[test]
fn theta_swaps_two_bufs_across_odd_and_even_iterations() {
    let src = r#"(program [] ((%iters i64)) -> (bytes bytes)
  (%k0 (const i64 0))
  (%k1 (const i64 1))
  (%k4 (const i64 4))
  (%k10 (const i64 10))
  ((%ok_a %a0) (prim buf_new %k4 %k0))
  ((%ok_b %b0) (prim buf_new %k4 %k10))
  ((%af %bf %end_i)
    (theta ((%a buf %a0) (%b buf %b0) (%i i64 %k0))
      (%one (const i64 1))
      (%c1 (const i64 1))
      (%c100 (const i64 100))
      (%va (prim add %i %c1))
      (%vb (prim add %i %c100))
      ((%a1 %ok1) (prim buf_set %a %i %va))
      ((%b1 %ok2) (prim buf_set %b %i %vb))
      (%i2 (prim add %i %one))
      (%cont (prim lt %i2 %iters))
      (results %cont %b1 %a1 %i2)))
  (%fa (prim buf_freeze %af))
  (%fb (prim buf_freeze %bf))
  (results %fa %fb))"#;

    // 2 iterations (even): %a0 mutated at idx 0 (val 1), swapped into %b at iter 1 (mutated at
    // idx 1 with val 101), swapped back into %a at exit.
    assert_eq!(
        run_both("swap_even", src, vec![HostArg::I64(2)]),
        vec![
            HostResult::Bytes(vec![1, 101, 0, 0]),
            HostResult::Bytes(vec![100, 2, 10, 10]),
        ]
    );

    // 3 iterations (odd): final swap puts original %b0 in first result, %a0 in second.
    assert_eq!(
        run_both("swap_odd", src, vec![HostArg::I64(3)]),
        vec![
            HostResult::Bytes(vec![100, 2, 102, 10]),
            HostResult::Bytes(vec![1, 101, 3, 0]),
        ]
    );
}

#[test]
fn theta_with_nested_gamma_mutates_or_forwards_buf() {
    let src = r#"(program [] ((%n i64)) -> (bytes)
  (%k0 (const i64 0))
  (%k1 (const i64 1))
  (%k6 (const i64 6))
  ((%ok0 %b0) (prim buf_new %k6 %k0))
  ((%bf %end_i)
    (theta ((%b buf %b0) (%i i64 %k0))
      (%one (const i64 1))
      (%mask (prim bitand %i %one))
      (%zero (const i64 0))
      (%is_even (prim eq %mask %zero))
      (%b1
        (gamma %is_even ((%gb buf %b) (%gi i64 %i)) -> (buf)
          (branch false ((%fb buf) (%fi i64)) -> (buf)
            (results %fb))
          (branch true ((%tb buf) (%ti i64)) -> (buf)
            (%v (const i64 90))
            ((%tb1 %ok) (prim buf_set %tb %ti %v))
            (results %tb1))))
      (%i2 (prim add %i %one))
      (%cont (prim lt %i2 %n))
      (results %cont %b1 %i2)))
  (%out (prim buf_freeze %bf))
  (results %out))"#;

    assert_eq!(
        run_both("theta_gamma", src, vec![HostArg::I64(6)]),
        vec![HostResult::Bytes(vec![90, 0, 90, 0, 90, 0])]
    );
}

#[derive(Default)]
struct Named {
    by_name: BTreeMap<String, binaric::hash::CommittedProgram>,
}

impl CallTargetResolver for Named {
    fn resolve_call_target(&self, spec: &str) -> Result<ResolvedCallTarget, String> {
        let c = self
            .by_name
            .get(spec)
            .ok_or_else(|| format!("unknown callee @{spec}"))?;
        let body = &c.program.regions[&c.program.body];
        Ok(ResolvedCallTarget {
            hash: SubgraphHash(c.hash),
            effects: c.program.declared_effects,
            arg_types: body.args.clone(),
            result_types: body.results.clone(),
        })
    }
}

impl SubgraphResolver for Named {
    fn resolve(&self, hash: SubgraphHash) -> Result<binaric::hash::CommittedProgram, InterpError> {
        self.by_name
            .values()
            .find(|c| c.hash == hash.0)
            .cloned()
            .ok_or_else(|| InterpError::RuntimeError(format!("unresolved #{}", hash.to_hex())))
    }
}

#[test]
fn theta_calling_buf_callee_agrees_on_result_and_fuel() {
    const PATCH_BYTE: &str = r#"(program [] ((%b buf) (%i i64) (%v i64)) -> (buf)
  ((%b1 %ok) (prim buf_set %b %i %v))
  (results %b1))"#;

    const CALLER: &str = r#"(program [] ((%n i64)) -> (bytes)
  (%k0 (const i64 0))
  ((%ok0 %b0) (prim buf_new %n %k0))
  ((%bf %end_i)
    (theta ((%b buf %b0) (%i i64 %k0))
      (%one (const i64 1))
      (%k10 (const i64 10))
      (%v (prim add %i %k10))
      (%b1 (call @patch_byte %b %i %v))
      (%i2 (prim add %i %one))
      (%cont (prim lt %i2 %n))
      (results %cont %b1 %i2)))
  (%out (prim buf_freeze %bf))
  (results %out))"#;

    let mut named = Named::default();
    named.by_name.insert(
        "patch_byte".to_string(),
        canonicalize_and_hash(&parse_program(PATCH_BYTE).unwrap()).unwrap(),
    );
    let prog =
        canonicalize_and_hash(&parse_program_with_resolver(CALLER, Some(&named)).unwrap()).unwrap();
    let bc = compile_to_bytecode(&prog);
    let n = 8i64;
    let want = vec![HostResult::Bytes((10u8..18).collect())];

    let mut h1 = RecordingHost::default();
    assert_eq!(
        exec_with_resolver(&prog, vec![HostArg::I64(n)], &mut h1, &named, 1_000).unwrap(),
        want
    );
    let mut h2 = RecordingHost::default();
    assert_eq!(
        vm_exec(&bc, vec![HostArg::I64(n)], &mut h2, &named, 1_000).unwrap(),
        want
    );

    let min_interp = (1..=1_000u64)
        .find(|&f| {
            let mut h = RecordingHost::default();
            exec_with_resolver(&prog, vec![HostArg::I64(n)], &mut h, &named, f).is_ok()
        })
        .unwrap();
    let min_vm = (1..=1_000u64)
        .find(|&f| {
            let mut h = RecordingHost::default();
            vm_exec(&bc, vec![HostArg::I64(n)], &mut h, &named, f).is_ok()
        })
        .unwrap();
    assert_eq!(min_interp, min_vm, "fuel budget differs between engines");
}

#[test]
fn match_forwards_buf_and_mutates_in_one_arm() {
    let src = r#"(program [] ((%flag bool) (%patch bytes)) -> (bytes)
  (%k0 (const i64 0))
  (%k5 (const i64 5))
  ((%ok0 %b0) (prim buf_new %k5 %k0))
  (%s
    (gamma %flag () -> ((sum () ()))
      (branch false () -> ((sum () ()))
        (%s0 (inject (sum () ()) 0))
        (results %s0))
      (branch true () -> ((sum () ()))
        (%s1 (inject (sum () ()) 1))
        (results %s1))))
  (%b1
    (match %s
      (arm 0 ()
        (results %b0))
      (arm 1 ()
        (%off (const i64 1))
        ((%bp %okp) (prim buf_write %b0 %off %patch))
        (results %bp))))
  (%out (prim buf_freeze %b1))
  (results %out))"#;

    assert_eq!(
        run_both(
            "match_arm0",
            src,
            vec![HostArg::Bool(false), HostArg::Bytes(b"hi".to_vec())]
        ),
        vec![HostResult::Bytes(vec![0, 0, 0, 0, 0])]
    );
    assert_eq!(
        run_both(
            "match_arm1",
            src,
            vec![HostArg::Bool(true), HostArg::Bytes(b"hi".to_vec())]
        ),
        vec![HostResult::Bytes(vec![0, b'h', b'i', 0, 0])]
    );
}

#[test]
fn par_with_two_buf_branches_and_seq_passthrough() {
    let src = r#"(program [] ((%x i64) (%y i64)) -> (bytes bytes)
  (%k0 (const i64 0))
  (%k2 (const i64 2))
  ((%oka %a0) (prim buf_new %k2 %k0))
  ((%okb %b0) (prim buf_new %k2 %k0))
  ((%a1 %b1) (seq %a0 %b0))
  ((%fa %fb)
    (par
      (branch
        (%i (const i64 0))
        ((%a2 %ok1) (prim buf_set %a1 %i %x))
        (%out_a (prim buf_freeze %a2))
        (results %out_a))
      (branch
        (%j (const i64 1))
        ((%b2 %ok2) (prim buf_set %b1 %j %y))
        (%out_b (prim buf_freeze %b2))
        (results %out_b))))
  (results %fa %fb))"#;

    assert_eq!(
        run_both("par_buf_seq", src, vec![HostArg::I64(11), HostArg::I64(22)]),
        vec![
            HostResult::Bytes(vec![11, 0]),
            HostResult::Bytes(vec![0, 22])
        ]
    );
}

#[test]
fn tampered_birc_cannot_read_moved_buf_twice() {
    let src = r#"(program [] () -> (bytes)
  (%k0 (const i64 0))
  (%k4 (const i64 4))
  ((%ok %b) (prim buf_new %k4 %k0))
  (%out (prim buf_freeze %b))
  (results %out))"#;
    let prog = canonicalize_and_hash(&parse_program(src).unwrap()).unwrap();
    let mut bc = compile_to_bytecode(&prog);

    let freeze_idx = bc
        .code
        .iter()
        .position(|instr| {
            matches!(
                instr,
                Instr::PrimUnary {
                    op: PrimOp::BufFreeze,
                    ..
                }
            )
        })
        .expect("compiled image must contain BufFreeze");
    let dup = bc.code[freeze_idx].clone();
    bc.code.insert(freeze_idx + 1, dup);

    let mut host = RecordingHost::default();
    let err = vm_exec(&bc, vec![], &mut host, &EmptyResolver, 100)
        .expect_err("second BufFreeze on a moved Buf register must fail closed");
    assert!(
        matches!(err, VmError::RuntimeError { .. }),
        "expected RuntimeError, got {err:?}"
    );
}
