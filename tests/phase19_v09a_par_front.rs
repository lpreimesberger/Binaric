//! v0.9a `par`, front end: IR, checker, canonical hashing, the s-expression surface (auto-capture
//! sugar and the explicit printed form), and the editor. Execution is covered elsewhere.

use binaric::check::{check_commit, check_edit, CheckError};
use binaric::edit::{EditOp, EditOutcome, Editor};
use binaric::hash::{canonicalize_and_hash, decode_and_verify_canonical, HASH_FORMAT_VERSION};
use binaric::interp::EmptyResolver;
use binaric::ir::{
    EffectMask, NodeBlueprint, NodeKind, Program, Region, RegionId, ResourceId, SrcPort, Type,
};
use binaric::llvm::{emit_llvm_module, LlvmError};
use binaric::sexpr::{parse_program, print_program};

/// Branch 0 holds the stdout cap and writes; branch 1 is pure. `%n` (a copy) reaches both.
const TWO_BRANCH: &str = r#"(program [io] ((%out (cap stdout)) (%n i64)) -> ((cap stdout) i64 i64)
  (%one (const i64 1))
  ((%o2 %a %b)
    (par
      (branch
        (%msg (const str "hi"))
        (%o1 (bedrock stdout_write %out %msg))
        (results %o1 %n))
      (branch
        (%s (prim add %n %one))
        (results %s))))
  (results %o2 %a %b))"#;

/// The same two branches, swapped (results re-wired so the program means the same thing).
const TWO_BRANCH_SWAPPED: &str = r#"(program [io] ((%out (cap stdout)) (%n i64)) -> ((cap stdout) i64 i64)
  (%one (const i64 1))
  ((%b %o2 %a)
    (par
      (branch
        (%s (prim add %n %one))
        (results %s))
      (branch
        (%msg (const str "hi"))
        (%o1 (bedrock stdout_write %out %msg))
        (results %o1 %n))))
  (results %o2 %a %b))"#;

fn par_node(prog: &Program) -> (&Vec<RegionId>, &Vec<Vec<Type>>, &Vec<Vec<Type>>) {
    prog.nodes
        .values()
        .find_map(|n| match &n.kind {
            NodeKind::Par {
                branches,
                branch_inputs,
                branch_outputs,
            } if prog.regions[&n.region].parent.is_none() => {
                Some((branches, branch_inputs, branch_outputs))
            }
            _ => None,
        })
        .expect("root par node")
}

#[test]
fn two_branch_par_parses_and_checks() {
    let prog = parse_program(TWO_BRANCH).expect("par parses");
    let effects = check_commit(&prog).expect("par checks");
    assert_eq!(effects, EffectMask::IO);

    let (branches, ins, outs) = par_node(&prog);
    assert_eq!(branches.len(), 2);
    // Branch inputs are the captured outer values in order of first mention.
    assert_eq!(ins[0], vec![Type::Cap(ResourceId::Stdout), Type::I64]);
    assert_eq!(ins[1], vec![Type::I64, Type::I64]);
    assert_eq!(outs[0], vec![Type::Cap(ResourceId::Stdout), Type::I64]);
    assert_eq!(outs[1], vec![Type::I64]);
    // Branch 1 is pure, branch 0 does IO.
    assert!(prog.region_effect(branches[1]).is_pure());
    assert_eq!(prog.region_effect(branches[0]), EffectMask::IO);

    let par = prog
        .nodes
        .values()
        .find(|n| matches!(n.kind, NodeKind::Par { .. }))
        .unwrap();
    assert_eq!(par.input_types().len(), 4);
    assert_eq!(
        par.output_types(),
        vec![Type::Cap(ResourceId::Stdout), Type::I64, Type::I64]
    );
    // `%n` feeds both branches: one input port in each.
    assert_eq!(par.inputs[1], par.inputs[2]);
}

#[test]
fn print_round_trip_keeps_the_hash() {
    let prog = parse_program(TWO_BRANCH).unwrap();
    let a = canonicalize_and_hash(&prog).unwrap();
    let printed = print_program(&prog);
    assert!(printed.contains("(par"), "{printed}");
    let reparsed = parse_program(&printed).unwrap_or_else(|e| panic!("{e}\n{printed}"));
    let b = canonicalize_and_hash(&reparsed).unwrap();
    assert_eq!(a.hash, b.hash);

    // The committed (canonical) program prints and re-parses to the same hash too.
    let printed_committed = print_program(&a.program);
    let c = canonicalize_and_hash(&parse_program(&printed_committed).unwrap()).unwrap();
    assert_eq!(a.hash, c.hash);

    // Canonical bytes decode (node kind tag 11) back to the same object.
    let back = decode_and_verify_canonical(HASH_FORMAT_VERSION, &a.canonical_bytes).unwrap();
    assert_eq!(back.hash, a.hash);
}

#[test]
fn branch_order_changes_the_hash() {
    let a = canonicalize_and_hash(&parse_program(TWO_BRANCH).unwrap()).unwrap();
    let b = canonicalize_and_hash(&parse_program(TWO_BRANCH_SWAPPED).unwrap()).unwrap();
    assert_ne!(a.hash, b.hash, "branch order is part of the hash");
}

#[test]
fn linear_cap_in_two_branches_is_rejected() {
    let src = r#"(program [io] ((%out (cap stdout))) -> ((cap stdout) (cap stdout))
  (%m (const str "x"))
  ((%a %b)
    (par
      (branch
        (%o1 (bedrock stdout_write %out %m))
        (results %o1))
      (branch
        (%o2 (bedrock stdout_write %out %m))
        (results %o2))))
  (results %a %b))"#;
    let prog = parse_program(src).expect("parses; linearity is the checker's job");
    let err = check_edit(&prog).unwrap_err();
    assert!(
        matches!(
            err,
            CheckError::UseAfterMove {
                src: SrcPort::RegionArg(_, 0),
                uses: 2
            }
        ),
        "{err:?}"
    );
    assert!(check_commit(&prog).is_err());
}

#[test]
fn nested_par_captures_through_both_levels() {
    let src = r#"(program [io] ((%out (cap stdout)) (%n i64)) -> ((cap stdout) i64 i64)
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
    let prog = parse_program(src).unwrap();
    check_commit(&prog).unwrap();
    let pars = prog
        .nodes
        .values()
        .filter(|n| matches!(n.kind, NodeKind::Par { .. }))
        .count();
    assert_eq!(pars, 2);
    // Outer branch 0 captured %out and %n (first mention order: %out inside the inner par).
    let (_, ins, _) = par_node(&prog);
    assert_eq!(ins[0], vec![Type::Cap(ResourceId::Stdout), Type::I64]);
    assert_eq!(ins[1], vec![Type::I64]);

    let a = canonicalize_and_hash(&prog).unwrap();
    let b = canonicalize_and_hash(&parse_program(&print_program(&prog)).unwrap()).unwrap();
    assert_eq!(a.hash, b.hash);
}

#[test]
fn par_inside_a_match_arm() {
    let src = r#"(program [io] ((%out (cap stdout)) (%s (sum (i64) ()))) -> ((cap stdout) i64)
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
    let prog = parse_program(src).unwrap();
    check_commit(&prog).unwrap();
    let a = canonicalize_and_hash(&prog).unwrap();
    let b = canonicalize_and_hash(&parse_program(&print_program(&prog)).unwrap()).unwrap();
    assert_eq!(a.hash, b.hash);
}

#[test]
fn empty_par_is_rejected() {
    // The parser refuses it ...
    let src = r#"(program [] () -> ()
  (() (par))
  (results))"#;
    let err = parse_program(src).unwrap_err();
    assert!(err.to_string().contains("1..=64"), "{err}");

    // ... and so does the checker, for IR built directly.
    let mut prog = parse_program(
        r#"(program [] () -> (i64)
  (%x (par (branch (%k (const i64 7)) (results %k))))
  (results %x))"#,
    )
    .unwrap();
    check_commit(&prog).unwrap();
    let par_id = *prog
        .nodes
        .iter()
        .find(|(_, n)| matches!(n.kind, NodeKind::Par { .. }))
        .unwrap()
        .0;
    let body = prog.body;
    // Drop the par's branch and its contents; give the node no branches at all.
    let branch = prog.nodes[&par_id].child_regions()[0];
    for nid in prog.regions[&branch].nodes.clone() {
        prog.nodes.remove(&nid);
    }
    prog.regions.remove(&branch);
    prog.nodes.get_mut(&par_id).unwrap().kind = NodeKind::Par {
        branches: Vec::new(),
        branch_inputs: Vec::new(),
        branch_outputs: Vec::new(),
    };
    // The par now has no outputs: drop the program result that used one.
    let reg = prog.regions.get_mut(&body).unwrap();
    reg.results.clear();
    reg.result_srcs.clear();
    let err = check_edit(&prog).unwrap_err();
    assert!(
        matches!(&err, CheckError::Structural(m) if m.contains("1..=64")),
        "{err:?}"
    );
}

#[test]
fn branch_inputs_must_match_region_args() {
    let mut prog = parse_program(TWO_BRANCH).unwrap();
    let par_id = *prog
        .nodes
        .iter()
        .find(|(_, n)| matches!(n.kind, NodeKind::Par { .. }))
        .unwrap()
        .0;
    // Swap the declared types of branch 1's inputs to something its region does not take.
    if let NodeKind::Par { branch_inputs, .. } = &mut prog.nodes.get_mut(&par_id).unwrap().kind {
        branch_inputs[1] = vec![Type::Bool, Type::I64];
    }
    let err = check_edit(&prog).unwrap_err();
    assert!(
        matches!(&err, CheckError::Structural(m) if m.contains("branch 1 args")),
        "{err:?}"
    );

    // Mismatched branch_inputs / branches lengths are rejected as well.
    let mut prog = parse_program(TWO_BRANCH).unwrap();
    if let NodeKind::Par { branch_outputs, .. } = &mut prog.nodes.get_mut(&par_id).unwrap().kind {
        branch_outputs.pop();
    }
    assert!(check_edit(&prog).is_err());
}

#[test]
fn explicit_branch_form_parses() {
    let src = r#"(program [] ((%n i64)) -> (i64 i64)
  ((%a %b)
    (par
      (branch ((%x i64 %n)) -> (i64)
        (results %x))
      (branch () -> (i64)
        (%k (const i64 3))
        (results %k))))
  (results %a %b))"#;
    let prog = parse_program(src).unwrap();
    check_commit(&prog).unwrap();
    let (_, ins, outs) = par_node(&prog);
    assert_eq!(ins, &vec![vec![Type::I64], vec![]]);
    assert_eq!(outs, &vec![vec![Type::I64], vec![Type::I64]]);
}

#[test]
fn llvm_refuses_par() {
    let committed = canonicalize_and_hash(&parse_program(TWO_BRANCH).unwrap()).unwrap();
    let err = emit_llvm_module(&committed, &EmptyResolver).unwrap_err();
    assert!(
        matches!(&err, LlvmError::Unsupported(m) if m.contains("par")),
        "{err:?}"
    );
}

#[test]
fn editor_adds_par_and_captures_into_one_branch() {
    let stdout = Type::Cap(ResourceId::Stdout);
    let mut editor = Editor::new(
        EffectMask::IO,
        vec![stdout.clone(), Type::I64],
        vec![stdout.clone(), Type::I64],
    );
    let root = editor.program().body;
    let outcome = editor
        .apply(EditOp::AddNode {
            region: root,
            blueprint: NodeBlueprint::Par {
                branch_inputs: vec![vec![], vec![]],
                branch_outputs: vec![vec![Type::I64], vec![Type::I64]],
            },
        })
        .unwrap();
    let EditOutcome::Edited { created_nodes, .. } = outcome else {
        panic!("expected Edited");
    };
    let par = created_nodes[0];
    let branches = editor.program().nodes[&par].child_regions();
    assert_eq!(branches.len(), 2);

    // Capture the copy arg into branch 1 and the linear cap into branch 0.
    editor
        .apply(EditOp::CaptureOuter {
            outer_src: SrcPort::RegionArg(root, 1),
            target_region: branches[1],
        })
        .unwrap();
    // Consume par output 1 (branch 1's result) at the root before the shift.
    editor
        .apply(EditOp::Wire {
            src: SrcPort::NodeOut(par, 1),
            dst: binaric::ir::DstPort::RegionResult(root, 1),
        })
        .unwrap();
    editor
        .apply(EditOp::CaptureOuter {
            outer_src: SrcPort::RegionArg(root, 0),
            target_region: branches[0],
        })
        .unwrap();

    let prog = editor.program();
    let NodeKind::Par {
        branch_inputs,
        branch_outputs,
        ..
    } = &prog.nodes[&par].kind
    else {
        panic!("par")
    };
    assert_eq!(branch_inputs, &vec![vec![stdout.clone()], vec![Type::I64]]);
    assert_eq!(
        branch_outputs,
        &vec![vec![Type::I64, stdout.clone()], vec![Type::I64]]
    );
    // The cap's input sits in branch 0's slice, ahead of branch 1's.
    assert_eq!(
        prog.nodes[&par].inputs,
        vec![SrcPort::RegionArg(root, 0), SrcPort::RegionArg(root, 1)]
    );
    // Branch 1's output moved from port 1 to port 2; its consumer followed it.
    assert_eq!(prog.regions[&root].result_srcs[1], SrcPort::NodeOut(par, 2));
    let region: &Region = &prog.regions[&branches[0]];
    assert_eq!(region.args, vec![stdout]);
    check_edit(prog).unwrap();
}
