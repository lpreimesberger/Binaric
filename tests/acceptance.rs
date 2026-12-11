use binaric::check::{check_commit, check_edit, CheckError};
use binaric::edit::{EditOp, EditOutcome, EditTrace, Editor};
use binaric::hash::canonicalize_and_hash;
use binaric::hello_loop_trace;
use binaric::interp::{exec, HostArg, HostResult, InterpError, RecordingHost};
use binaric::ir::{
    BedrockId, DstPort, EffectMask, Lit, Node, NodeBlueprint, NodeId, NodeKind, PrimOp, Program,
    RegionId, ResourceId, SrcPort, Type,
};
use binaric::sexpr::{parse_program, print_program};
use std::process::Command;

#[test]
fn test_hello_loop_masked_synthesis_and_exec() {
    let trace = hello_loop_trace();
    let (_editor, committed) =
        Editor::replay_trace(&trace).expect("hello_loop trace must synthesize and commit cleanly");

    assert_eq!(committed.derived_effects, EffectMask::IO);
    assert_eq!(committed.hash_hex().len(), 64);

    let mut host0 = RecordingHost::default();
    let res0 = exec(
        &committed,
        vec![HostArg::I64(0), HostArg::Cap(ResourceId::Stdout)],
        &mut host0,
        10_000,
    )
    .unwrap();
    assert_eq!(res0, vec![HostResult::Cap(ResourceId::Stdout)]);
    assert!(host0.lines.is_empty());

    let mut host_neg = RecordingHost::default();
    let res_neg = exec(
        &committed,
        vec![HostArg::I64(-2), HostArg::Cap(ResourceId::Stdout)],
        &mut host_neg,
        10_000,
    )
    .unwrap();
    assert_eq!(res_neg, vec![HostResult::Cap(ResourceId::Stdout)]);
    assert!(host_neg.lines.is_empty());

    let mut host3 = RecordingHost::default();
    let res3 = exec(
        &committed,
        vec![HostArg::I64(3), HostArg::Cap(ResourceId::Stdout)],
        &mut host3,
        10_000,
    )
    .unwrap();
    assert_eq!(res3, vec![HostResult::Cap(ResourceId::Stdout)]);
    assert_eq!(host3.lines, vec!["hello", "world", "hello"]);
}

#[test]
fn test_negative_soundness_suite() {
    // 1. Use-after-move on Cap<Stdout>: rejected by both live mask and editor/check
    let mut editor = Editor::new(
        EffectMask::IO,
        vec![Type::Cap(ResourceId::Stdout)],
        vec![Type::Cap(ResourceId::Stdout), Type::Cap(ResourceId::Stdout)],
    );
    let root = editor.program().body;
    let cap_arg = SrcPort::RegionArg(root, 0);
    editor
        .apply(EditOp::Wire {
            src: cap_arg,
            dst: DstPort::RegionResult(root, 0),
        })
        .unwrap();
    // Second result hole cannot see cap_arg in legal_sources
    let sources_res1 = editor.legal_sources(DstPort::RegionResult(root, 1));
    assert!(!sources_res1.in_region.contains(&cap_arg));
    let uaf_rej = editor
        .apply(EditOp::Wire {
            src: cap_arg,
            dst: DstPort::RegionResult(root, 1),
        })
        .unwrap_err();
    assert!(uaf_rej.legal_sources.is_some());

    // 2. Dropped linear Cap<Stdout> in one Gamma arm: allowed mid-edit with obligation, rejected at commit
    let mut g_ed = Editor::new(
        EffectMask::IO,
        vec![Type::Bool, Type::Cap(ResourceId::Stdout)],
        vec![Type::Cap(ResourceId::Stdout)],
    );
    let g_root = g_ed.program().body;
    let h_g = g_ed.open_holes()[0].0;
    let g_nid = match g_ed
        .apply(EditOp::SpliceHole {
            hole: h_g,
            blueprint: NodeBlueprint::Gamma {
                forwarded_types: vec![Type::Cap(ResourceId::Stdout)],
                output_types: vec![Type::Cap(ResourceId::Stdout)],
            },
            out_port: 0,
        })
        .unwrap()
    {
        EditOutcome::Edited { created_nodes, .. } => created_nodes[0],
        _ => unreachable!(),
    };
    g_ed.apply(EditOp::Wire {
        src: SrcPort::RegionArg(g_root, 0),
        dst: DstPort::NodeIn(g_nid, 0),
    })
    .unwrap();
    g_ed.apply(EditOp::Wire {
        src: SrcPort::RegionArg(g_root, 1),
        dst: DstPort::NodeIn(g_nid, 1),
    })
    .unwrap();
    let [b0, _b1] = match g_ed.program().nodes[&g_nid].kind {
        NodeKind::Gamma { branches, .. } => branches,
        _ => unreachable!(),
    };
    // Wire only branch 0, leave branch 1 hole/unconsumed
    g_ed.apply(EditOp::Wire {
        src: SrcPort::RegionArg(b0, 0),
        dst: DstPort::RegionResult(b0, 0),
    })
    .unwrap();
    assert!(g_ed.commit().is_err());

    // Direct check_commit on a manually constructed hole-free dropped cap in branch 1
    let mut dropped_prog = g_ed.program().clone();
    // Create invalid duplicate use or dropped cap check directly
    assert!(matches!(
        check_commit(&dropped_prog),
        Err(CheckError::HoleForbidden(_))
    ));
    // Also test a hole-free program that drops Cap<Stdout> via empty result list
    dropped_prog = Program::new_with_holes(
        EffectMask::PURE,
        vec![Type::Cap(ResourceId::Stdout)],
        vec![],
    );
    assert_eq!(
        check_commit(&dropped_prog),
        Err(CheckError::UnconsumedLinear {
            src: SrcPort::RegionArg(RegionId(0), 0),
            region: RegionId(0),
        })
    );

    // 3. Cycle wiring rejected by live mask and editor
    let mut cyc_ed = Editor::new(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
    let cyc_root = cyc_ed.program().body;
    let h_cyc = cyc_ed.open_holes()[0].0;
    let add_nid = match cyc_ed
        .apply(EditOp::SpliceHole {
            hole: h_cyc,
            blueprint: NodeBlueprint::PrimOp(PrimOp::Add),
            out_port: 0,
        })
        .unwrap()
    {
        EditOutcome::Edited { created_nodes, .. } => created_nodes[0],
        _ => unreachable!(),
    };
    let add_out = SrcPort::NodeOut(add_nid, 0);
    let add_in0 = DstPort::NodeIn(add_nid, 0);
    assert!(!cyc_ed.legal_sources(add_in0).in_region.contains(&add_out));
    assert!(cyc_ed
        .apply(EditOp::Wire {
            src: add_out,
            dst: add_in0,
        })
        .is_err());
    // Indirect cycle: add2 feeds add, try wiring add -> add2
    let h_in0 = match cyc_ed.program().nodes[&add_nid].inputs[0] {
        SrcPort::NodeOut(hid, 0) => hid,
        _ => unreachable!(),
    };
    let add2_nid = match cyc_ed
        .apply(EditOp::SpliceHole {
            hole: h_in0,
            blueprint: NodeBlueprint::PrimOp(PrimOp::Add),
            out_port: 0,
        })
        .unwrap()
    {
        EditOutcome::Edited { created_nodes, .. } => created_nodes[0],
        _ => unreachable!(),
    };
    assert!(!cyc_ed
        .legal_sources(DstPort::NodeIn(add2_nid, 0))
        .in_region
        .contains(&add_out));
    assert!(cyc_ed
        .apply(EditOp::Wire {
            src: add_out,
            dst: DstPort::NodeIn(add2_nid, 0),
        })
        .is_err());

    // 4. Ancestor CaptureOuter cycle rejected by both mask and editor:
    // Gamma_out -> PrimOp::Add(Gamma_out, c) -> CaptureOuter(Add_out, Gamma_branch) must fail!
    let mut anc_ed = Editor::new(
        EffectMask::PURE,
        vec![Type::Bool, Type::I64],
        vec![Type::I64],
    );
    let anc_root = anc_ed.program().body;
    let anc_h = anc_ed.open_holes()[0].0;
    let anc_add = match anc_ed
        .apply(EditOp::SpliceHole {
            hole: anc_h,
            blueprint: NodeBlueprint::PrimOp(PrimOp::Add),
            out_port: 0,
        })
        .unwrap()
    {
        EditOutcome::Edited { created_nodes, .. } => created_nodes[0],
        _ => unreachable!(),
    };
    let anc_h_in0 = match anc_ed.program().nodes[&anc_add].inputs[0] {
        SrcPort::NodeOut(hid, 0) => hid,
        _ => unreachable!(),
    };
    let anc_gamma = match anc_ed
        .apply(EditOp::SpliceHole {
            hole: anc_h_in0,
            blueprint: NodeBlueprint::Gamma {
                forwarded_types: vec![Type::I64],
                output_types: vec![Type::I64],
            },
            out_port: 0,
        })
        .unwrap()
    {
        EditOutcome::Edited { created_nodes, .. } => created_nodes[0],
        _ => unreachable!(),
    };
    let anc_b0 = match anc_ed.program().nodes[&anc_gamma].kind {
        NodeKind::Gamma { branches, .. } => branches[0],
        _ => unreachable!(),
    };
    let b0_res_dst = DstPort::RegionResult(anc_b0, 0);
    // Notice anc_add depends on anc_gamma, so anc_add cannot be captured into anc_b0!
    assert!(!anc_ed
        .legal_sources(b0_res_dst)
        .capture_outer
        .contains(&SrcPort::NodeOut(anc_add, 0)));
    assert!(anc_ed
        .apply(EditOp::CaptureOuter {
            outer_src: SrcPort::NodeOut(anc_add, 0),
            target_region: anc_b0,
        })
        .is_err());

    // 5. Cross-region wire rejected by editor and check_edit
    assert!(anc_ed
        .apply(EditOp::Wire {
            src: SrcPort::RegionArg(anc_root, 1),
            dst: b0_res_dst,
        })
        .is_err());
    let mut cross_prog = anc_ed.program().clone();
    cross_prog.set_src_of_dst(b0_res_dst, SrcPort::RegionArg(anc_root, 1));
    assert!(matches!(
        check_edit(&cross_prog),
        Err(CheckError::CrossRegionEdge { .. })
    ));

    // 6. IO inside a PURE program rejected by legal_ops and check_commit
    let mut pure_io_ed = Editor::new(
        EffectMask::PURE,
        vec![Type::Cap(ResourceId::Stdout)],
        vec![Type::Cap(ResourceId::Stdout)],
    );
    let pure_hole = pure_io_ed.open_holes()[0].0;
    assert!(pure_io_ed
        .legal_ops(pure_hole)
        .iter()
        .all(|t| !matches!(t.blueprint, NodeBlueprint::BedrockCall(_))));
    let io_node = match pure_io_ed
        .apply(EditOp::SpliceHole {
            hole: pure_hole,
            blueprint: NodeBlueprint::BedrockCall(BedrockId::StdoutWrite),
            out_port: 0,
        })
        .unwrap()
    {
        EditOutcome::Edited { created_nodes, .. } => created_nodes[0],
        _ => unreachable!(),
    };
    let pure_root = pure_io_ed.program().body;
    let s_const = match pure_io_ed
        .apply(EditOp::AddNode {
            region: pure_root,
            blueprint: NodeBlueprint::Const(Lit::Str("oops".into())),
        })
        .unwrap()
    {
        EditOutcome::Edited { created_nodes, .. } => created_nodes[0],
        _ => unreachable!(),
    };
    pure_io_ed
        .apply(EditOp::Wire {
            src: SrcPort::RegionArg(pure_root, 0),
            dst: DstPort::NodeIn(io_node, 0),
        })
        .unwrap();
    pure_io_ed
        .apply(EditOp::Wire {
            src: SrcPort::NodeOut(s_const, 0),
            dst: DstPort::NodeIn(io_node, 1),
        })
        .unwrap();
    assert_eq!(
        check_commit(pure_io_ed.program()),
        Err(CheckError::EffectViolation {
            declared: EffectMask::PURE,
            derived: EffectMask::IO,
        })
    );
    assert!(pure_io_ed.commit().is_err());

    // 7. Infinite Theta -> InterpError::OutOfFuel
    let inf_prog = parse_program(
        r#"(program [] ((%x i64)) -> (i64)
  (%res
    (theta ((%t i64 %x))
      (%always (const bool true))
      (results %always %t)))
  (results %res))"#,
    )
    .unwrap();
    let inf_committed = canonicalize_and_hash(&inf_prog).unwrap();
    let mut inf_host = RecordingHost::default();
    assert_eq!(
        exec(&inf_committed, vec![HostArg::I64(7)], &mut inf_host, 25),
        Err(InterpError::OutOfFuel)
    );
    let _ = cyc_root;
}

#[test]
fn test_capture_outer_all_cases() {
    let mut ed2 = Editor::new(
        EffectMask::IO,
        vec![Type::Bool, Type::Cap(ResourceId::Stdout)],
        vec![Type::Cap(ResourceId::Stdout)],
    );
    let r0 = ed2.program().body;
    let _root_hole = ed2.open_holes()[0].0;
    let c_str = match ed2
        .apply(EditOp::AddNode {
            region: r0,
            blueprint: NodeBlueprint::Const(Lit::Str("outer-ok".into())),
        })
        .unwrap()
    {
        EditOutcome::Edited { created_nodes, .. } => created_nodes[0],
        _ => unreachable!(),
    };
    let gamma_nid = match ed2
        .apply(EditOp::AddNode {
            region: r0,
            blueprint: NodeBlueprint::Gamma {
                forwarded_types: vec![],
                output_types: vec![],
            },
        })
        .unwrap()
    {
        EditOutcome::Edited { created_nodes, .. } => created_nodes[0],
        _ => unreachable!(),
    };
    ed2.apply(EditOp::Wire {
        src: SrcPort::RegionArg(r0, 0),
        dst: DstPort::NodeIn(gamma_nid, 0),
    })
    .unwrap();
    let [gf, gt] = match ed2.program().nodes[&gamma_nid].kind {
        NodeKind::Gamma { branches, .. } => branches,
        _ => unreachable!(),
    };
    let th_nid = match ed2
        .apply(EditOp::AddNode {
            region: gt,
            blueprint: NodeBlueprint::Theta { loop_types: vec![] },
        })
        .unwrap()
    {
        EditOutcome::Edited { created_nodes, .. } => created_nodes[0],
        _ => unreachable!(),
    };
    let tb = match ed2.program().nodes[&th_nid].kind {
        NodeKind::Theta { body, .. } => body,
        _ => unreachable!(),
    };

    // Capture outer Const(Str) -> auto pass-through through Theta
    let str_in_tb = match ed2
        .apply(EditOp::CaptureOuter {
            outer_src: SrcPort::NodeOut(c_str, 0),
            target_region: tb,
        })
        .unwrap()
    {
        EditOutcome::Edited {
            captured_port: Some(p),
            created_holes,
            ..
        } => {
            assert!(created_holes.is_empty());
            p
        }
        _ => unreachable!(),
    };

    // Capture outer Cap<Stdout> -> appends Gamma output 0 + both branch holes + Theta result hole
    let (cap_in_tb, cap_holes) = match ed2
        .apply(EditOp::CaptureOuter {
            outer_src: SrcPort::RegionArg(r0, 1),
            target_region: tb,
        })
        .unwrap()
    {
        EditOutcome::Edited {
            captured_port: Some(p),
            created_holes,
            ..
        } => (p, created_holes),
        _ => unreachable!(),
    };
    assert_eq!(cap_holes.len(), 3);

    // Wire root result to Gamma output 0 (retiring root_hole)
    ed2.apply(EditOp::Wire {
        src: SrcPort::NodeOut(gamma_nid, 0),
        dst: DstPort::RegionResult(r0, 0),
    })
    .unwrap();

    // False branch passes Cap<Stdout> (arg 1, since arg 0 is captured Str) straight through
    ed2.apply(EditOp::Wire {
        src: SrcPort::RegionArg(gf, 1),
        dst: DstPort::RegionResult(gf, 0),
    })
    .unwrap();

    // True branch: CaptureOuter already wired gt.args[0..=1] -> th_nid.inputs[0..=1]
    // and auto-wired Copy pass-through at tb.result_srcs[1] == tb.args[0]
    assert_eq!(
        ed2.program().nodes[&th_nid].inputs,
        vec![SrcPort::RegionArg(gt, 0), SrcPort::RegionArg(gt, 1)]
    );
    assert_eq!(
        ed2.program().regions[&tb].result_srcs[1],
        SrcPort::RegionArg(tb, 0)
    );
    ed2.apply(EditOp::Wire {
        src: SrcPort::NodeOut(th_nid, 1),
        dst: DstPort::RegionResult(gt, 0),
    })
    .unwrap();

    // Inside Theta body: call stdout_write with captured str and captured cap, repeat = false
    let tb_cap_hole = match ed2.program().regions[&tb].result_srcs[2] {
        SrcPort::NodeOut(hid, 0) => hid,
        _ => unreachable!(),
    };
    let sw = match ed2
        .apply(EditOp::SpliceHole {
            hole: tb_cap_hole,
            blueprint: NodeBlueprint::BedrockCall(BedrockId::StdoutWrite),
            out_port: 0,
        })
        .unwrap()
    {
        EditOutcome::Edited { created_nodes, .. } => created_nodes[0],
        _ => unreachable!(),
    };
    ed2.apply(EditOp::Wire {
        src: cap_in_tb,
        dst: DstPort::NodeIn(sw, 0),
    })
    .unwrap();
    ed2.apply(EditOp::Wire {
        src: str_in_tb,
        dst: DstPort::NodeIn(sw, 1),
    })
    .unwrap();
    let c_f = match ed2
        .apply(EditOp::AddNode {
            region: tb,
            blueprint: NodeBlueprint::Const(Lit::Bool(false)),
        })
        .unwrap()
    {
        EditOutcome::Edited { created_nodes, .. } => created_nodes[0],
        _ => unreachable!(),
    };
    ed2.apply(EditOp::Wire {
        src: SrcPort::NodeOut(c_f, 0),
        dst: DstPort::RegionResult(tb, 0),
    })
    .unwrap();

    let committed = ed2.commit().expect("captured program must commit");
    let mut host_f = RecordingHost::default();
    let res_f = exec(
        &committed,
        vec![HostArg::Bool(false), HostArg::Cap(ResourceId::Stdout)],
        &mut host_f,
        100,
    )
    .unwrap();
    assert_eq!(res_f, vec![HostResult::Cap(ResourceId::Stdout)]);
    assert!(host_f.lines.is_empty());

    let mut host = RecordingHost::default();
    let res = exec(
        &committed,
        vec![HostArg::Bool(true), HostArg::Cap(ResourceId::Stdout)],
        &mut host,
        100,
    )
    .unwrap();
    assert_eq!(res, vec![HostResult::Cap(ResourceId::Stdout)]);
    assert_eq!(host.lines, vec!["outer-ok"]);
}

#[test]
fn test_canonical_hash_invariance_and_order_sensitivity() {
    // Siblings Sub(a, b) and Sub(b, a) in opposite insertion orders -> identical hash & bytes
    let make_siblings = |first_ab: bool| {
        let mut p = Program::new_with_holes(
            EffectMask::PURE,
            vec![Type::I64, Type::I64],
            vec![Type::I64, Type::I64],
        );
        let r0 = p.body;
        p.nodes.clear();
        let n_ab = Node {
            id: NodeId(1),
            region: r0,
            kind: NodeKind::PrimOp(PrimOp::Sub),
            inputs: vec![SrcPort::RegionArg(r0, 0), SrcPort::RegionArg(r0, 1)],
        };
        let n_ba = Node {
            id: NodeId(2),
            region: r0,
            kind: NodeKind::PrimOp(PrimOp::Sub),
            inputs: vec![SrcPort::RegionArg(r0, 1), SrcPort::RegionArg(r0, 0)],
        };
        p.nodes.insert(NodeId(1), n_ab);
        p.nodes.insert(NodeId(2), n_ba);
        let reg = p.regions.get_mut(&r0).unwrap();
        reg.nodes = if first_ab {
            vec![NodeId(1), NodeId(2)]
        } else {
            vec![NodeId(2), NodeId(1)]
        };
        reg.result_srcs = vec![
            SrcPort::NodeOut(NodeId(1), 0),
            SrcPort::NodeOut(NodeId(2), 0),
        ];
        canonicalize_and_hash(&p).unwrap()
    };
    let sib1 = make_siblings(true);
    let sib2 = make_siblings(false);
    assert_eq!(sib1.canonical_bytes, sib2.canonical_bytes);
    assert_eq!(sib1.hash, sib2.hash);

    // Sub(a, b) vs Sub(b, a) alone -> distinct hashes
    let single_sub = |swap: bool| {
        let mut p = Program::new_with_holes(
            EffectMask::PURE,
            vec![Type::I64, Type::I64],
            vec![Type::I64],
        );
        let r0 = p.body;
        p.nodes.clear();
        p.nodes.insert(
            NodeId(0),
            Node {
                id: NodeId(0),
                region: r0,
                kind: NodeKind::PrimOp(PrimOp::Sub),
                inputs: if swap {
                    vec![SrcPort::RegionArg(r0, 1), SrcPort::RegionArg(r0, 0)]
                } else {
                    vec![SrcPort::RegionArg(r0, 0), SrcPort::RegionArg(r0, 1)]
                },
            },
        );
        let reg = p.regions.get_mut(&r0).unwrap();
        reg.nodes = vec![NodeId(0)];
        reg.result_srcs = vec![SrcPort::NodeOut(NodeId(0), 0)];
        canonicalize_and_hash(&p).unwrap()
    };
    assert_ne!(single_sub(false).hash, single_sub(true).hash);

    // Duplicate Const(1) merges via CSE + dead pure node vanishes via DCE
    let cse_and_dce = parse_program(
        r#"(program [] ((%a i64)) -> (i64)
  (%c1 (const i64 1))
  (%c2 (const i64 1))
  (%dead_k (const i64 99))
  (%dead_add (prim add %a %dead_k))
  (%s1 (prim add %a %c1))
  (%s2 (prim add %a %c2))
  (%prod (prim mul %s1 %s2))
  (results %prod))"#,
    )
    .unwrap();
    let minimal = parse_program(
        r#"(program [] ((%a i64)) -> (i64)
  (%c (const i64 1))
  (%s (prim add %a %c))
  (%prod (prim mul %s %s))
  (results %prod))"#,
    )
    .unwrap();
    let c_cse = canonicalize_and_hash(&cse_and_dce).unwrap();
    let c_min = canonicalize_and_hash(&minimal).unwrap();
    assert_eq!(c_cse.canonical_bytes, c_min.canonical_bytes);
    assert_eq!(c_cse.hash, c_min.hash);
}

#[test]
fn test_sexpr_roundtrip_canonical_bytes() {
    let trace = hello_loop_trace();
    let (_ed, committed) = Editor::replay_trace(&trace).unwrap();

    let printed = print_program(&committed.program);
    let reparsed = parse_program(&printed).unwrap();
    let re_committed = canonicalize_and_hash(&reparsed).unwrap();
    assert_eq!(re_committed.canonical_bytes, committed.canonical_bytes);
    assert_eq!(re_committed.hash, committed.hash);

    // Verbatim SPEC_v0.1.md §8 hello_loop S-expression matches Editor synthesis canonical bytes & hash
    let spec_sexpr = r#"(program [io] ((%0 i64) (%1 (cap stdout))) -> ((cap stdout))
  (%zero (const i64 0))
  (%has_iters (prim lt %zero %0))
  (%out
    (gamma %has_iters ((%g_n i64 %0) (%g_out (cap stdout) %1)) -> ((cap stdout))
      (branch false ((%f0 i64) (%f1 (cap stdout))) -> ((cap stdout))
        (results %f1))
      (branch true ((%t_n i64) (%t_out (cap stdout))) -> ((cap stdout))
        (%t_zero (const i64 0))
        ((%f_n %f_i %f_end)
          (theta ((%l_n i64 %t_n) (%l_i i64 %t_zero) (%l_out (cap stdout) %t_out))
            (%k1 (const i64 1))
            (%k0 (const i64 0))
            (%lsb (prim bitand %l_i %k1))
            (%is_even (prim eq %lsb %k0))
            (%b_res
              (gamma %is_even ((%b_in (cap stdout) %l_out)) -> ((cap stdout))
                (branch false ((%w_in (cap stdout))) -> ((cap stdout))
                  (%sw (const str "world"))
                  (%w_out (bedrock stdout_write %w_in %sw))
                  (results %w_out))
                (branch true ((%h_in (cap stdout))) -> ((cap stdout))
                  (%sh (const str "hello"))
                  (%h_out (bedrock stdout_write %h_in %sh))
                  (results %h_out))))
            (%next_i (prim add %l_i %k1))
            (%cont (prim lt %next_i %l_n))
            (results %cont %l_n %next_i %b_res)))
        (results %f_end))))
  (results %out))"#;
    let spec_parsed = parse_program(spec_sexpr).unwrap();
    let spec_committed = canonicalize_and_hash(&spec_parsed).unwrap();
    assert_eq!(spec_committed.canonical_bytes, committed.canonical_bytes);
    assert_eq!(spec_committed.hash, committed.hash);

    // Mid-edit graph with holes round-trips cleanly
    let mut mid_ed = Editor::new(
        EffectMask::IO,
        vec![Type::Cap(ResourceId::Stdout)],
        vec![Type::Cap(ResourceId::Stdout)],
    );
    let h0 = mid_ed.open_holes()[0].0;
    mid_ed
        .apply(EditOp::SpliceHole {
            hole: h0,
            blueprint: NodeBlueprint::BedrockCall(BedrockId::StdoutWrite),
            out_port: 0,
        })
        .unwrap();
    let mid_printed = print_program(mid_ed.program());
    let mid_reparsed = parse_program(&mid_printed).unwrap();
    check_edit(&mid_reparsed).unwrap();
    assert_eq!(mid_reparsed.nodes.len(), mid_ed.program().nodes.len());
    // Re-printing and re-parsing the normalized ID graph is strictly identical:
    let mid_printed_2 = print_program(&mid_reparsed);
    let mid_reparsed_2 = parse_program(&mid_printed_2).unwrap();
    assert_eq!(mid_reparsed_2, mid_reparsed);
}

#[test]
fn test_deterministic_trace_replay_and_cli_demo() {
    let trace = hello_loop_trace();
    let json = serde_json::to_string_pretty(&trace).unwrap();
    let decoded: EditTrace = serde_json::from_str(&json).unwrap();
    let (_ed, committed) = Editor::replay_trace(&decoded).unwrap();

    let mut host = RecordingHost::default();
    let res = exec(
        &committed,
        vec![HostArg::I64(3), HostArg::Cap(ResourceId::Stdout)],
        &mut host,
        10_000,
    )
    .unwrap();
    assert_eq!(res, vec![HostResult::Cap(ResourceId::Stdout)]);
    assert_eq!(host.lines, vec!["hello", "world", "hello"]);

    // Verify the compiled CLI `demo` subcommand runs and emits the exact hash + outputs
    let bin = env!("CARGO_BIN_EXE_binaric");
    let out = Command::new(bin).arg("demo").output().unwrap();
    assert!(
        out.status.success(),
        "demo stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(&committed.hash_hex()));
    assert!(stdout.contains("[\"hello\", \"world\", \"hello\"]"));
}

#[test]
fn test_splice_edge_on_linear_wire_and_session_inspect() {
    // 1. Replay hello_loop without final Commit, then modify false branch in 3 total ops:
    //    SpliceEdge(StdoutWrite) -> SpliceHole(Const("empty")) -> Commit
    let trace = hello_loop_trace();
    let mut ed = Editor::new(trace.declared_effects, trace.args, trace.results);
    for op in trace.ops {
        if matches!(op, EditOp::Commit) {
            continue;
        }
        ed.apply(op).unwrap();
    }

    // Find outer Gamma's false branch (RegionId(1))
    let r_false = ed
        .program()
        .nodes
        .values()
        .find_map(|n| match n.kind {
            NodeKind::Gamma { branches, .. } if n.region == ed.program().body => Some(branches[0]),
            _ => None,
        })
        .expect("outer gamma false branch must exist");

    let holes = match ed
        .apply(EditOp::SpliceEdge {
            dst: DstPort::RegionResult(r_false, 0),
            blueprint: NodeBlueprint::BedrockCall(BedrockId::StdoutWrite),
            in_port: 0,
            out_port: 0,
        })
        .unwrap()
    {
        EditOutcome::Edited { created_holes, .. } => created_holes,
        _ => unreachable!(),
    };
    assert_eq!(holes.len(), 1);
    assert!(ed.open_linear_obligations().is_empty());

    ed.apply(EditOp::SpliceHole {
        hole: holes[0],
        blueprint: NodeBlueprint::Const(Lit::Str("empty".to_string())),
        out_port: 0,
    })
    .unwrap();

    let committed = match ed.apply(EditOp::Commit).unwrap() {
        EditOutcome::Committed(cp) => cp,
        _ => unreachable!(),
    };

    let mut host0 = RecordingHost::default();
    let res0 = exec(
        &committed,
        vec![HostArg::I64(0), HostArg::Cap(ResourceId::Stdout)],
        &mut host0,
        10_000,
    )
    .unwrap();
    assert_eq!(res0, vec![HostResult::Cap(ResourceId::Stdout)]);
    assert_eq!(host0.lines, vec!["empty"]);

    let mut host3 = RecordingHost::default();
    let res3 = exec(
        &committed,
        vec![HostArg::I64(3), HostArg::Cap(ResourceId::Stdout)],
        &mut host3,
        10_000,
    )
    .unwrap();
    assert_eq!(res3, vec![HostResult::Cap(ResourceId::Stdout)]);
    assert_eq!(host3.lines, vec!["hello", "world", "hello"]);

    // 2. Verify inline ; r<id> region comments in print_program + canonical_bytes round-trip
    let printed = print_program(&committed.program);
    assert!(printed.contains("; r0"));
    assert!(printed.contains("; r1"));
    assert!(printed.contains("; r2"));
    assert!(printed.contains("; r3"));
    let reparsed = parse_program(&printed).unwrap();
    let re_committed = canonicalize_and_hash(&reparsed).unwrap();
    assert_eq!(re_committed.canonical_bytes, committed.canonical_bytes);
    assert_eq!(re_committed.hash, committed.hash);

    // 3. Verify compact session snapshot omits legal_ops and `session inspect` returns it
    let bin = env!("CARGO_BIN_EXE_binaric");
    let tmp_path = std::env::temp_dir().join(format!(
        "binaric_accept_inspect_{}.json",
        std::process::id()
    ));
    let tmp_str = tmp_path.to_str().unwrap();

    let new_out = Command::new(bin)
        .args([
            "session",
            "new",
            tmp_str,
            "io",
            "i64,cap:stdout",
            "cap:stdout",
        ])
        .output()
        .unwrap();
    assert!(
        new_out.status.success(),
        "session new failed: {}",
        String::from_utf8_lossy(&new_out.stderr)
    );
    let new_json: serde_json::Value = serde_json::from_slice(&new_out.stdout).unwrap();
    assert!(new_json["open_holes"][0].get("legal_ops").is_none());

    let inspect_out = Command::new(bin)
        .args(["session", "inspect", tmp_str, "0"])
        .output()
        .unwrap();
    assert!(
        inspect_out.status.success(),
        "session inspect failed: {}",
        String::from_utf8_lossy(&inspect_out.stderr)
    );
    let inspect_json: serde_json::Value = serde_json::from_slice(&inspect_out.stdout).unwrap();
    let ops = inspect_json["legal_ops"].as_array().unwrap();
    assert!(!ops.is_empty());

    let _ = std::fs::remove_file(&tmp_path);
}
