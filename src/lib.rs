// Copyright (c) 2026 Creative Artistic Technology Camp

pub mod advisory;
pub mod advisory_sync;
/// Release tag (`0.1+N`) when built on a release tag, otherwise `0.1+DEV`.
pub const VERSION: &str = env!("BINARIC_VERSION");
pub mod batch;
pub mod blake3_ref;
pub mod bota;
pub mod bui;
pub mod bundle;
pub mod bytecode;
pub mod canon;
pub mod check;
pub mod cloud;
pub mod console;
pub mod device;
pub mod diff;
pub mod edit;
pub mod embed_demo;
pub mod fastpath;
pub mod graph_json;
pub mod hash;
pub mod icmp_ping;
pub mod interp;
pub mod ir;
pub mod license;
pub mod llvm;
pub mod mcp;
pub mod msg;
pub mod os_host;
pub mod pkg;
pub mod pkg_http;
pub mod project;
pub mod sexpr;
pub mod skill;
pub mod store;
pub mod trust;
pub mod ui;

use edit::{EditOp, EditOutcome, EditTrace, Editor};
use ir::{
    BedrockId, DstPort, EffectMask, Lit, NodeBlueprint, NodeId, NodeKind, PrimOp, RegionId,
    ResourceId, SrcPort, Type,
};

/// Builds and records the canonical `hello_loop` synthesis trace via `Editor` ops
/// starting from a single root result `Hole`.
pub fn hello_loop_trace() -> EditTrace {
    let declared_effects = EffectMask::IO;
    let args = vec![Type::I64, Type::Cap(ResourceId::Stdout)];
    let results = vec![Type::Cap(ResourceId::Stdout)];
    let mut editor = Editor::new(declared_effects, args.clone(), results.clone());
    let mut ops = Vec::new();

    let apply_rec = |editor: &mut Editor, ops: &mut Vec<EditOp>, op: EditOp| -> EditOutcome {
        let out = editor
            .apply(op.clone())
            .expect("hello_loop synthesis step must succeed");
        ops.push(op);
        out
    };

    let root = editor.program().body;
    let h_root_res = editor.open_holes()[0].0;

    // 1. Outer Gamma: 0 < n
    let (n_outer_gamma, outer_gamma_holes) = match apply_rec(
        &mut editor,
        &mut ops,
        EditOp::SpliceHole {
            hole: h_root_res,
            blueprint: NodeBlueprint::Gamma {
                forwarded_types: vec![Type::I64, Type::Cap(ResourceId::Stdout)],
                output_types: vec![Type::Cap(ResourceId::Stdout)],
            },
            out_port: 0,
        },
    ) {
        EditOutcome::Edited {
            created_nodes,
            created_holes,
            ..
        } => (created_nodes[0], created_holes),
        _ => unreachable!(),
    };
    let h_pred = outer_gamma_holes[0];
    let (r_false, r_true) = match editor.program().nodes[&n_outer_gamma].kind {
        NodeKind::Gamma { branches, .. } => (branches[0], branches[1]),
        _ => unreachable!(),
    };
    let h_false_res = editor.program().regions[&r_false].nodes[0];
    let h_true_res = editor.program().regions[&r_true].nodes[0];

    // Wire outer predicate: 0 < %0
    let n_zero = match apply_rec(
        &mut editor,
        &mut ops,
        EditOp::AddNode {
            region: root,
            blueprint: NodeBlueprint::Const(Lit::I64(0)),
        },
    ) {
        EditOutcome::Edited { created_nodes, .. } => created_nodes[0],
        _ => unreachable!(),
    };
    let (n_lt, lt_holes) = match apply_rec(
        &mut editor,
        &mut ops,
        EditOp::SpliceHole {
            hole: h_pred,
            blueprint: NodeBlueprint::PrimOp(PrimOp::Lt),
            out_port: 0,
        },
    ) {
        EditOutcome::Edited {
            created_nodes,
            created_holes,
            ..
        } => (created_nodes[0], created_holes),
        _ => unreachable!(),
    };
    let _ = lt_holes;
    apply_rec(
        &mut editor,
        &mut ops,
        EditOp::Wire {
            src: SrcPort::NodeOut(n_zero, 0),
            dst: DstPort::NodeIn(n_lt, 0),
        },
    );
    apply_rec(
        &mut editor,
        &mut ops,
        EditOp::Wire {
            src: SrcPort::RegionArg(root, 0),
            dst: DstPort::NodeIn(n_lt, 1),
        },
    );
    apply_rec(
        &mut editor,
        &mut ops,
        EditOp::Wire {
            src: SrcPort::RegionArg(root, 0),
            dst: DstPort::NodeIn(n_outer_gamma, 1),
        },
    );
    apply_rec(
        &mut editor,
        &mut ops,
        EditOp::Wire {
            src: SrcPort::RegionArg(root, 1),
            dst: DstPort::NodeIn(n_outer_gamma, 2),
        },
    );

    // 2. False branch: forward Cap<Stdout> untouched
    let _ = h_false_res;
    apply_rec(
        &mut editor,
        &mut ops,
        EditOp::Wire {
            src: SrcPort::RegionArg(r_false, 1),
            dst: DstPort::RegionResult(r_false, 0),
        },
    );

    // 3. True branch: i = 0, splice Theta on result
    let n_t_zero = match apply_rec(
        &mut editor,
        &mut ops,
        EditOp::AddNode {
            region: r_true,
            blueprint: NodeBlueprint::Const(Lit::I64(0)),
        },
    ) {
        EditOutcome::Edited { created_nodes, .. } => created_nodes[0],
        _ => unreachable!(),
    };
    let (n_theta, theta_holes) = match apply_rec(
        &mut editor,
        &mut ops,
        EditOp::SpliceHole {
            hole: h_true_res,
            blueprint: NodeBlueprint::Theta {
                loop_types: vec![Type::I64, Type::I64, Type::Cap(ResourceId::Stdout)],
            },
            out_port: 2,
        },
    ) {
        EditOutcome::Edited {
            created_nodes,
            created_holes,
            ..
        } => (created_nodes[0], created_holes),
        _ => unreachable!(),
    };
    // theta_holes: [in0, in1, in2, body_res0(cont), body_res1(n), body_res2(i), body_res3(cap)]
    let h_th_cont = theta_holes[3];
    let h_th_out_i = theta_holes[5];
    let h_th_out_cap = theta_holes[6];
    let r_theta: RegionId = match editor.program().nodes[&n_theta].kind {
        NodeKind::Theta { body, .. } => body,
        _ => unreachable!(),
    };

    apply_rec(
        &mut editor,
        &mut ops,
        EditOp::Wire {
            src: SrcPort::RegionArg(r_true, 0),
            dst: DstPort::NodeIn(n_theta, 0),
        },
    );
    apply_rec(
        &mut editor,
        &mut ops,
        EditOp::Wire {
            src: SrcPort::NodeOut(n_t_zero, 0),
            dst: DstPort::NodeIn(n_theta, 1),
        },
    );
    apply_rec(
        &mut editor,
        &mut ops,
        EditOp::Wire {
            src: SrcPort::RegionArg(r_true, 1),
            dst: DstPort::NodeIn(n_theta, 2),
        },
    );

    // 4. Inside Theta body: pass n through
    apply_rec(
        &mut editor,
        &mut ops,
        EditOp::Wire {
            src: SrcPort::RegionArg(r_theta, 0),
            dst: DstPort::RegionResult(r_theta, 1),
        },
    );

    let add_in_theta = |editor: &mut Editor, ops: &mut Vec<EditOp>, bp: NodeBlueprint| -> NodeId {
        match apply_rec(
            editor,
            ops,
            EditOp::AddNode {
                region: r_theta,
                blueprint: bp,
            },
        ) {
            EditOutcome::Edited { created_nodes, .. } => created_nodes[0],
            _ => unreachable!(),
        }
    };

    let n_k1 = add_in_theta(&mut editor, &mut ops, NodeBlueprint::Const(Lit::I64(1)));
    let n_k0 = add_in_theta(&mut editor, &mut ops, NodeBlueprint::Const(Lit::I64(0)));
    let n_lsb = add_in_theta(&mut editor, &mut ops, NodeBlueprint::PrimOp(PrimOp::BitAnd));
    apply_rec(
        &mut editor,
        &mut ops,
        EditOp::Wire {
            src: SrcPort::RegionArg(r_theta, 1),
            dst: DstPort::NodeIn(n_lsb, 0),
        },
    );
    apply_rec(
        &mut editor,
        &mut ops,
        EditOp::Wire {
            src: SrcPort::NodeOut(n_k1, 0),
            dst: DstPort::NodeIn(n_lsb, 1),
        },
    );

    let n_is_even = add_in_theta(&mut editor, &mut ops, NodeBlueprint::PrimOp(PrimOp::Eq));
    apply_rec(
        &mut editor,
        &mut ops,
        EditOp::Wire {
            src: SrcPort::NodeOut(n_lsb, 0),
            dst: DstPort::NodeIn(n_is_even, 0),
        },
    );
    apply_rec(
        &mut editor,
        &mut ops,
        EditOp::Wire {
            src: SrcPort::NodeOut(n_k0, 0),
            dst: DstPort::NodeIn(n_is_even, 1),
        },
    );

    // Inner Gamma spliced onto Theta's Cap result hole
    let n_inner_gamma = match apply_rec(
        &mut editor,
        &mut ops,
        EditOp::SpliceHole {
            hole: h_th_out_cap,
            blueprint: NodeBlueprint::Gamma {
                forwarded_types: vec![Type::Cap(ResourceId::Stdout)],
                output_types: vec![Type::Cap(ResourceId::Stdout)],
            },
            out_port: 0,
        },
    ) {
        EditOutcome::Edited { created_nodes, .. } => created_nodes[0],
        _ => unreachable!(),
    };
    let (r_world, r_hello) = match editor.program().nodes[&n_inner_gamma].kind {
        NodeKind::Gamma { branches, .. } => (branches[0], branches[1]),
        _ => unreachable!(),
    };
    let h_world_res = editor.program().regions[&r_world].nodes[0];
    let h_hello_res = editor.program().regions[&r_hello].nodes[0];

    apply_rec(
        &mut editor,
        &mut ops,
        EditOp::Wire {
            src: SrcPort::NodeOut(n_is_even, 0),
            dst: DstPort::NodeIn(n_inner_gamma, 0),
        },
    );
    apply_rec(
        &mut editor,
        &mut ops,
        EditOp::Wire {
            src: SrcPort::RegionArg(r_theta, 2),
            dst: DstPort::NodeIn(n_inner_gamma, 1),
        },
    );

    // Inner Gamma branch false -> "world"
    let n_sw = match apply_rec(
        &mut editor,
        &mut ops,
        EditOp::AddNode {
            region: r_world,
            blueprint: NodeBlueprint::Const(Lit::Str("world".to_string())),
        },
    ) {
        EditOutcome::Edited { created_nodes, .. } => created_nodes[0],
        _ => unreachable!(),
    };
    let n_w_out = match apply_rec(
        &mut editor,
        &mut ops,
        EditOp::SpliceHole {
            hole: h_world_res,
            blueprint: NodeBlueprint::BedrockCall(BedrockId::StdoutWrite),
            out_port: 0,
        },
    ) {
        EditOutcome::Edited { created_nodes, .. } => created_nodes[0],
        _ => unreachable!(),
    };
    apply_rec(
        &mut editor,
        &mut ops,
        EditOp::Wire {
            src: SrcPort::RegionArg(r_world, 0),
            dst: DstPort::NodeIn(n_w_out, 0),
        },
    );
    apply_rec(
        &mut editor,
        &mut ops,
        EditOp::Wire {
            src: SrcPort::NodeOut(n_sw, 0),
            dst: DstPort::NodeIn(n_w_out, 1),
        },
    );

    // Inner Gamma branch true -> "hello"
    let n_sh = match apply_rec(
        &mut editor,
        &mut ops,
        EditOp::AddNode {
            region: r_hello,
            blueprint: NodeBlueprint::Const(Lit::Str("hello".to_string())),
        },
    ) {
        EditOutcome::Edited { created_nodes, .. } => created_nodes[0],
        _ => unreachable!(),
    };
    let n_h_out = match apply_rec(
        &mut editor,
        &mut ops,
        EditOp::SpliceHole {
            hole: h_hello_res,
            blueprint: NodeBlueprint::BedrockCall(BedrockId::StdoutWrite),
            out_port: 0,
        },
    ) {
        EditOutcome::Edited { created_nodes, .. } => created_nodes[0],
        _ => unreachable!(),
    };
    apply_rec(
        &mut editor,
        &mut ops,
        EditOp::Wire {
            src: SrcPort::RegionArg(r_hello, 0),
            dst: DstPort::NodeIn(n_h_out, 0),
        },
    );
    apply_rec(
        &mut editor,
        &mut ops,
        EditOp::Wire {
            src: SrcPort::NodeOut(n_sh, 0),
            dst: DstPort::NodeIn(n_h_out, 1),
        },
    );

    // next_i = i + 1; cont = next_i < n
    let n_next_i = match apply_rec(
        &mut editor,
        &mut ops,
        EditOp::SpliceHole {
            hole: h_th_out_i,
            blueprint: NodeBlueprint::PrimOp(PrimOp::Add),
            out_port: 0,
        },
    ) {
        EditOutcome::Edited { created_nodes, .. } => created_nodes[0],
        _ => unreachable!(),
    };
    apply_rec(
        &mut editor,
        &mut ops,
        EditOp::Wire {
            src: SrcPort::RegionArg(r_theta, 1),
            dst: DstPort::NodeIn(n_next_i, 0),
        },
    );
    apply_rec(
        &mut editor,
        &mut ops,
        EditOp::Wire {
            src: SrcPort::NodeOut(n_k1, 0),
            dst: DstPort::NodeIn(n_next_i, 1),
        },
    );

    let n_cont = match apply_rec(
        &mut editor,
        &mut ops,
        EditOp::SpliceHole {
            hole: h_th_cont,
            blueprint: NodeBlueprint::PrimOp(PrimOp::Lt),
            out_port: 0,
        },
    ) {
        EditOutcome::Edited { created_nodes, .. } => created_nodes[0],
        _ => unreachable!(),
    };
    apply_rec(
        &mut editor,
        &mut ops,
        EditOp::Wire {
            src: SrcPort::NodeOut(n_next_i, 0),
            dst: DstPort::NodeIn(n_cont, 0),
        },
    );
    apply_rec(
        &mut editor,
        &mut ops,
        EditOp::Wire {
            src: SrcPort::RegionArg(r_theta, 0),
            dst: DstPort::NodeIn(n_cont, 1),
        },
    );

    apply_rec(&mut editor, &mut ops, EditOp::Commit);

    EditTrace {
        declared_effects,
        args,
        results,
        ops,
    }
}
