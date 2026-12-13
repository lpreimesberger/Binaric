//! v0.13 typed channels (`ChanTyped`, BIRC op 35) across the three engines: the interp, the
//! BIRC VM, and the `no_std` binaric-embed VM. The front end cannot yet spell `tx_t`/`rx_t` or
//! a `typed` node, so the single-node programs here are built from the `Program`/`Region`/`Node`
//! structs directly. Every host is a trait default, so all seven ops fail with `ENOSYS` (38);
//! the three engines must agree exactly (`r_i == r_b == r_e`), both for a copy message type
//! (`I64`) and for a linear message type (`Cap<Mono>` — `Buf` is refused as a sum field).

use std::collections::BTreeMap;

use binaric::bytecode::{compile_to_bytecode, vm_exec};
use binaric::embed_demo::embed_outputs_to_host;
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::interp::{exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult};
use binaric::ir::{
    chan_typed_input_types, chan_typed_output_types, ChanTypedOp, EffectMask, Node, NodeId,
    NodeKind, Program, Region, RegionId, ResourceId, SrcPort, Type,
};
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EmbedHostArg, SliceResolver, ValType,
    VmScratch, XipImage, EFFECT_SCHED,
};

/// A one-node program: root args are the op's inputs, results are its outputs, and the single
/// `ChanTyped` node is wired `RegionArg -> node in -> node out -> RegionResult`.
fn single_chan_typed(op: ChanTypedOp, msg_ty: &Type) -> Program {
    let inputs = chan_typed_input_types(op, msg_ty);
    let outputs = chan_typed_output_types(op, msg_ty);

    let body = RegionId(0);
    let nid = NodeId(0);
    let node = Node {
        id: nid,
        region: body,
        kind: NodeKind::ChanTyped {
            op,
            msg_ty: msg_ty.clone(),
        },
        inputs: (0..inputs.len())
            .map(|i| SrcPort::RegionArg(body, i as u16))
            .collect(),
    };
    let result_srcs: Vec<SrcPort> = (0..outputs.len())
        .map(|i| SrcPort::NodeOut(nid, i as u16))
        .collect();

    let mut regions = BTreeMap::new();
    regions.insert(
        body,
        Region {
            id: body,
            parent: None,
            args: inputs,
            results: outputs,
            nodes: vec![nid],
            result_srcs,
        },
    );

    Program {
        declared_effects: EffectMask::SCHED,
        body,
        regions,
        nodes: BTreeMap::from([(nid, node)]),
        next_region_id: 1,
        next_node_id: 1,
    }
}

fn commit(prog: &Program) -> CommittedProgram {
    canonicalize_and_hash(prog).unwrap_or_else(|e| panic!("check failed: {e}"))
}

/// Std entry args for the op's input types. Only `I64` (the copy message) and `Cap` (scheduler,
/// typed ends, and the linear `Cap<Mono>` message) appear here.
fn std_args(types: &[Type]) -> Vec<HostArg> {
    types
        .iter()
        .map(|t| match t {
            Type::I64 => HostArg::I64(0),
            Type::Bool => HostArg::Bool(false),
            Type::Str => HostArg::Str(String::new()),
            Type::Bytes => HostArg::Bytes(Vec::new()),
            Type::Cap(r) => HostArg::Cap(r.clone()),
            Type::Buf => panic!("Buf root arg not used"),
            Type::Sum(_) => panic!("Sum root arg not used"),
        })
        .collect()
}

/// Embed entry args, resolving each typed end's message type through the image's arg table
/// (which already carries the interned `TypeIdx`), so no scan is needed.
fn embed_args(img: &XipImage<'_>) -> Vec<EmbedHostArg<'static>> {
    (0..usize::from(img.arg_len))
        .map(|i| match img.arg_types[i] {
            ValType::I64 => EmbedHostArg::I64(0),
            ValType::Bool => EmbedHostArg::Bool(false),
            ValType::Str => EmbedHostArg::Str(""),
            ValType::Bytes => EmbedHostArg::Bytes(&[]),
            ValType::Cap(r) => EmbedHostArg::Cap(r),
            ValType::Buf => panic!("Buf root arg not used"),
            ValType::Sum(_) => panic!("Sum root arg not used"),
        })
        .collect()
}

fn cap(res: ResourceId) -> HostResult {
    HostResult::Cap(res)
}

fn i64(v: i64) -> HostResult {
    HostResult::I64(v)
}

fn sum(variants: Vec<Vec<Type>>, tag: u16, fields: Vec<HostResult>) -> HostResult {
    HostResult::Sum {
        variants,
        tag,
        fields,
    }
}

fn tx_cap(msg: &Type) -> ResourceId {
    ResourceId::TxT(Box::new(msg.clone()))
}

fn rx_cap(msg: &Type) -> ResourceId {
    ResourceId::RxT(Box::new(msg.clone()))
}

/// The exact `ENOSYS` result of every op over the copy message type `I64`.
fn expected_copy(op: ChanTypedOp) -> Vec<HostResult> {
    let msg = Type::I64;
    let tx = tx_cap(&msg);
    let rx = rx_cap(&msg);
    match op {
        ChanTypedOp::ChanNewT => vec![
            cap(ResourceId::Sched),
            sum(
                vec![
                    vec![Type::Cap(tx.clone()), Type::Cap(rx.clone())],
                    vec![Type::I64],
                ],
                1,
                vec![i64(38)],
            ),
        ],
        ChanTypedOp::TxDupT => vec![
            cap(tx.clone()),
            sum(vec![vec![Type::Cap(tx.clone())], vec![Type::I64]], 1, vec![i64(38)]),
        ],
        ChanTypedOp::RxDupT => vec![
            cap(rx.clone()),
            sum(vec![vec![Type::Cap(rx.clone())], vec![Type::I64]], 1, vec![i64(38)]),
        ],
        ChanTypedOp::ChanSendT => vec![cap(tx.clone()), HostResult::Bool(false), i64(38)],
        ChanTypedOp::ChanRecvT => vec![
            cap(rx.clone()),
            HostResult::Bool(false),
            i64(0),
            i64(38),
        ],
        ChanTypedOp::TxCloseT => vec![sum(
            vec![vec![], vec![Type::Cap(tx.clone()), Type::I64]],
            1,
            vec![cap(tx.clone()), i64(38)],
        )],
        ChanTypedOp::RxCloseT => vec![sum(
            vec![vec![], vec![Type::Cap(rx.clone()), Type::I64]],
            1,
            vec![cap(rx.clone()), i64(38)],
        )],
    }
}

/// The exact `ENOSYS` result of every op over the linear message type `Cap<Mono>`. A `Buf`
/// message is deliberately not used: `Buf` cannot be a sum field, so `hand_sum(Buf)` is refused
/// by `check_type_well_formed`.
fn expected_linear(op: ChanTypedOp) -> Vec<HostResult> {
    let msg = Type::Cap(ResourceId::Mono);
    let tx = tx_cap(&msg);
    let rx = rx_cap(&msg);
    let mono = ResourceId::Mono;
    match op {
        ChanTypedOp::ChanNewT => vec![
            cap(ResourceId::Sched),
            sum(
                vec![
                    vec![Type::Cap(tx.clone()), Type::Cap(rx.clone())],
                    vec![Type::I64],
                ],
                1,
                vec![i64(38)],
            ),
        ],
        ChanTypedOp::TxDupT => vec![
            cap(tx.clone()),
            sum(vec![vec![Type::Cap(tx.clone())], vec![Type::I64]], 1, vec![i64(38)]),
        ],
        ChanTypedOp::RxDupT => vec![
            cap(rx.clone()),
            sum(vec![vec![Type::Cap(rx.clone())], vec![Type::I64]], 1, vec![i64(38)]),
        ],
        ChanTypedOp::ChanSendT => vec![
            cap(tx.clone()),
            sum(
                vec![vec![], vec![Type::Cap(mono.clone()), Type::I64]],
                1,
                vec![cap(mono.clone()), i64(38)],
            ),
        ],
        ChanTypedOp::ChanRecvT => vec![
            cap(rx.clone()),
            sum(vec![vec![Type::Cap(mono.clone())], vec![Type::I64]], 1, vec![i64(38)]),
        ],
        ChanTypedOp::TxCloseT => vec![sum(
            vec![vec![], vec![Type::Cap(tx.clone()), Type::I64]],
            1,
            vec![cap(tx.clone()), i64(38)],
        )],
        ChanTypedOp::RxCloseT => vec![sum(
            vec![vec![], vec![Type::Cap(rx.clone()), Type::I64]],
            1,
            vec![cap(rx.clone()), i64(38)],
        )],
    }
}

/// A std host with only the required method: every v0.13 op is the trait default (`ENOSYS`).
struct DefaultStdHost;
impl HostEnv for DefaultStdHost {
    fn stdout_write(&mut self, _msg: &str) {}
}

/// An embed host with only the required methods. The v0.13 typed-channel ops need no host
/// method at all: `exec_chan_typed_enosys` hardcodes `ENOSYS`.
struct DefaultEmbedHost;
impl EmbedHost for DefaultEmbedHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
}

/// Compile, run interp, BIRC, and embed for one op, and require all three to equal `expected`.
fn run_typed(op: ChanTypedOp, msg_ty: &Type, expected: Vec<HostResult>) {
    let committed = commit(&single_chan_typed(op, msg_ty));
    let img = compile_to_bytecode(&committed);

    let ins = chan_typed_input_types(op, msg_ty);
    let sargs = std_args(&ins);

    let r_i = exec_with_resolver(
        &committed,
        sargs.clone(),
        &mut DefaultStdHost,
        &EmptyResolver,
        10_000,
    )
    .expect("interp runs");
    let r_b = vm_exec(&img, sargs, &mut DefaultStdHost, &EmptyResolver, 10_000)
        .expect("birc runs");
    assert_eq!(r_i, expected, "{op:?} interp");
    assert_eq!(r_b, expected, "{op:?} birc");

    let xip_bytes = img.to_exec_bytes();
    let xip = XipImage::validate(&xip_bytes, EFFECT_SCHED).unwrap();
    let mut scr: VmScratch<128, 2048> = VmScratch::new();
    let eargs = embed_args(&xip);
    let eo = embed_vm_exec(
        &xip,
        &eargs,
        &mut DefaultEmbedHost,
        &SliceResolver(&[]),
        &mut scr,
        50_000,
    )
    .unwrap();
    let r_e = embed_outputs_to_host(&xip, &eo).unwrap();
    assert_eq!(r_e, expected, "{op:?} embed");
}

#[test]
fn v13_typed_channels_enosys_on_three_engines_every_op_copy() {
    for op in ChanTypedOp::ALL {
        run_typed(op, &Type::I64, expected_copy(op));
    }
}

#[test]
fn v13_typed_channels_enosys_on_three_engines_every_op_linear() {
    for op in ChanTypedOp::ALL {
        run_typed(
            op,
            &Type::Cap(ResourceId::Mono),
            expected_linear(op),
        );
    }
}

#[test]
fn v13_typed_channel_result_type_mismatch_is_rejected() {
    // A typed channel's wire arity is fixed by op and linearity; a hand-built program whose
    // result edge disagrees with the region's declared result type is refused by check_commit
    // before it ever reaches an engine.
    let msg = Type::I64;
    let mut prog = single_chan_typed(ChanTypedOp::ChanSendT, &msg);
    // Copy `chan_send_t` returns `(Tx<T>, Bool, I64)`. Wire result 1 to the `I64` port while
    // declaring it `Bool`: the edge type no longer matches the region result type.
    let body = prog.body;
    let reg = prog.regions.get_mut(&body).unwrap();
    reg.results = chan_typed_output_types(ChanTypedOp::ChanSendT, &msg)[..2].to_vec();
    reg.result_srcs = vec![SrcPort::NodeOut(NodeId(0), 0), SrcPort::NodeOut(NodeId(0), 2)];
    assert!(canonicalize_and_hash(&prog).is_err());
}
