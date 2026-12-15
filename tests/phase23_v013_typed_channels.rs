//! v0.13 typed channels (`ChanTyped`, BIRC op 35) end-to-end: S-expr front end (`(cap (tx_t T))`,
//! `(cap (rx_t T))`, `(typed <op> <T> ...)`), canonical round-trip, bundle IMPORTS / Cloud CBOM,
//! well-formedness checker, copy & linear-Sum fan-in execution across `RecordingHost` and `OsHost`
//! (interp == BIRC), `par` concurrency + `EDEADLK`, the `no_std` embed VM, and `Editor` / `batch`.

use std::collections::BTreeMap;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use binaric::batch::apply_batch_script;
use binaric::bundle::{derive_root_imports, derive_root_imports_from_map, Bundle};
use binaric::bytecode::{compile_to_bytecode, vm_exec, BytecodeImage};
use binaric::cloud::{audit_cloud_function, check_policy, MemoryResolver};
use binaric::edit::{EditOp, EditOutcome, Editor};
use binaric::embed_demo::embed_outputs_to_host;
use binaric::graph_json::{from_bundle, from_editor};
use binaric::hash::{
    canonicalize_and_hash, chan_typed_contract_id, decode_and_verify_canonical, CommittedProgram,
    HASH_FORMAT_VERSION,
};
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult, RecordingHost,
};
use binaric::ir::{
    chan_typed_input_types, chan_typed_output_types, ChanTypedOp, EffectMask, Node, NodeBlueprint,
    NodeId, NodeKind, PrimOp, Program, Region, RegionId, ResourceId, SrcPort, SubgraphHash, Type,
};
use binaric::os_host::OsHost;
use binaric::sexpr::{parse_program, print_program};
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
            sum(
                vec![vec![Type::Cap(tx.clone())], vec![Type::I64]],
                1,
                vec![i64(38)],
            ),
        ],
        ChanTypedOp::RxDupT => vec![
            cap(rx.clone()),
            sum(
                vec![vec![Type::Cap(rx.clone())], vec![Type::I64]],
                1,
                vec![i64(38)],
            ),
        ],
        ChanTypedOp::ChanSendT => vec![cap(tx.clone()), HostResult::Bool(false), i64(38)],
        ChanTypedOp::ChanRecvT => vec![cap(rx.clone()), HostResult::Bool(false), i64(0), i64(38)],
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
        // The v0.14 event sources are covered by phase24_v014_typed_watchers.
        _ => unreachable!("v0.13 test only covers the seven v0.13 ops"),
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
            sum(
                vec![vec![Type::Cap(tx.clone())], vec![Type::I64]],
                1,
                vec![i64(38)],
            ),
        ],
        ChanTypedOp::RxDupT => vec![
            cap(rx.clone()),
            sum(
                vec![vec![Type::Cap(rx.clone())], vec![Type::I64]],
                1,
                vec![i64(38)],
            ),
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
            sum(
                vec![vec![Type::Cap(mono.clone())], vec![Type::I64]],
                1,
                vec![i64(38)],
            ),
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
        // The v0.14 event sources are covered by phase24_v014_typed_watchers.
        _ => unreachable!("v0.13 test only covers the seven v0.13 ops"),
    }
}

/// A std host with only the required method: every v0.13 op is the trait default (`ENOSYS`).
struct DefaultStdHost;
impl HostEnv for DefaultStdHost {
    fn stdout_write(&mut self, _msg: &str) {}
}

/// An embed host with only the required methods. The typed-channel ops need no host method:
/// since v0.14 phase 2b the device VM runs them itself.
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
    let r_b = vm_exec(&img, sargs, &mut DefaultStdHost, &EmptyResolver, 10_000).expect("birc runs");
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
    assert_eq!(r_e, embed_expected(op, &expected), "{op:?} embed");
}

/// What the device VM answers where the std engines answer `ENOSYS` (v0.14 phase 2b: the
/// channels are the VM's own). `chan_new_t` succeeds and mints both ends. Every other op is
/// handed a cap the host supplied, which is not a channel end the VM opened, so it fails
/// `EBADF` (9), through the same arm and with the same caps handed back.
fn embed_expected(op: ChanTypedOp, std: &[HostResult]) -> Vec<HostResult> {
    fn ebadf(r: &HostResult) -> HostResult {
        match r {
            HostResult::I64(38) => HostResult::I64(9),
            HostResult::Sum {
                variants,
                tag,
                fields,
            } => HostResult::Sum {
                variants: variants.clone(),
                tag: *tag,
                fields: fields.iter().map(ebadf).collect(),
            },
            other => other.clone(),
        }
    }
    if op == ChanTypedOp::ChanNewT {
        let HostResult::Sum { variants, .. } = &std[1] else {
            unreachable!()
        };
        let ends = variants[0]
            .iter()
            .map(|t| match t {
                Type::Cap(r) => cap(r.clone()),
                _ => unreachable!(),
            })
            .collect();
        return vec![std[0].clone(), sum(variants.clone(), 0, ends)];
    }
    std.iter().map(ebadf).collect()
}

#[test]
fn v13_typed_channels_std_enosys_device_runs_every_op_copy() {
    for op in ChanTypedOp::ALL {
        run_typed(op, &Type::I64, expected_copy(op));
    }
}

#[test]
fn v13_typed_channels_std_enosys_device_runs_every_op_linear() {
    for op in ChanTypedOp::ALL {
        run_typed(op, &Type::Cap(ResourceId::Mono), expected_linear(op));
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
    reg.result_srcs = vec![
        SrcPort::NodeOut(NodeId(0), 0),
        SrcPort::NodeOut(NodeId(0), 2),
    ];
    assert!(canonicalize_and_hash(&prog).is_err());
}

const EPIPE: i64 = 32;
const EDEADLK: i64 = 35;

fn commit_sexpr(src: &str) -> CommittedProgram {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}\n{src}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("check failed: {e:?}\n{src}"))
}

fn run_both_rec(src: &str, args: Vec<HostArg>) -> (Vec<HostResult>, RecordingHost) {
    let prog = commit_sexpr(src);
    let mut h_i = RecordingHost::default();
    let r_i = exec_with_resolver(&prog, args.clone(), &mut h_i, &EmptyResolver, 100_000)
        .unwrap_or_else(|e| panic!("interp: {e}"));
    let img = BytecodeImage::from_bytes(&compile_to_bytecode(&prog).to_bytes()).unwrap();
    let mut h_b = RecordingHost::default();
    let r_b = vm_exec(&img, args, &mut h_b, &EmptyResolver, 100_000)
        .unwrap_or_else(|e| panic!("birc: {e}"));
    assert_eq!(r_i, r_b, "interp vs BIRC result mismatch on RecordingHost");
    assert_eq!(h_i, h_b, "interp vs BIRC state mismatch on RecordingHost");
    (r_i, h_i)
}

fn run_both_os(src: &str, args: Vec<HostArg>) -> Vec<HostResult> {
    let prog = commit_sexpr(src);
    let run_engine = |use_birc: bool, args: Vec<HostArg>, prog: CommittedProgram| {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut host = OsHost::new();
            let res = if use_birc {
                let img =
                    BytecodeImage::from_bytes(&compile_to_bytecode(&prog).to_bytes()).unwrap();
                vm_exec(&img, args, &mut host, &EmptyResolver, 100_000).unwrap()
            } else {
                exec_with_resolver(&prog, args, &mut host, &EmptyResolver, 100_000).unwrap()
            };
            let _ = tx.send(res);
        });
        rx.recv_timeout(Duration::from_secs(30))
            .expect("OsHost scenario hung or panicked")
    };
    let r_i = run_engine(false, args.clone(), prog.clone());
    let r_b = run_engine(true, args, prog);
    assert_eq!(r_i, r_b, "interp vs BIRC result mismatch on OsHost");
    r_i
}

#[test]
fn v13_sexpr_roundtrip_and_canonical_decode() {
    let cases = [
        // Copy scalar
        r#"(program [sched] ((%s (cap sched)) (%x i64)) -> ((cap sched) (sum ((cap (tx_t i64)) (cap (rx_t i64))) (i64)))
  ((%s1 %ch) (typed chan_new_t i64 %s))
  (results %s1 %ch))"#,
        // Copy sum
        r#"(program [sched] ((%t (cap (tx_t (sum (i64) (str))))) (%a i64)) -> ((cap (tx_t (sum (i64) (str)))) bool i64)
  (%v (inject (sum (i64) (str)) 0 %a))
  ((%t1 %ok %err) (typed chan_send_t (sum (i64) (str)) %t %v))
  (results %t1 %ok %err))"#,
        // Linear cap message
        r#"(program [sched] ((%t (cap (tx_t (cap tx)))) (%m (cap tx))) -> ((cap (tx_t (cap tx))) (sum () ((cap tx) i64)))
  ((%t1 %r) (typed chan_send_t (cap tx) %t %m))
  (results %t1 %r))"#,
        // Linear sum fan-in message
        r#"(program [sched] ((%t (cap (tx_t (sum ((cap tx)) (i64))))) (%m (sum ((cap tx)) (i64)))) -> ((cap (tx_t (sum ((cap tx)) (i64)))) (sum () ((sum ((cap tx)) (i64)) i64)))
  ((%t1 %r) (typed chan_send_t (sum ((cap tx)) (i64)) %t %m))
  (results %t1 %r))"#,
        // Recursive typed channel-over-channel end
        r#"(program [sched] ((%t (cap (tx_t (cap (rx_t i64)))))) -> ((cap (tx_t (cap (rx_t i64)))))
  (results %t))"#,
    ];

    for src in cases {
        let c1 = commit_sexpr(src);
        let printed = print_program(&c1.program);
        let c2 = commit_sexpr(&printed);
        assert_eq!(c1.hash, c2.hash, "S-expr roundtrip hash drift:\n{printed}");

        let decoded = decode_and_verify_canonical(HASH_FORMAT_VERSION, &c1.canonical_bytes)
            .unwrap_or_else(|e| panic!("canonical decode failed: {e}\n{printed}"));
        assert_eq!(decoded.hash, c1.hash, "canonical decode hash drift");
    }
}

#[test]
fn v13_bundle_imports_and_cloud_cbom() {
    let send_i64 = commit_sexpr(
        r#"(program [sched] ((%t (cap (tx_t i64))) (%v i64)) -> ((cap (tx_t i64)) bool i64)
  ((%t1 %ok %err) (typed chan_send_t i64 %t %v))
  (results %t1 %ok %err))"#,
    );
    let send_tx = commit_sexpr(
        r#"(program [sched] ((%t (cap (tx_t (cap tx)))) (%m (cap tx))) -> ((cap (tx_t (cap tx))) (sum () ((cap tx) i64)))
  ((%t1 %r) (typed chan_send_t (cap tx) %t %m))
  (results %t1 %r))"#,
    );

    let cid_i64 = chan_typed_contract_id(ChanTypedOp::ChanSendT, &Type::I64);
    let cid_tx = chan_typed_contract_id(ChanTypedOp::ChanSendT, &Type::Cap(ResourceId::Tx));
    assert_ne!(cid_i64, cid_tx);

    let h_i64 = SubgraphHash(send_i64.hash);
    let h_tx = SubgraphHash(send_tx.hash);
    let objects = BTreeMap::from([(h_i64, send_i64.clone()), (h_tx, send_tx.clone())]);

    let imp_map = derive_root_imports_from_map(h_i64, &objects).unwrap();
    let mem = MemoryResolver::from_root(&send_i64, &EmptyResolver).unwrap();
    let imp_res = derive_root_imports(&send_i64, &mem).unwrap();
    assert_eq!(imp_map, imp_res);
    assert_eq!(imp_res.effects, EffectMask::SCHED);
    assert_eq!(imp_res.contracts, vec![cid_i64.clone()]);

    let bytes = Bundle::serialize(
        &[
            ("send_i64".to_string(), h_i64),
            ("send_tx".to_string(), h_tx),
        ],
        &objects,
        None,
        None,
    )
    .unwrap();
    let bundle = Bundle::from_bytes(&bytes).unwrap();
    let imp_by_name = |name: &str| {
        &bundle
            .imports
            .iter()
            .find(|(n, _)| n == name)
            .unwrap_or_else(|| panic!("missing root import {name}"))
            .1
    };
    assert_eq!(imp_by_name("send_i64").effects, EffectMask::SCHED);
    assert_eq!(imp_by_name("send_i64").contracts, vec![cid_i64]);
    assert_eq!(imp_by_name("send_tx").effects, EffectMask::SCHED);
    assert_eq!(imp_by_name("send_tx").contracts, vec![cid_tx]);

    let cbom = audit_cloud_function(&send_i64, Some("send_i64"), &mem, None).unwrap();
    assert_eq!(cbom.combined_effects, EffectMask::SCHED);
    assert!(cbom.all_bedrock_calls.iter().any(|s| s == "chan_send_t"));
    assert!(check_policy(&cbom, None, EffectMask::SCHED).is_err());
    assert!(check_policy(&cbom, None, EffectMask::NET).is_ok());
}

const COPY_LIFECYCLE_SRC: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) bool i64 bool i64 bool i64 (sum () ((cap (tx_t i64)) i64)) (sum () ((cap (tx_t i64)) i64)) (sum () ((cap (rx_t i64)) i64)) (sum () ((cap (rx_t i64)) i64)))
  ((%s1 %ch) (typed chan_new_t i64 %s))
  ((%ok0 %v0 %ok1 %v1 %ok2 %e2 %tc1 %tcd %rc1 %rcd)
    (match %ch
      (arm 0 (%tx %rx)
        ((%tx1 %dtx) (typed tx_dup_t i64 %tx))
        ((%rx1 %drx) (typed rx_dup_t i64 %rx))
        (%k10 (const i64 10))
        ((%tx2 %_sok0 %_serr0) (typed chan_send_t i64 %tx1 %k10))
        ((%tx2s %dtxs %rx1s %drxs) (seq %tx2 %dtx %rx1 %drx))
        (%tcd0
          (match %dtxs
            (arm 0 (%txd)
              (%k20 (const i64 20))
              ((%txd1 %_sok1 %_serr1) (typed chan_send_t i64 %txd %k20))
              (%c (typed tx_close_t i64 %txd1))
              (results %c))
            (arm 1 (%_ed)
              (%nc (inject (sum () ((cap (tx_t i64)) i64)) 0))
              (results %nc))))
        ((%tx3 %tcd1 %rx2 %drx2) (seq %tx2s %tcd0 %rx1s %drxs))
        (%tc10 (typed tx_close_t i64 %tx3))
        ((%rx3 %_tc1_keep %_tcd_keep) (seq %rx2 %tc10 %tcd1))
        ((%rx4 %a_ok0 %a_v0 %_ae0) (typed chan_recv_t i64 %rx3))
        ((%rx4s %drx3) (seq %rx4 %drx2))
        ((%a_ok1 %a_v1 %rcd0)
          (match %drx3
            (arm 0 (%rxd)
              ((%rxd1 %b_ok %b_v %_be) (typed chan_recv_t i64 %rxd))
              (%rcb (typed rx_close_t i64 %rxd1))
              (results %b_ok %b_v %rcb))
            (arm 1 (%_er)
              (%bf (const bool false))
              (%iz (const i64 0))
              (%nrc (inject (sum () ((cap (rx_t i64)) i64)) 0))
              (results %bf %iz %nrc))))
        ((%rx5 %rcd1) (seq %rx4s %rcd0))
        ((%rx6 %a_ok2 %_av2 %a_e2) (typed chan_recv_t i64 %rx5))
        (%rc10 (typed rx_close_t i64 %rx6))
        (results %a_ok0 %a_v0 %a_ok1 %a_v1 %a_ok2 %a_e2 %_tc1_keep %_tcd_keep %rc10 %rcd1))
      (arm 1 (%err)
        (%bf (const bool false))
        (%iz (const i64 0))
        (%nt1 (inject (sum () ((cap (tx_t i64)) i64)) 0))
        (%nt2 (inject (sum () ((cap (tx_t i64)) i64)) 0))
        (%nr1 (inject (sum () ((cap (rx_t i64)) i64)) 0))
        (%nr2 (inject (sum () ((cap (rx_t i64)) i64)) 0))
        (results %bf %iz %bf %iz %bf %err %nt1 %nt2 %nr1 %nr2))))
  (results %s1 %ok0 %v0 %ok1 %v1 %ok2 %e2 %tc1 %tcd %rc1 %rcd))"#;

#[test]
fn v13_copy_lifecycle_on_both_hosts_interp_and_birc() {
    let check = |r: &[HostResult], who: &str| {
        assert_eq!(r[1], HostResult::Bool(true), "{who}: recv0 ok");
        assert_eq!(r[2], HostResult::I64(10), "{who}: recv0 val");
        assert_eq!(r[3], HostResult::Bool(true), "{who}: recv1 ok");
        assert_eq!(r[4], HostResult::I64(20), "{who}: recv1 val");
        assert_eq!(r[5], HostResult::Bool(false), "{who}: recv2 epipe ok=false");
        assert_eq!(r[6], HostResult::I64(EPIPE), "{who}: recv2 EPIPE");
        for (idx, item) in r[7..=10].iter().enumerate() {
            match item {
                HostResult::Sum { tag: 0, fields, .. } if fields.is_empty() => {}
                other => panic!("{who}: close {} unexpected {other:?}", idx + 7),
            }
        }
    };
    let (r_rec, _) = run_both_rec(COPY_LIFECYCLE_SRC, vec![HostArg::Cap(ResourceId::Sched)]);
    check(&r_rec, "RecordingHost");
    let r_os = run_both_os(COPY_LIFECYCLE_SRC, vec![HostArg::Cap(ResourceId::Sched)]);
    check(&r_os, "OsHost");
}

/// Motivating v0.13 case: fan in a linear `Cap<Tx>` AND an `i64` control signal on ONE channel
/// typed over `(sum ((cap tx)) (i64))`, send "ab" before handing off `Cap<Tx>`, send "cd" on the
/// received `Cap<Tx>`, drain both from the inner `Cap<Rx>`, and verify the control tag.
const LINEAR_FANIN_SRC: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64 bytes bytes (sum () ((cap tx) i64)) (sum () ((cap tx) i64)) (sum () ((cap tx) i64)) (sum () ((cap tx) i64)) (sum () ((cap rx) i64)) (sum () ((cap (tx_t (sum ((cap tx)) (i64)))) i64)) (sum () ((cap (rx_t (sum ((cap tx)) (i64)))) i64)))
  ((%s1 %ich) (bedrock chan_new %s))
  ((%s2 %tch) (typed chan_new_t (sum ((cap tx)) (i64)) %s1))
  ((%stop %m0 %m1 %itc0 %itc1 %itc2 %itc3 %irc %ttc %trc)
    (match %ich
      (arm 0 (%itx %irx)
        ((%o_stop %o_m0 %o_m1 %o_c0 %o_c1 %o_c2 %o_c3 %o_irc %o_ttc %o_trc)
          (match %tch
            (arm 0 (%ttx %trx)
              (%ab (const bytes #x"6162"))
              ((%itx1 %_ab_ok %_ab_err) (bedrock chan_send %itx %ab))
              (%msg0 (inject (sum ((cap tx)) (i64)) 0 %itx1))
              ((%ttx1 %hs0) (typed chan_send_t (sum ((cap tx)) (i64)) %ttx %msg0))
              (%c_send0
                (match %hs0
                  (arm 0 () (%nc (inject (sum () ((cap tx) i64)) 0)) (results %nc))
                  (arm 1 (%ret0 %_se0)
                    (%cf
                      (match %ret0
                        (arm 0 (%leak_tx0)
                          (%xc (bedrock tx_close %leak_tx0))
                          (results %xc))
                        (arm 1 (%_sn0)
                          (%nc (inject (sum () ((cap tx) i64)) 0))
                          (results %nc))))
                    (results %cf))))
              (%k99 (const i64 99))
              (%msg1 (inject (sum ((cap tx)) (i64)) 1 %k99))
              ((%ttx2 %hs1) (typed chan_send_t (sum ((cap tx)) (i64)) %ttx1 %msg1))
              (%c_send1
                (match %hs1
                  (arm 0 () (%nc (inject (sum () ((cap tx) i64)) 0)) (results %nc))
                  (arm 1 (%ret1 %_se1)
                    (%cf
                      (match %ret1
                        (arm 0 (%leak_tx1)
                          (%xc (bedrock tx_close %leak_tx1))
                          (results %xc))
                        (arm 1 (%_sn1)
                          (%nc (inject (sum () ((cap tx) i64)) 0))
                          (results %nc))))
                    (results %cf))))
              ((%ttx_s %trx_s %c_send0_s %c_send1_s) (seq %ttx2 %trx %c_send0 %c_send1))
              ((%trx1 %got0) (typed chan_recv_t (sum ((cap tx)) (i64)) %trx_s))
              (%c_recv0
                (match %got0
                  (arm 0 (%val0)
                    (%c_inner
                      (match %val0
                        (arm 0 (%rec_tx)
                          (%cd (const bytes #x"6364"))
                          ((%rec_tx1 %_cd_ok %_cd_err) (bedrock chan_send %rec_tx %cd))
                          (%xc (bedrock tx_close %rec_tx1))
                          (results %xc))
                        (arm 1 (%_unexpected)
                          (%nc (inject (sum () ((cap tx) i64)) 0))
                          (results %nc))))
                    (results %c_inner))
                  (arm 1 (%_re0)
                    (%nc (inject (sum () ((cap tx) i64)) 0))
                    (results %nc))))
              ((%trx2 %got1) (typed chan_recv_t (sum ((cap tx)) (i64)) %trx1))
              ((%stop_val %c_recv1)
                (match %got1
                  (arm 0 (%val1)
                    ((%sv %cv)
                      (match %val1
                        (arm 0 (%leak_tx2)
                          (%iz (const i64 -1))
                          (%xc (bedrock tx_close %leak_tx2))
                          (results %iz %xc))
                        (arm 1 (%k)
                          (%nc (inject (sum () ((cap tx) i64)) 0))
                          (results %k %nc))))
                    (results %sv %cv))
                  (arm 1 (%re1)
                    (%nc (inject (sum () ((cap tx) i64)) 0))
                    (results %re1 %nc))))
              ((%irx_s %c_recv0_s) (seq %irx %c_recv0))
              ((%irx1 %_ok0 %d0 %_ie0) (bedrock chan_recv %irx_s))
              ((%irx2 %_ok1 %d1 %_ie1) (bedrock chan_recv %irx1))
              (%irc0 (bedrock rx_close %irx2))
              (%ttc0 (typed tx_close_t (sum ((cap tx)) (i64)) %ttx_s))
              (%trc0 (typed rx_close_t (sum ((cap tx)) (i64)) %trx2))
              (results %stop_val %d0 %d1 %c_send0_s %c_send1_s %c_recv0_s %c_recv1 %irc0 %ttc0 %trc0))
            (arm 1 (%te)
              (%cit (bedrock tx_close %itx))
              (%cir (bedrock rx_close %irx))
              (%nb (const bytes #x""))
              (%ntx0 (inject (sum () ((cap tx) i64)) 0))
              (%ntx1 (inject (sum () ((cap tx) i64)) 0))
              (%ntx2 (inject (sum () ((cap tx) i64)) 0))
              (%ntt (inject (sum () ((cap (tx_t (sum ((cap tx)) (i64)))) i64)) 0))
              (%ntr (inject (sum () ((cap (rx_t (sum ((cap tx)) (i64)))) i64)) 0))
              (results %te %nb %nb %cit %ntx0 %ntx1 %ntx2 %cir %ntt %ntr))))
        (results %o_stop %o_m0 %o_m1 %o_c0 %o_c1 %o_c2 %o_c3 %o_irc %o_ttc %o_trc))
      (arm 1 (%ie)
        ((%d0 %d1 %d2 %d3 %d4 %d5 %d6 %d7 %d8 %d9)
          (match %tch
            (arm 0 (%ttx %trx)
              (%ttc (typed tx_close_t (sum ((cap tx)) (i64)) %ttx))
              (%trc (typed rx_close_t (sum ((cap tx)) (i64)) %trx))
              (%nb (const bytes #x""))
              (%ntx0 (inject (sum () ((cap tx) i64)) 0))
              (%ntx1 (inject (sum () ((cap tx) i64)) 0))
              (%ntx2 (inject (sum () ((cap tx) i64)) 0))
              (%ntx3 (inject (sum () ((cap tx) i64)) 0))
              (%nrx (inject (sum () ((cap rx) i64)) 0))
              (results %ie %nb %nb %ntx0 %ntx1 %ntx2 %ntx3 %nrx %ttc %trc))
            (arm 1 (%_te)
              (%nb (const bytes #x""))
              (%ntx0 (inject (sum () ((cap tx) i64)) 0))
              (%ntx1 (inject (sum () ((cap tx) i64)) 0))
              (%ntx2 (inject (sum () ((cap tx) i64)) 0))
              (%ntx3 (inject (sum () ((cap tx) i64)) 0))
              (%nrx (inject (sum () ((cap rx) i64)) 0))
              (%ntt (inject (sum () ((cap (tx_t (sum ((cap tx)) (i64)))) i64)) 0))
              (%ntr (inject (sum () ((cap (rx_t (sum ((cap tx)) (i64)))) i64)) 0))
              (results %ie %nb %nb %ntx0 %ntx1 %ntx2 %ntx3 %nrx %ntt %ntr))))
        (results %d0 %d1 %d2 %d3 %d4 %d5 %d6 %d7 %d8 %d9))))
  (results %s2 %stop %m0 %m1 %itc0 %itc1 %itc2 %itc3 %irc %ttc %trc))"#;

#[test]
fn v13_linear_sum_fanin_transfer_on_both_hosts_interp_and_birc() {
    let check = |r: &[HostResult], who: &str| {
        assert_eq!(r[1], HostResult::I64(99), "{who}: control value");
        assert_eq!(r[2], HostResult::Bytes(b"ab".to_vec()), "{who}: before msg");
        assert_eq!(r[3], HostResult::Bytes(b"cd".to_vec()), "{who}: after msg");
        for (idx, item) in r[4..=10].iter().enumerate() {
            match item {
                HostResult::Sum { tag: 0, fields, .. } if fields.is_empty() => {}
                other => panic!("{who}: close/hand sum {} unexpected {other:?}", idx + 4),
            }
        }
    };
    let (r_rec, _) = run_both_rec(LINEAR_FANIN_SRC, vec![HostArg::Cap(ResourceId::Sched)]);
    check(&r_rec, "RecordingHost");
    let r_os = run_both_os(LINEAR_FANIN_SRC, vec![HostArg::Cap(ResourceId::Sched)]);
    check(&r_os, "OsHost");
}

/// Concurrent `par`: producer branch sends a `Sum[(Cap<Tx>), (I64)]` carrying `Cap<Tx>` and
/// `I64(42)` while consumer branch receives concurrently, uses recovered `Cap<Tx>`, and closes
/// everything cleanly.
const PAR_LINEAR_SUM_SRC: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64 bytes (sum () ((cap tx) i64)) (sum () ((cap tx) i64)) (sum () ((cap tx) i64)) (sum () ((cap tx) i64)) (sum () ((cap rx) i64)) (sum () ((cap (tx_t (sum ((cap tx)) (i64)))) i64)) (sum () ((cap (rx_t (sum ((cap tx)) (i64)))) i64)))
  ((%s1 %ich) (bedrock chan_new %s))
  ((%s2 %tch) (typed chan_new_t (sum ((cap tx)) (i64)) %s1))
  ((%stop %got_b %cs0 %cs1 %cr0 %cr1 %cir %ttc %trc)
    (match %ich
      (arm 0 (%itx %irx)
        ((%o_stop %o_b %o_cs0 %o_cs1 %o_cr0 %o_cr1 %o_irc %o_ttc %o_trc)
          (match %tch
            (arm 0 (%ttx %trx)
              ((%p_cs0 %p_cs1 %p_ttc %p_stop %p_cr0 %p_cr1 %p_trc %p_b %p_irc)
                (par
                  (branch
                    (%msg0 (inject (sum ((cap tx)) (i64)) 0 %itx))
                    ((%ttx1 %hs0) (typed chan_send_t (sum ((cap tx)) (i64)) %ttx %msg0))
                    (%b_cs0
                      (match %hs0
                        (arm 0 () (%nc (inject (sum () ((cap tx) i64)) 0)) (results %nc))
                        (arm 1 (%ret0 %_se0)
                          (%cf
                            (match %ret0
                              (arm 0 (%lk)
                                (%xc (bedrock tx_close %lk))
                                (results %xc))
                              (arm 1 (%_sn)
                                (%nc (inject (sum () ((cap tx) i64)) 0))
                                (results %nc))))
                          (results %cf))))
                    (%k42 (const i64 42))
                    (%msg1 (inject (sum ((cap tx)) (i64)) 1 %k42))
                    ((%ttx2 %hs1) (typed chan_send_t (sum ((cap tx)) (i64)) %ttx1 %msg1))
                    (%b_cs1
                      (match %hs1
                        (arm 0 () (%nc (inject (sum () ((cap tx) i64)) 0)) (results %nc))
                        (arm 1 (%ret1 %_se1)
                          (%cf
                            (match %ret1
                              (arm 0 (%lk1)
                                (%xc (bedrock tx_close %lk1))
                                (results %xc))
                              (arm 1 (%_sn1)
                                (%nc (inject (sum () ((cap tx) i64)) 0))
                                (results %nc))))
                          (results %cf))))
                    (%ttc0 (typed tx_close_t (sum ((cap tx)) (i64)) %ttx2))
                    (results %b_cs0 %b_cs1 %ttc0))
                  (branch
                    ((%trx1 %g0) (typed chan_recv_t (sum ((cap tx)) (i64)) %trx))
                    (%b_cr0
                      (match %g0
                        (arm 0 (%v0)
                          (%ci
                            (match %v0
                              (arm 0 (%rtx)
                                (%yo (const bytes #x"796f"))
                                ((%rtx1 %_ok %_er) (bedrock chan_send %rtx %yo))
                                (%xc (bedrock tx_close %rtx1))
                                (results %xc))
                              (arm 1 (%_u)
                                (%nc (inject (sum () ((cap tx) i64)) 0))
                                (results %nc))))
                          (results %ci))
                        (arm 1 (%_e)
                          (%nc (inject (sum () ((cap tx) i64)) 0))
                          (results %nc))))
                    ((%trx2 %g1) (typed chan_recv_t (sum ((cap tx)) (i64)) %trx1))
                    ((%st %b_cr1)
                      (match %g1
                        (arm 0 (%v1)
                          ((%kv %cv)
                            (match %v1
                              (arm 0 (%lk)
                                (%xc (bedrock tx_close %lk))
                                (%iz (const i64 -1))
                                (results %iz %xc))
                              (arm 1 (%kv)
                                (%nc (inject (sum () ((cap tx) i64)) 0))
                                (results %kv %nc))))
                          (results %kv %cv))
                        (arm 1 (%e)
                          (%nc (inject (sum () ((cap tx) i64)) 0))
                          (results %e %nc))))
                    (%trc0 (typed rx_close_t (sum ((cap tx)) (i64)) %trx2))
                    ((%irx_s %cr0_s) (seq %irx %b_cr0))
                    ((%irx1 %_ok %db %_ie) (bedrock chan_recv %irx_s))
                    (%irc0 (bedrock rx_close %irx1))
                    (results %st %cr0_s %b_cr1 %trc0 %db %irc0))))
              (results %p_stop %p_b %p_cs0 %p_cs1 %p_cr0 %p_cr1 %p_irc %p_ttc %p_trc))
            (arm 1 (%te)
              (%cit (bedrock tx_close %itx))
              (%cir (bedrock rx_close %irx))
              (%nb (const bytes #x""))
              (%ntx0 (inject (sum () ((cap tx) i64)) 0))
              (%ntx1 (inject (sum () ((cap tx) i64)) 0))
              (%ntx2 (inject (sum () ((cap tx) i64)) 0))
              (%ntt (inject (sum () ((cap (tx_t (sum ((cap tx)) (i64)))) i64)) 0))
              (%ntr (inject (sum () ((cap (rx_t (sum ((cap tx)) (i64)))) i64)) 0))
              (results %te %nb %cit %ntx0 %ntx1 %ntx2 %cir %ntt %ntr))))
        (results %o_stop %o_b %o_cs0 %o_cs1 %o_cr0 %o_cr1 %o_irc %o_ttc %o_trc))
      (arm 1 (%ie)
        (%nb (const bytes #x""))
        (%ntx0 (inject (sum () ((cap tx) i64)) 0))
        (%ntx1 (inject (sum () ((cap tx) i64)) 0))
        (%ntx2 (inject (sum () ((cap tx) i64)) 0))
        (%ntx3 (inject (sum () ((cap tx) i64)) 0))
        (%nrx (inject (sum () ((cap rx) i64)) 0))
        ((%o_ttc %o_trc)
          (match %tch
            (arm 0 (%ttx %trx)
              (%ttc (typed tx_close_t (sum ((cap tx)) (i64)) %ttx))
              (%trc (typed rx_close_t (sum ((cap tx)) (i64)) %trx))
              (results %ttc %trc))
            (arm 1 (%_te)
              (%ntt (inject (sum () ((cap (tx_t (sum ((cap tx)) (i64)))) i64)) 0))
              (%ntr (inject (sum () ((cap (rx_t (sum ((cap tx)) (i64)))) i64)) 0))
              (results %ntt %ntr))))
        (results %ie %nb %ntx0 %ntx1 %ntx2 %ntx3 %nrx %o_ttc %o_trc))))
  (results %s2 %stop %got_b %cs0 %cs1 %cr0 %cr1 %cir %ttc %trc))"#;

const DEADLOCK_TYPED_SRC: &str = r#"(program [sched] ((%s (cap sched))) -> ((cap sched) i64 (sum () ((cap tx) i64)) (sum () ((cap (tx_t (sum ((cap tx)) (i64)))) i64)) (sum () ((cap (rx_t (sum ((cap tx)) (i64)))) i64)))
  ((%s1 %ch) (typed chan_new_t (sum ((cap tx)) (i64)) %s))
  ((%err %itx_c %ttc %trc)
    (match %ch
      (arm 0 (%tx %rx)
        ((%rx1 %got) (typed chan_recv_t (sum ((cap tx)) (i64)) %rx))
        ((%e %c_m)
          (match %got
            (arm 0 (%m)
              (%xc
                (match %m
                  (arm 0 (%ltx) (%c (bedrock tx_close %ltx)) (results %c))
                  (arm 1 (%_v) (%nc (inject (sum () ((cap tx) i64)) 0)) (results %nc))))
              (%iz (const i64 0))
              (results %iz %xc))
            (arm 1 (%code)
              (%nc (inject (sum () ((cap tx) i64)) 0))
              (results %code %nc))))
        (%ttc0 (typed tx_close_t (sum ((cap tx)) (i64)) %tx))
        (%trc0 (typed rx_close_t (sum ((cap tx)) (i64)) %rx1))
        (results %e %c_m %ttc0 %trc0))
      (arm 1 (%ce)
        (%nc (inject (sum () ((cap tx) i64)) 0))
        (%ntt (inject (sum () ((cap (tx_t (sum ((cap tx)) (i64)))) i64)) 0))
        (%ntr (inject (sum () ((cap (rx_t (sum ((cap tx)) (i64)))) i64)) 0))
        (results %ce %nc %ntt %ntr))))
  (results %s1 %err %itx_c %ttc %trc))"#;

#[test]
fn v13_concurrent_par_linear_sum_and_deadlock_on_os_host() {
    let r_os = run_both_os(PAR_LINEAR_SUM_SRC, vec![HostArg::Cap(ResourceId::Sched)]);
    assert_eq!(r_os[1], HostResult::I64(42));
    assert_eq!(r_os[2], HostResult::Bytes(b"yo".to_vec()));
    for (idx, item) in r_os[3..=9].iter().enumerate() {
        match item {
            HostResult::Sum { tag: 0, fields, .. } if fields.is_empty() => {}
            other => panic!("par os close {}: {other:?}", idx + 3),
        }
    }

    let (r_rec, _) = run_both_rec(PAR_LINEAR_SUM_SRC, vec![HostArg::Cap(ResourceId::Sched)]);
    assert_eq!(r_rec[1], HostResult::I64(42));
    assert_eq!(r_rec[2], HostResult::Bytes(b"yo".to_vec()));

    let r_dl = run_both_os(DEADLOCK_TYPED_SRC, vec![HostArg::Cap(ResourceId::Sched)]);
    assert_eq!(r_dl[1], HostResult::I64(EDEADLK));
    match (&r_dl[2], &r_dl[3], &r_dl[4]) {
        (
            HostResult::Sum { tag: 0, .. },
            HostResult::Sum { tag: 0, .. },
            HostResult::Sum { tag: 0, .. },
        ) => {}
        other => panic!("deadlock close unexpected: {other:?}"),
    }
}

#[test]
fn v13_check_type_well_formed_rejects_bad_typed_channels() {
    // 1. TxT wrapping empty Sum[]
    let mut p1 = single_chan_typed(ChanTypedOp::ChanNewT, &Type::I64);
    p1.regions.get_mut(&p1.body).unwrap().args =
        vec![Type::Cap(ResourceId::TxT(Box::new(Type::Sum(vec![]))))];
    assert!(canonicalize_and_hash(&p1).is_err());

    // 2. TxT wrapping Sum[Buf] (Buf inside sum)
    let bad_sum = Type::Sum(vec![vec![Type::Buf]]);
    assert!(canonicalize_and_hash(&single_chan_typed(ChanTypedOp::ChanNewT, &bad_sum)).is_err());

    // 3. TxT wrapping Buf directly, or ChanNewT with msg_ty = Buf
    let mut p3 = Program {
        declared_effects: EffectMask::SCHED,
        body: RegionId(0),
        regions: BTreeMap::from([(
            RegionId(0),
            Region {
                id: RegionId(0),
                parent: None,
                args: vec![Type::Cap(ResourceId::TxT(Box::new(Type::Buf)))],
                results: vec![Type::Cap(ResourceId::TxT(Box::new(Type::Buf)))],
                nodes: Vec::new(),
                result_srcs: vec![SrcPort::RegionArg(RegionId(0), 0)],
            },
        )]),
        nodes: BTreeMap::new(),
        next_region_id: 1,
        next_node_id: 0,
    };
    assert!(canonicalize_and_hash(&p3).is_err());
    p3.regions.get_mut(&RegionId(0)).unwrap().args =
        vec![Type::Cap(ResourceId::RxT(Box::new(Type::Buf)))];
    p3.regions.get_mut(&RegionId(0)).unwrap().results =
        vec![Type::Cap(ResourceId::RxT(Box::new(Type::Buf)))];
    assert!(canonicalize_and_hash(&p3).is_err());
    assert!(canonicalize_and_hash(&single_chan_typed(ChanTypedOp::ChanNewT, &Type::Buf)).is_err());
}

#[test]
fn v13_editor_seq_legal_ops_linear_types_and_batch() {
    // 1. Editor::legal_ops includes PrimOp::ALL (specifically BufNew).
    let ed = Editor::new(EffectMask::PURE, vec![], vec![Type::Buf]);
    let hole = ed.open_holes()[0].0;
    let legal = ed.legal_ops(hole);
    assert!(
        legal
            .iter()
            .any(|t| t.blueprint == NodeBlueprint::PrimOp(PrimOp::BufNew)),
        "expected BufNew in Editor::legal_ops for Type::Buf hole"
    );

    // 2. Editor splices NodeBlueprint::Seq cleanly.
    let mut seq_ed = Editor::new(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
    let seq_hole = seq_ed.open_holes()[0].0;
    let outcome = seq_ed
        .apply(EditOp::SpliceHole {
            hole: seq_hole,
            blueprint: NodeBlueprint::Seq {
                types: vec![Type::I64],
            },
            out_port: 0,
        })
        .unwrap();
    let EditOutcome::Edited { .. } = outcome else {
        panic!("expected Edited");
    };
    let seq_in_dst = seq_ed.open_holes()[0].2;
    seq_ed
        .apply(EditOp::Wire {
            src: SrcPort::RegionArg(seq_ed.program().body, 0),
            dst: seq_in_dst,
        })
        .unwrap();
    let EditOutcome::Committed(seq_prog) = seq_ed.apply(EditOp::Commit).unwrap() else {
        panic!("expected Commit");
    };
    let r = exec_with_resolver(
        &seq_prog,
        vec![HostArg::I64(77)],
        &mut RecordingHost::default(),
        &EmptyResolver,
        10_000,
    )
    .unwrap();
    assert_eq!(r, vec![HostResult::I64(77)]);

    // 3. Batch DSL supports seq, typed, buf_new, and (cap (tx_t i64)).
    let mut batch_ed = Editor::new(
        EffectMask::SCHED,
        vec![Type::Cap(ResourceId::TxT(Box::new(Type::I64))), Type::I64],
        vec![Type::Cap(ResourceId::TxT(Box::new(Type::I64)))],
    );
    let report = apply_batch_script(
        &mut batch_ed,
        r#"
            add r0 const i64 1 -> $k1
            add r0 prim add -> $sum
            wire r0.a1 $sum.in0
            wire $k1.out0 $sum.in1
            add r0 seq ((cap (tx_t i64)) i64) -> $s
            wire r0.a0 $s.in0
            wire $sum.out0 $s.in1
            splice-hole r0.res0 typed chan_send_t i64 out 0 -> $send
            wire $s.out0 $send.in0
            wire $s.out1 $send.in1
            commit
        "#,
    )
    .expect("batch with seq + typed + (cap (tx_t i64))");
    assert!(report.committed.is_some());

    let mut buf_ed = Editor::new(EffectMask::PURE, vec![], vec![Type::Bytes]);
    let buf_report = apply_batch_script(
        &mut buf_ed,
        r#"
            splice-hole r0.res0 prim buf_freeze -> $fr
            splice-hole $fr.in0 seq (buf) out 0 -> $bseq
            splice-hole $bseq.in0 prim buf_new out 1 -> $b
            splice-hole $b.in0 const i64 4
            splice-hole $b.in1 const i64 65
            commit
        "#,
    )
    .expect("batch with seq (buf) + buf_new + buf_freeze");
    assert!(buf_report.committed.is_some());

    // 4. open_linear_types detects unused Buf and unused linear Sum outputs; graph_json surfaces them.
    let mut lin_ed = Editor::new(
        EffectMask::PURE,
        vec![
            Type::Buf,
            Type::Sum(vec![vec![Type::Cap(ResourceId::Stdout)], vec![Type::I64]]),
        ],
        vec![],
    );
    let _ = &mut lin_ed;
    let open = lin_ed.open_linear_types();
    assert_eq!(open.len(), 2);
    assert_eq!(open[0].1, Type::Buf);
    let doc = from_editor(&lin_ed);
    assert_eq!(doc.open_linear_obligations.len(), 2);
    assert_eq!(doc.open_linear_obligations[0].resource, "buf");
    assert_eq!(
        doc.open_linear_obligations[1].resource,
        "(sum ((cap stdout)) (i64))"
    );
}

/// The graph JSON `contract_id` on a typed-channel bedrock node is the same string that the
/// bundle derives into `roots[].imports.contracts` for that node.
#[test]
fn graph_json_typed_chan_contract_id_matches_root_imports() {
    let prog = single_chan_typed(ChanTypedOp::ChanSendT, &Type::I64);
    let committed = commit(&prog);
    let h = SubgraphHash(committed.hash);
    let objects = BTreeMap::from([(h, committed)]);
    let bytes = Bundle::serialize(&[("send_i64".to_string(), h)], &objects, None, None).unwrap();
    let bundle = Bundle::from_bytes(&bytes).unwrap();

    let doc = from_bundle(&bundle);
    let meta = doc.bundle.as_ref().expect("bundle meta");
    let imports = &meta.roots[0].imports.contracts;

    let node = doc
        .subgraphs
        .iter()
        .flat_map(|sg| sg.regions.iter())
        .flat_map(|r| r.nodes.iter())
        .find(|n| n.bedrock.as_deref() == Some("chan_send_t"))
        .expect("chan_send_t node");
    let cid = node.contract_id.as_deref().expect("contract_id emitted");
    assert!(cid.starts_with("binaric.chan.send_t/1#"), "{cid}");
    assert_eq!(cid.len(), "binaric.chan.send_t/1#".len() + 64);
    assert_eq!(
        cid,
        chan_typed_contract_id(ChanTypedOp::ChanSendT, &Type::I64)
    );
    assert!(imports.iter().any(|c| c == cid), "{cid} not in {imports:?}");
}
