//! v0.14 phase 3a: device events are typed senders the host owns. `chan_send_after_t`,
//! `gpio_watch_t`, `touch_watch_t` and `stdin_watch_t` are `ChanTypedOp` variants that carry a
//! static arm `k` (and a pin or panel `n`). Covered here: the surface round trip and the
//! checker's arm rules, byte-stability of every pre-existing encoding, the spec's event loop on
//! `RecordingHost` under interp and BIRC, the host contracts (`EINVAL`, `EPIPE`, deadlock and
//! end of stream), `OsHost`'s timer and stdin reader, and the `no_std` VM's `ENOSYS`.

use std::collections::{BTreeMap, VecDeque};
use std::io::Read;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use binaric::bytecode::{compile_to_bytecode, vm_exec, BytecodeImage};
use binaric::embed_demo::embed_outputs_to_host;
use binaric::hash::{
    canonicalize_and_hash, chan_typed_contract_id, decode_and_verify_canonical, CommittedProgram,
    HASH_FORMAT_VERSION,
};
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult, RecordingHost, Value,
};
use binaric::ir::{
    chan_typed_input_types, chan_typed_output_types, ChanTypedOp, EffectMask, Node, NodeKind,
    Program, Region, RegionId, ResourceId, SrcPort, Type,
};
use binaric::os_host::OsHost;
use binaric::sexpr::{parse_program, print_program};
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EmbedHostArg, SliceResolver, ValType,
    VmScratch, XipImage, EFFECT_CLOCK, EFFECT_HW, EFFECT_IO, EFFECT_SCHED,
};

const EBADF: i64 = 9;
const EINVAL: i64 = 22;
const EPIPE: i64 = 32;
const EDEADLK: i64 = 35;
const ENOSYS: i64 = 38;
const EBUSY: i64 = 16;

/// `T` of the spec's event loop: a button edge, a touch, or a timeout.
const T: &str = "(sum (bool i64) (i64 i64 i64) ())";

fn t_ty() -> Type {
    Type::Sum(vec![
        vec![Type::Bool, Type::I64],
        vec![Type::I64, Type::I64, Type::I64],
        vec![],
    ])
}

fn commit_sexpr(src: &str) -> CommittedProgram {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}\n{src}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("check failed: {e:?}\n{src}"))
}

// ---- 1. surface, checker ---------------------------------------------------------------

/// One program per source: the source cap and the `Tx<T>` go in, the kept cap and the hand
/// sum come out. `k` and `n` appear in the op's spelling.
fn source_programs() -> Vec<(&'static str, String)> {
    let hand = format!("(sum () ((cap (tx_t {T})) i64))");
    vec![
        (
            "chan_send_after_t",
            format!(
                "(program [sched clock] ((%m (cap mono)) (%ms i64) (%tx (cap (tx_t {T})))) -> ((cap mono) {hand})\n  ((%m1 %r) (typed chan_send_after_t {T} 2 %m %ms %tx))\n  (results %m1 %r))"
            ),
        ),
        (
            "gpio_watch_t",
            format!(
                "(program [sched hw] ((%p (cap pin:4)) (%e i64) (%tx (cap (tx_t {T})))) -> ((cap pin:4) {hand})\n  ((%p1 %r) (typed gpio_watch_t {T} 0 4 %p %e %tx))\n  (results %p1 %r))"
            ),
        ),
        (
            "touch_watch_t",
            format!(
                "(program [sched hw] ((%t (cap touch:1)) (%tx (cap (tx_t {T})))) -> ((cap touch:1) {hand})\n  ((%t1 %r) (typed touch_watch_t {T} 1 1 %t %tx))\n  (results %t1 %r))"
            ),
        ),
        (
            "stdin_watch_t",
            "(program [sched io] ((%s (cap stdin)) (%tx (cap (tx_t (sum (bytes) ()))))) -> ((cap stdin) (sum () ((cap (tx_t (sum (bytes) ()))) i64)))\n  ((%s1 %r) (typed stdin_watch_t (sum (bytes) ()) 0 %s %tx))\n  (results %s1 %r))".to_string(),
        ),
    ]
}

/// `pending_timers` once the timer thread is done with a timer that just fired: it closes the `Tx`,
/// which wakes the receiver, a moment before it stops counting the timer.
fn settled_timers(h: &OsHost) -> usize {
    let deadline = Instant::now() + Duration::from_secs(2);
    while h.pending_timers() != 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    h.pending_timers()
}

#[test]
fn v14_sources_parse_print_check_round_trip() {
    for (name, src) in source_programs() {
        let c1 = commit_sexpr(&src);
        let printed = print_program(&c1.program);
        assert!(printed.contains(name), "{name} not printed:\n{printed}");
        let c2 = commit_sexpr(&printed);
        assert_eq!(
            c1.hash, c2.hash,
            "{name}: print/parse hash drift:\n{printed}"
        );
        assert_eq!(
            print_program(&c2.program),
            printed,
            "{name}: printing is stable"
        );
        let decoded = decode_and_verify_canonical(HASH_FORMAT_VERSION, &c1.canonical_bytes)
            .unwrap_or_else(|e| panic!("{name}: canonical decode failed: {e}"));
        assert_eq!(decoded.hash, c1.hash, "{name}: canonical decode drifts");
        let NodeKind::ChanTyped { op, .. } = &decoded
            .program
            .nodes
            .values()
            .find(|n| matches!(n.kind, NodeKind::ChanTyped { .. }))
            .unwrap()
            .kind
        else {
            unreachable!()
        };
        assert_eq!(op.name(), name);
        // The BIRC image round-trips k and n too.
        let img = compile_to_bytecode(&c1);
        let back = BytecodeImage::from_bytes(&img.to_bytes()).unwrap();
        assert_eq!(back, img, "{name}: BIRC round trip");
    }
}

#[test]
fn v14_arm_and_instance_are_part_of_the_hash_and_the_contract_id() {
    // Arms 0 and 1 carry the same payload, so only `k` (and `n`) tell the programs apart.
    let two_arms = "(sum (bool i64) (bool i64) ())";
    let hand = format!("(sum () ((cap (tx_t {two_arms})) i64))");
    let mk = |k: u16, n: u16| {
        format!(
            "(program [sched hw] ((%p (cap pin:{n})) (%e i64) (%tx (cap (tx_t {two_arms})))) -> ((cap pin:{n}) {hand})\n  ((%p1 %r) (typed gpio_watch_t {two_arms} {k} {n} %p %e %tx))\n  (results %p1 %r))"
        )
    };
    let h00 = commit_sexpr(&mk(0, 4)).hash;
    let h10 = commit_sexpr(&mk(1, 4)).hash;
    let h05 = commit_sexpr(&mk(0, 5)).hash;
    assert_ne!(h00, h10, "arm k is in the hash");
    assert_ne!(h00, h05, "pin n is in the hash");

    let ty = Type::Sum(vec![
        vec![Type::Bool, Type::I64],
        vec![Type::Bool, Type::I64],
    ]);
    let id = |k, n| chan_typed_contract_id(ChanTypedOp::GpioWatchT { arm: k, pin: n }, &ty);
    assert_ne!(id(0, 4), id(1, 4));
    assert_ne!(id(0, 4), id(0, 5));
    assert_eq!(id(0, 4), id(0, 4));
    assert!(id(0, 4).starts_with("binaric.hw.gpio_watch_t/1#"));
    let tick = Type::Sum(vec![vec![], vec![]]);
    assert_ne!(
        chan_typed_contract_id(ChanTypedOp::ChanSendAfterT { arm: 0 }, &tick),
        chan_typed_contract_id(ChanTypedOp::ChanSendAfterT { arm: 1 }, &tick)
    );
}

/// A one-node program over `op`, wired arg -> node -> result.
fn single_op(op: ChanTypedOp, msg_ty: &Type, effects: EffectMask) -> Program {
    let inputs = chan_typed_input_types(op, msg_ty);
    let outputs = chan_typed_output_types(op, msg_ty);
    let body = RegionId(0);
    let nid = binaric::ir::NodeId(0);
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
    let mut regions = BTreeMap::new();
    regions.insert(
        body,
        Region {
            id: body,
            parent: None,
            args: inputs,
            results: outputs.clone(),
            nodes: vec![nid],
            result_srcs: (0..outputs.len())
                .map(|i| SrcPort::NodeOut(nid, i as u16))
                .collect(),
        },
    );
    Program {
        declared_effects: effects,
        body,
        regions,
        nodes: BTreeMap::from([(nid, node)]),
        next_region_id: 1,
        next_node_id: 1,
    }
}

fn rejected(p: &Program) -> String {
    match canonicalize_and_hash(p) {
        Ok(_) => panic!("expected a check error"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn v14_checker_accepts_exact_arms_and_rejects_the_rest() {
    let sources = [
        ChanTypedOp::ChanSendAfterT { arm: 2 },
        ChanTypedOp::GpioWatchT { arm: 0, pin: 4 },
        ChanTypedOp::TouchWatchT { arm: 1, panel: 0 },
    ];
    for op in sources {
        canonicalize_and_hash(&single_op(op, &t_ty(), op.effect()))
            .unwrap_or_else(|e| panic!("{op:?} should check: {e}"));
    }
    let stdin_ty = Type::Sum(vec![vec![], vec![Type::Bytes]]);
    let stdin = ChanTypedOp::StdinWatchT { arm: 1 };
    canonicalize_and_hash(&single_op(stdin, &stdin_ty, stdin.effect())).unwrap();

    // Effects follow the table.
    assert_eq!(
        sources[0].effect(),
        EffectMask::SCHED.union(EffectMask::CLOCK)
    );
    assert_eq!(sources[1].effect(), EffectMask::SCHED.union(EffectMask::HW));
    assert_eq!(sources[2].effect(), EffectMask::SCHED.union(EffectMask::HW));
    assert_eq!(stdin.effect(), EffectMask::SCHED.union(EffectMask::IO));
    // An undeclared effect is refused.
    let under = single_op(sources[1], &t_ty(), EffectMask::SCHED);
    assert!(canonicalize_and_hash(&under).is_err());

    // Wrong arm payload: arm 1 of `T` is a touch, not a tick.
    let wrong = ChanTypedOp::ChanSendAfterT { arm: 1 };
    let e = rejected(&single_op(wrong, &t_ty(), wrong.effect()));
    assert!(
        e.contains("chan_send_after_t") && e.contains("arm 1"),
        "{e}"
    );
    let wrong = ChanTypedOp::GpioWatchT { arm: 1, pin: 4 };
    assert!(rejected(&single_op(wrong, &t_ty(), wrong.effect())).contains("gpio_watch_t"));
    let wrong = ChanTypedOp::TouchWatchT { arm: 0, panel: 0 };
    assert!(rejected(&single_op(wrong, &t_ty(), wrong.effect())).contains("touch_watch_t"));
    let wrong = ChanTypedOp::StdinWatchT { arm: 0 };
    assert!(rejected(&single_op(wrong, &stdin_ty, wrong.effect())).contains("stdin_watch_t"));

    // k out of range.
    let oob = ChanTypedOp::ChanSendAfterT { arm: 3 };
    assert!(rejected(&single_op(oob, &t_ty(), oob.effect())).contains("out of range"));

    // Not a sum.
    let flat = ChanTypedOp::ChanSendAfterT { arm: 0 };
    let e = rejected(&single_op(flat, &Type::I64, flat.effect()));
    assert!(e.contains("Sum"), "{e}");

    // Wrong kept cap: pin 5 where the op watches pin 4.
    let op = ChanTypedOp::GpioWatchT { arm: 0, pin: 4 };
    let mut p = single_op(op, &t_ty(), op.effect());
    p.regions.get_mut(&p.body).unwrap().args[0] = Type::Cap(ResourceId::Pin(5));
    assert!(rejected(&p).contains("type mismatch"));

    // Wrong Tx type: `Tx<i64>` where the op sends over `T`.
    let mut p = single_op(op, &t_ty(), op.effect());
    p.regions.get_mut(&p.body).unwrap().args[2] = Type::Cap(ResourceId::TxT(Box::new(Type::I64)));
    assert!(rejected(&p).contains("type mismatch"));
}

// ---- 2. additive encodings ---------------------------------------------------------------

/// Hash and image pins computed from HEAD before phase 3a: nothing that existed may move.
#[test]
fn v14_existing_typed_channel_encodings_are_byte_identical() {
    let progs = [
        (
            r#"(program [sched] ((%t (cap (tx_t (sum (i64) (str))))) (%a i64)) -> ((cap (tx_t (sum (i64) (str)))) bool i64)
  (%v (inject (sum (i64) (str)) 0 %a))
  ((%t1 %ok %err) (typed chan_send_t (sum (i64) (str)) %t %v))
  (results %t1 %ok %err))"#,
            "38dbbb9b57c5c7117887b906c957657fb9998ef62d710996a0b97d2fe88650ae",
            "827d3998030df104aec958dd7750796d4f219cb4ecf234fbccf42786813c07cc",
            "0217fab93b7719ba6d52ee6daa0dcbf824607f6ec16265ff45458153ef90f946",
        ),
        (
            r#"(program [sched] ((%s (cap sched))) -> ((cap sched) (sum ((cap (tx_t i64)) (cap (rx_t i64))) (i64)))
  ((%s1 %ch) (typed chan_new_t i64 %s))
  (results %s1 %ch))"#,
            "3e9a667eaf62df7071d6a6ea3a2dee40b9d204ba471e1b7263f0ff78ff6348df",
            "bc847b2a21f82c8e6f8ce003c21b0d60c82fd244d2e055cbc6ad737b945c1fcd",
            "b248a87371532050a6612dccf3714ad5d6a6c36ab53fcfcde4c73fe2ae64bd76",
        ),
    ];
    for (src, hash, img, exec) in progs {
        let c = commit_sexpr(src);
        assert_eq!(c.hash_hex(), hash, "canonical hash moved");
        let image = compile_to_bytecode(&c);
        assert_eq!(
            blake3::hash(&image.to_bytes()).to_hex().as_str(),
            img,
            "BIRC image moved"
        );
        assert_eq!(
            blake3::hash(&image.to_exec_bytes()).to_hex().as_str(),
            exec,
            "BIRC exec image moved"
        );
    }
    assert_eq!(HASH_FORMAT_VERSION, 3, "no format bump");
}

// ---- 3. the spec's event loop on RecordingHost -----------------------------------------------

fn txc() -> String {
    format!("(sum () ((cap (tx_t {T})) i64))")
}

fn rxc() -> String {
    format!("(sum () ((cap (rx_t {T})) i64))")
}

/// The arm body of a failed setup step: close every live end (each close sum goes to a result
/// slot), keep every cap, report `err`. Names are given without `%`; `tag` keeps the new
/// names unique.
fn bail(tag: &str, caps: [&str; 4], txs: &[&str], rx: Option<&str>, err: &str) -> String {
    let mut out = String::new();
    let mut slots = Vec::new();
    for (i, tx) in txs.iter().enumerate() {
        out += &format!("(%{tag}c{i} (typed tx_close_t {T} %{tx}))\n");
        slots.push(format!("%{tag}c{i}"));
    }
    while slots.len() < 3 {
        let i = slots.len();
        out += &format!("(%{tag}e{i} (inject {} 0))\n", txc());
        slots.push(format!("%{tag}e{i}"));
    }
    match rx {
        Some(rx) => out += &format!("(%{tag}rc (typed rx_close_t {T} %{rx}))\n"),
        None => out += &format!("(%{tag}rc (inject {} 0))\n", rxc()),
    }
    out += &format!("(%{tag}z (const i64 0))\n");
    format!(
        "{out}(results %{} %{} %{} %{} %{tag}z %{tag}z %{tag}z %{err} {} %{tag}rc)",
        caps[0],
        caps[1],
        caps[2],
        caps[3],
        slots.join(" ")
    )
}

/// `match %scrut` with a success and a failure arm, bound to the program's 12 results.
fn step(
    id: &str,
    scrut: &str,
    ok_vars: &str,
    ok_body: &str,
    fail_vars: &str,
    fail_body: &str,
) -> String {
    let outs: Vec<String> = (0..12).map(|i| format!("%{id}_o{i}")).collect();
    let outs = outs.join(" ");
    format!(
        "(({outs}) (match %{scrut}\n (arm 0 ({ok_vars}) {ok_body})\n (arm 1 ({fail_vars}) {fail_body})))\n(results {outs})"
    )
}

/// The loop of the spec: one typed channel; `tx_dup_t` copies go to `gpio_watch_t` (arm 0),
/// `touch_watch_t` (arm 1) and `chan_send_after_t` (arm 2); a `theta` receives and matches until
/// the timeout arm, counting events by arm. Results: the four caps, the gpio, touch and
/// timeout counts, an error code, three close sums for any end the setup still held, and the
/// receiver's close sum.
fn event_loop_src() -> String {
    let results_ty = format!(
        "((cap sched) (cap pin:4) (cap touch:0) (cap mono) i64 i64 i64 i64 {tx} {tx} {tx} {rx})",
        tx = txc(),
        rx = rxc()
    );
    let finish = format!(
        r#"(%zero (const i64 0))
((%rxf %gf %tf %of)
  (theta ((%l_rx (cap (rx_t {T})) %rx) (%l_g i64 %zero) (%l_t i64 %zero) (%l_o i64 %zero))
    ((%rx1 %ok %msg %err) (typed chan_recv_t {T} %l_rx))
    ((%dg %dt %do)
      (match %msg
        (arm 0 (%lv %ts) (%one (const i64 1)) (%z (const i64 0)) (results %one %z %z))
        (arm 1 (%cnt %x %y) (%one (const i64 1)) (%z (const i64 0)) (results %z %one %z))
        (arm 2 () (%one (const i64 1)) (%z (const i64 0)) (results %z %z %one))))
    ((%gg %tt %oo)
      (if %ok
        (then (results %dg %dt %do))
        (else (%z2 (const i64 0)) (results %z2 %z2 %z2))))
    (%g2 (prim add %l_g %gg))
    (%t2 (prim add %l_t %tt))
    (%o2 (prim add %l_o %oo))
    (%z3 (const i64 0))
    (%no_timeout (prim eq %oo %z3))
    (%cont (prim and %ok %no_timeout))
    (results %cont %rx1 %g2 %t2 %o2)))
(%rcl (typed rx_close_t {T} %rxf))
(%e0 (inject {txc} 0))
(%e1 (inject {txc} 0))
(%e2 (inject {txc} 0))
(%ez (const i64 0))
(results %s1 %pin1 %touch1 %mono1 %gf %tf %of %ez %e0 %e1 %e2 %rcl)"#,
        txc = txc()
    );
    let timer = step(
        "h3",
        "h3",
        "",
        &finish,
        "%tx0c %er5",
        &bail(
            "f5",
            ["s1", "pin1", "touch1", "mono1"],
            &["tx0c"],
            Some("rx"),
            "er5",
        ),
    );
    let timer = format!("((%mono1 %h3) (typed chan_send_after_t {T} 2 %mono %ms %tx0b))\n{timer}");
    let touch = step(
        "h2",
        "h2",
        "",
        &timer,
        "%txB2 %er4",
        &bail(
            "f4",
            ["s1", "pin1", "touch1", "mono"],
            &["tx0b", "txB2"],
            Some("rx"),
            "er4",
        ),
    );
    let touch = format!("((%touch1 %h2) (typed touch_watch_t {T} 1 0 %touch %txB))\n{touch}");
    let gpio = step(
        "h1",
        "h1",
        "",
        &touch,
        "%txA2 %er3",
        &bail(
            "f3",
            ["s1", "pin1", "touch", "mono"],
            &["tx0b", "txA2", "txB"],
            Some("rx"),
            "er3",
        ),
    );
    let gpio = format!("((%pin1 %h1) (typed gpio_watch_t {T} 0 4 %pin %edge %txA))\n{gpio}");
    let dup2 = step(
        "d2",
        "d2",
        "%txB",
        &gpio,
        "%er2",
        &bail(
            "f2",
            ["s1", "pin", "touch", "mono"],
            &["tx0b", "txA"],
            Some("rx"),
            "er2",
        ),
    );
    let dup2 = format!("((%tx0b %d2) (typed tx_dup_t {T} %tx0a))\n{dup2}");
    let dup1 = step(
        "d1",
        "d1",
        "%txA",
        &dup2,
        "%er1",
        &bail(
            "f1",
            ["s1", "pin", "touch", "mono"],
            &["tx0a"],
            Some("rx"),
            "er1",
        ),
    );
    let dup1 = format!("((%tx0a %d1) (typed tx_dup_t {T} %tx0))\n{dup1}");
    let new = step(
        "n",
        "ch",
        "%tx0 %rx",
        &dup1,
        "%er0",
        &bail("f0", ["s1", "pin", "touch", "mono"], &[], None, "er0"),
    );
    format!(
        "(program [sched hw clock] ((%s (cap sched)) (%pin (cap pin:4)) (%touch (cap touch:0)) (%mono (cap mono)) (%edge i64) (%ms i64)) -> {results_ty}\n  ((%s1 %ch) (typed chan_new_t {T} %s))\n  {new})"
    )
}

fn loop_args(edge: i64, ms: i64) -> Vec<HostArg> {
    vec![
        HostArg::Cap(ResourceId::Sched),
        HostArg::Cap(ResourceId::Pin(4)),
        HostArg::Cap(ResourceId::Touch(0)),
        HostArg::Cap(ResourceId::Mono),
        HostArg::I64(edge),
        HostArg::I64(ms),
    ]
}

/// Runs `src` under interp and BIRC on clones of `host`; both must agree on results and on the
/// host's final state.
fn run_both(
    src: &str,
    args: Vec<HostArg>,
    host: &RecordingHost,
) -> (Vec<HostResult>, RecordingHost) {
    let prog = commit_sexpr(src);
    let mut h_i = host.clone();
    let r_i = exec_with_resolver(&prog, args.clone(), &mut h_i, &EmptyResolver, 1_000_000)
        .unwrap_or_else(|e| panic!("interp: {e}"));
    let img = BytecodeImage::from_bytes(&compile_to_bytecode(&prog).to_bytes()).unwrap();
    let mut h_b = host.clone();
    let r_b = vm_exec(&img, args, &mut h_b, &EmptyResolver, 1_000_000)
        .unwrap_or_else(|e| panic!("birc: {e}"));
    assert_eq!(r_i, r_b, "interp vs BIRC result mismatch");
    assert_eq!(h_i, h_b, "interp vs BIRC host state mismatch");
    (r_i, h_i)
}

fn counts(r: &[HostResult]) -> (i64, i64, i64, i64) {
    let n = |i: usize| match r[i] {
        HostResult::I64(v) => v,
        ref o => panic!("result {i} is {o:?}"),
    };
    (n(4), n(5), n(6), n(7))
}

fn is_ok_close(r: &HostResult) -> bool {
    matches!(r, HostResult::Sum { tag: 0, fields, .. } if fields.is_empty())
}

#[test]
fn v14_event_loop_counts_scripted_events_by_arm() {
    let src = event_loop_src();
    // Pin 4: rise, fall, rise, fall. Panel 0: down, up, down.
    let mut host = RecordingHost::default();
    host.gpio_script.insert(
        4,
        VecDeque::from([(true, 100), (false, 200), (true, 300), (false, 400)]),
    );
    host.touch_script
        .insert(0, VecDeque::from([(1, 10, 20), (0, 10, 20), (1, 30, 40)]));

    // Both edges: 4 gpio, 3 touch, then the timer's one timeout.
    let (r, h) = run_both(&src, loop_args(3, 50), &host);
    assert_eq!(counts(&r), (4, 3, 1, 0), "{r:?}");
    assert!(
        r[8..].iter().all(is_ok_close),
        "nothing left held: {:?}",
        &r[8..]
    );
    assert_eq!(r[0], HostResult::Cap(ResourceId::Sched));
    assert_eq!(r[1], HostResult::Cap(ResourceId::Pin(4)));
    assert_eq!(r[2], HostResult::Cap(ResourceId::Touch(0)));
    assert_eq!(r[3], HostResult::Cap(ResourceId::Mono));
    // The timer fired at its due time, after every scripted event; every source is done.
    assert_eq!(h.mono_ns, 50 * 1_000_000);
    assert_eq!(h.typed_sources.len(), 3);
    assert!(h.typed_sources.iter().all(|s| s.done));
    assert_eq!(h.typed_chans[0].live_tx, 0);
    assert_eq!(h.typed_chans[0].live_rx, 0);

    // Rising only: the two falling edges are not delivered.
    let (r, _) = run_both(&src, loop_args(1, 50), &host);
    assert_eq!(counts(&r), (2, 3, 1, 0));
    // Falling only.
    let (r, _) = run_both(&src, loop_args(2, 50), &host);
    assert_eq!(counts(&r), (2, 3, 1, 0));

    // No script at all: just the timeout.
    let (r, _) = run_both(&src, loop_args(3, 5), &RecordingHost::default());
    assert_eq!(counts(&r), (0, 0, 1, 0));
}

#[test]
fn v14_bad_edge_is_einval_and_the_tx_comes_back() {
    let src = event_loop_src();
    let mut host = RecordingHost::default();
    host.gpio_script.insert(4, VecDeque::from([(true, 1)]));
    for edge in [0, 4, -1] {
        let (r, h) = run_both(&src, loop_args(edge, 50), &host);
        assert_eq!(counts(&r), (0, 0, 0, EINVAL), "edge {edge}");
        // The failure arm held three `Tx` ends (the original and the two copies, one of them
        // handed back by the refused watcher); all were closed through the same token.
        assert!(r[8..].iter().all(is_ok_close), "edge {edge}: {:?}", &r[8..]);
        assert!(h.typed_sources.is_empty(), "no source was installed");
        assert_eq!(h.gpio_script[&4].len(), 1, "the pin's script is untouched");
        assert_eq!(h.typed_chans[0].live_tx, 0);
    }
}

// ---- host contracts, driven directly ---------------------------------------------------------

fn new_chan(h: &mut RecordingHost, ty: &Type) -> (u64, u64) {
    h.chan_new_t(ty, 1, 100, 200).unwrap();
    (100, 200)
}

fn recv_tag(h: &mut RecordingHost, ty: &Type, rx: u64) -> Result<(u16, Vec<Value>), i64> {
    let mut next = 1000u64;
    h.chan_recv_t(ty, rx, &mut || {
        next += 1;
        next
    })
    .map(|(v, _)| match v {
        Value::Sum { tag, fields, .. } => (tag, fields),
        other => panic!("not a sum: {other:?}"),
    })
}

#[test]
fn v14_recording_host_watchers_deadlock_and_end_of_stream() {
    let ty = t_ty();
    let mut h = RecordingHost::default();
    h.gpio_script
        .insert(4, VecDeque::from([(true, 7), (false, 9)]));
    let (tx, rx) = new_chan(&mut h, &ty);
    // Keep one `Tx` of our own so the channel does not end when the watcher does.
    h.tx_dup_t(&ty, tx, 101).unwrap();
    h.gpio_watch_t(&ty, 4, 3, tx, 0).unwrap();

    // A live watcher with script left is a live sender: no EDEADLK, and events come in order.
    assert_eq!(
        recv_tag(&mut h, &ty, rx),
        Ok((0, vec![Value::Bool(true), Value::I64(7)]))
    );
    assert_eq!(
        recv_tag(&mut h, &ty, rx),
        Ok((0, vec![Value::Bool(false), Value::I64(9)]))
    );
    // Script exhausted: the watcher is dropped and its `Tx` closed. We still hold `Tx` 101, so
    // nothing can ever send: that is a deadlock, not end of stream.
    assert_eq!(recv_tag(&mut h, &ty, rx), Err(EDEADLK));
    assert!(h.typed_sources[0].done);
    assert_eq!(h.typed_chans[0].live_tx, 1);
    // Closing our `Tx` ends the stream.
    h.tx_close_t(&ty, 101).unwrap();
    assert_eq!(recv_tag(&mut h, &ty, rx), Err(EPIPE));

    // A watcher that is the only sender: end of stream follows its script.
    let mut h = RecordingHost::default();
    h.touch_script.insert(0, VecDeque::from([(1, 5, 6)]));
    let (tx, rx) = new_chan(&mut h, &ty);
    h.touch_watch_t(&ty, 0, tx, 1).unwrap();
    assert_eq!(
        recv_tag(&mut h, &ty, rx),
        Ok((1, vec![Value::I64(1), Value::I64(5), Value::I64(6)]))
    );
    assert_eq!(recv_tag(&mut h, &ty, rx), Err(EPIPE));
}

#[test]
fn v14_recording_host_timer_semantics() {
    let ty = t_ty();
    let mut h = RecordingHost::default();
    let (tx, rx) = new_chan(&mut h, &ty);
    // Negative delay: EINVAL, and the `Tx` is still ours.
    assert_eq!(h.chan_send_after_t(&ty, 1, -1, tx, 2), Err(EINVAL));
    // A wrong message type (EBADF), then an arm that does not exist (EINVAL), also refuse.
    assert_eq!(h.chan_send_after_t(&Type::I64, 1, 10, tx, 2), Err(EBADF));
    assert_eq!(h.chan_send_after_t(&ty, 1, 10, tx, 9), Err(EINVAL));
    assert!(h.typed_sources.is_empty());
    h.chan_send_after_t(&ty, 1, 30, tx, 2).unwrap();
    assert_eq!(h.mono_ns, 0, "nothing sleeps until a receive would block");
    assert_eq!(recv_tag(&mut h, &ty, rx), Ok((2, vec![])));
    assert_eq!(h.mono_ns, 30_000_000, "the clock advanced to the due time");
    // The timer sent its one tick and closed its `Tx`.
    assert_eq!(recv_tag(&mut h, &ty, rx), Err(EPIPE));
}

#[test]
fn v14_recording_host_stops_watchers_when_the_last_rx_closes() {
    let ty = t_ty();
    let mut h = RecordingHost::default();
    h.gpio_script.insert(4, VecDeque::from([(true, 1)]));
    let (tx, rx) = new_chan(&mut h, &ty);
    h.tx_dup_t(&ty, tx, 101).unwrap();
    h.tx_dup_t(&ty, tx, 102).unwrap();
    h.gpio_watch_t(&ty, 4, 3, 101, 0).unwrap();
    h.chan_send_after_t(&ty, 1, 10, 102, 2).unwrap();
    assert_eq!(h.typed_chans[0].live_tx, 3);
    h.rx_close_t(&ty, rx).unwrap();
    // Both sources dropped their ends; only ours is left, and its next send is EPIPE.
    assert!(h.typed_sources.iter().all(|s| s.done));
    assert_eq!(h.typed_chans[0].live_tx, 1);
    assert_eq!(h.chan_send_t(&ty, tx, &[], &[]), Err(EPIPE));
}

#[test]
fn v14_recording_host_stdin_chunks_and_buffered_input() {
    let ty = Type::Sum(vec![vec![Type::Bytes], vec![]]);
    let mut h = RecordingHost {
        stdin_chunks: VecDeque::from([b"ab".to_vec(), b"cd".to_vec()]),
        ..RecordingHost::default()
    };
    let (tx, rx) = new_chan(&mut h, &ty);
    h.stdin_watch_t(&ty, 1, tx, 0).unwrap();
    assert_eq!(
        recv_tag(&mut h, &ty, rx),
        Ok((0, vec![Value::Bytes(b"ab".to_vec().into())]))
    );
    assert_eq!(
        recv_tag(&mut h, &ty, rx),
        Ok((0, vec![Value::Bytes(b"cd".to_vec().into())]))
    );
    assert_eq!(recv_tag(&mut h, &ty, rx), Err(EPIPE));

    // With no scripted chunks the unread rest of `stdin_buf` is one chunk, and is consumed.
    let mut h = RecordingHost {
        stdin_buf: b"xyz".to_vec(),
        stdin_pos: 1,
        ..RecordingHost::default()
    };
    let (tx, rx) = new_chan(&mut h, &ty);
    h.stdin_watch_t(&ty, 1, tx, 0).unwrap();
    assert_eq!(
        recv_tag(&mut h, &ty, rx),
        Ok((0, vec![Value::Bytes(b"yz".to_vec().into())]))
    );
    assert_eq!(h.stream_read(10), (true, Vec::new(), 0));
}

// ---- OsHost ----------------------------------------------------------------------------------

fn os_new_chan(h: &mut OsHost, ty: &Type) -> (u64, u64) {
    h.chan_new_t(ty, 1, 100, 200).unwrap();
    (100, 200)
}

fn os_recv(h: &mut OsHost, ty: &Type, rx: u64) -> Result<(u16, Vec<Value>), i64> {
    let mut next = 1000u64;
    h.chan_recv_t(ty, rx, &mut || {
        next += 1;
        next
    })
    .map(|(v, _)| match v {
        Value::Sum { tag, fields, .. } => (tag, fields),
        other => panic!("not a sum: {other:?}"),
    })
}

#[test]
fn v14_os_host_chan_send_after_t_times_out_on_the_timer_thread() {
    let ty = t_ty();
    let mut h = OsHost::new();
    let (tx, rx) = os_new_chan(&mut h, &ty);
    assert_eq!(h.chan_send_after_t(&ty, 1, -5, tx, 2), Err(EINVAL));
    assert_eq!(h.chan_send_after_t(&ty, 1, 10, tx, 7), Err(EINVAL));

    let t0 = Instant::now();
    h.chan_send_after_t(&ty, 1, 120, tx, 2).unwrap();
    assert_eq!(h.pending_timers(), 1);
    // The only sender is the timer: the receive sleeps for it (no EDEADLK), then gets the tick.
    assert_eq!(os_recv(&mut h, &ty, rx), Ok((2, vec![])));
    let took = t0.elapsed();
    assert!(took >= Duration::from_millis(100), "fired early: {took:?}");
    assert!(took < Duration::from_secs(10), "fired late: {took:?}");
    // The timer closed its `Tx`: end of stream.
    assert_eq!(os_recv(&mut h, &ty, rx), Err(EPIPE));
    assert_eq!(settled_timers(&h), 0);

    // With another `Tx` still held and nothing pending, a receive is a deadlock.
    let (tx2, rx2) = (101, 201);
    h.chan_new_t(&ty, 1, tx2, rx2).unwrap();
    assert_eq!(os_recv(&mut h, &ty, rx2), Err(EDEADLK));

    // A zero delay delivers at once.
    let (tx3, rx3) = (102, 202);
    h.chan_new_t(&ty, 1, tx3, rx3).unwrap();
    h.chan_send_after_t(&ty, 1, 0, tx3, 2).unwrap();
    assert_eq!(os_recv(&mut h, &ty, rx3), Ok((2, vec![])));

    // The hardware watchers are not on this host.
    let (tx4, _rx4) = (103, 203);
    h.chan_new_t(&ty, 1, tx4, 203).unwrap();
    assert_eq!(h.gpio_watch_t(&ty, 4, 3, tx4, 0), Err(ENOSYS));
    assert_eq!(h.touch_watch_t(&ty, 0, tx4, 1), Err(ENOSYS));
}

/// A reader that blocks on a channel, like a pipe: each message is a chunk, a closed sender is
/// end of input.
struct PipeReader(mpsc::Receiver<Vec<u8>>);
impl Read for PipeReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.0.recv() {
            Ok(chunk) => {
                let n = chunk.len().min(buf.len());
                buf[..n].copy_from_slice(&chunk[..n]);
                Ok(n)
            }
            Err(_) => Ok(0),
        }
    }
}

#[test]
fn v14_os_host_stdin_watch_t_reads_chunks_as_they_arrive() {
    let ty = Type::Sum(vec![vec![], vec![Type::Bytes]]);
    let (feed, source) = mpsc::channel::<Vec<u8>>();
    let mut h = OsHost::new();
    h.stdin_buf = b"pre".to_vec();
    h.stdin_reader = Some(Box::new(PipeReader(source)));
    let (tx, rx) = os_new_chan(&mut h, &ty);
    assert_eq!(h.stdin_watch_t(&ty, 1, tx, 7), Err(EINVAL), "no such arm");
    h.stdin_watch_t(&ty, 1, tx, 1).unwrap();

    // The watcher owns stdin: a second watcher and a plain read are refused.
    let (tx2, _rx2) = (101, 201);
    h.chan_new_t(&ty, 1, tx2, 201).unwrap();
    assert_eq!(h.stdin_watch_t(&ty, 1, tx2, 1), Err(EBUSY));
    assert_eq!(h.stream_read(8), (false, Vec::new(), EBUSY));

    // What was buffered before the watch comes first.
    assert_eq!(
        os_recv(&mut h, &ty, rx),
        Ok((1, vec![Value::Bytes(b"pre".to_vec().into())]))
    );
    // Then input as it arrives. The reader is a live sender while open, so the receive waits
    // for the feed instead of reporting EDEADLK.
    let feeder = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        feed.send(b"hello".to_vec()).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        feed.send(b"world".to_vec()).unwrap();
        // Dropping `feed` is end of input.
    });
    assert_eq!(
        os_recv(&mut h, &ty, rx),
        Ok((1, vec![Value::Bytes(b"hello".to_vec().into())]))
    );
    assert_eq!(
        os_recv(&mut h, &ty, rx),
        Ok((1, vec![Value::Bytes(b"world".to_vec().into())]))
    );
    // At EOF the reader closes its `Tx`: end of stream.
    assert_eq!(os_recv(&mut h, &ty, rx), Err(EPIPE));
    feeder.join().unwrap();
}

#[test]
fn v14_os_host_stdin_reader_stops_when_the_receiver_closes() {
    let ty = Type::Sum(vec![vec![Type::Bytes]]);
    let (feed, source) = mpsc::channel::<Vec<u8>>();
    let mut h = OsHost::new();
    h.stdin_reader = Some(Box::new(PipeReader(source)));
    let (tx, rx) = os_new_chan(&mut h, &ty);
    h.stdin_watch_t(&ty, 1, tx, 0).unwrap();
    h.rx_close_t(&ty, rx).unwrap();
    // The next chunk finds nobody to read it (EPIPE); the reader drops its `Tx` and exits, so
    // a later send on the feed fails because the thread (and its reader) is gone.
    feed.send(b"x".to_vec()).unwrap();
    let t0 = Instant::now();
    while feed.send(b"y".to_vec()).is_ok() {
        assert!(t0.elapsed() < Duration::from_secs(5), "reader did not stop");
        std::thread::sleep(Duration::from_millis(5));
    }
}

// ---- the no_std VM -----------------------------------------------------------------------

struct StdNoHost;
impl HostEnv for StdNoHost {
    fn stdout_write(&mut self, _msg: &str) {}
}

struct EmbedNoHost;
impl EmbedHost for EmbedNoHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
}

fn embed_args(img: &XipImage<'_>) -> Vec<EmbedHostArg<'static>> {
    (0..usize::from(img.arg_len))
        .map(|i| match img.arg_types[i] {
            ValType::I64 => EmbedHostArg::I64(0),
            ValType::Cap(r) => EmbedHostArg::Cap(r),
            other => panic!("unexpected root arg {other:?}"),
        })
        .collect()
}

fn std_args(types: &[Type]) -> Vec<HostArg> {
    types
        .iter()
        .map(|t| match t {
            Type::I64 => HostArg::I64(0),
            Type::Cap(r) => HostArg::Cap(r.clone()),
            other => panic!("unexpected root arg {other:?}"),
        })
        .collect()
}

/// The std engines on a host with no events answer `ENOSYS`, handing the `Tx<T>` back. The
/// device VM (phase 3b) runs the four ops for real, so on a `Tx<T>` the host supplied (not one
/// of the VM's own channel ends) it answers `EBADF`, and `EINVAL` for the gpio watch's edge
/// argument 0 (checked first); the `Tx<T>` still comes back. The device behaviour proper is
/// covered by `tests/phase24b_v014_device_watchers_embed.rs`.
#[test]
fn v14_embed_vm_validates_and_answers_enosys_for_every_source() {
    let stdin_ty = Type::Sum(vec![vec![Type::Bytes], vec![]]);
    let cases: [(ChanTypedOp, Type, u64); 4] = [
        (
            ChanTypedOp::ChanSendAfterT { arm: 2 },
            t_ty(),
            EFFECT_SCHED | EFFECT_CLOCK,
        ),
        (
            ChanTypedOp::GpioWatchT { arm: 0, pin: 4 },
            t_ty(),
            EFFECT_SCHED | EFFECT_HW,
        ),
        (
            ChanTypedOp::TouchWatchT { arm: 1, panel: 0 },
            t_ty(),
            EFFECT_SCHED | EFFECT_HW,
        ),
        (
            ChanTypedOp::StdinWatchT { arm: 0 },
            stdin_ty,
            EFFECT_SCHED | EFFECT_IO,
        ),
    ];
    for (op, ty, allowed) in cases {
        let committed = canonicalize_and_hash(&single_op(op, &ty, op.effect())).unwrap();
        let img = compile_to_bytecode(&committed);
        let ins = chan_typed_input_types(op, &ty);
        let tx = ResourceId::TxT(Box::new(ty.clone()));
        let kept = match &ins[0] {
            Type::Cap(r) => r.clone(),
            _ => unreachable!(),
        };
        let hand = Type::Sum(vec![vec![], vec![Type::Cap(tx.clone()), Type::I64]]);
        let Type::Sum(variants) = hand else {
            unreachable!()
        };
        let expected = vec![
            HostResult::Cap(kept),
            HostResult::Sum {
                variants,
                tag: 1,
                fields: vec![HostResult::Cap(tx), HostResult::I64(ENOSYS)],
            },
        ];
        let sargs = std_args(&ins);
        let r_i = exec_with_resolver(
            &committed,
            sargs.clone(),
            &mut StdNoHost,
            &EmptyResolver,
            10_000,
        )
        .unwrap();
        let r_b = vm_exec(&img, sargs, &mut StdNoHost, &EmptyResolver, 10_000).unwrap();
        assert_eq!(r_i, expected, "{op:?} interp");
        assert_eq!(r_b, expected, "{op:?} birc");

        let bytes = img.to_exec_bytes();
        let xip = XipImage::validate(&bytes, allowed).unwrap_or_else(|e| panic!("{op:?}: {e:?}"));
        let mut scr: VmScratch<128, 2048> = VmScratch::new();
        let eargs = embed_args(&xip);
        let eo = embed_vm_exec(
            &xip,
            &eargs,
            &mut EmbedNoHost,
            &SliceResolver(&[]),
            &mut scr,
            50_000,
        )
        .unwrap_or_else(|e| panic!("{op:?}: {e:?}"));
        let r_e = embed_outputs_to_host(&xip, &eo).unwrap();
        let embed_errno = if matches!(op, ChanTypedOp::GpioWatchT { .. }) {
            EINVAL
        } else {
            EBADF
        };
        let mut want_embed = expected.clone();
        if let HostResult::Sum { fields, .. } = &mut want_embed[1] {
            fields[1] = HostResult::I64(embed_errno);
        }
        assert_eq!(r_e, want_embed, "{op:?} embed");

        // Without the source's effect the image is refused, as for any other op.
        assert!(XipImage::validate(&bytes, EFFECT_SCHED & !EFFECT_SCHED).is_err());
    }
}

#[test]
fn v14_llvm_refuses_the_sources() {
    for (name, src) in source_programs() {
        let committed = commit_sexpr(&src);
        match binaric::llvm::emit_llvm_module(&committed, &EmptyResolver) {
            Err(binaric::llvm::LlvmError::Unsupported(_)) => {}
            other => panic!("{name}: expected Unsupported, got {:?}", other.map(|_| ())),
        }
    }
}
