//! v0.14 phase 2a: tasks, `Bytes` channels and timers on the `#![no_std]` VM. `spawn` makes a
//! ready task; the running task goes on until it parks in `chan_recv`, ends or fails (run until
//! block, FIFO); channels, `rx_dup`, `chan_send_after`, the deadlock rule and the idle hook
//! all live inside the VM. Programs whose output does not depend on the schedule are also run
//! on the std BIRC VM over `RecordingHost` (which runs a task inline at `spawn`) and must give
//! the same results.

use binaric::bytecode::{compile_to_bytecode, vm_exec, VmError};
use binaric::embed_demo::embed_outputs_to_host;
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::interp::{HostArg, HostResult, InterpError, RecordingHost, SubgraphResolver};
use binaric::ir::{ResourceId, SubgraphHash};
use binaric::sexpr::parse_program;
use binaric_embed::{
    vm_exec as embed_exec, EmbedError, EmbedHost, HostArg as EArg, ResourceId as ERes,
    SliceResolver, VmScratch, XipImage, CHAN_QUEUE_BYTES, MAX_QUEUED_MSGS, MAX_TASKS,
};
use std::collections::HashMap;

const EAGAIN: i64 = 11;
const EINVAL: i64 = 22;
const EPIPE: i64 = 32;
const EDEADLK: i64 = 35;
const ENOBUFS: i64 = 105;

// ---- hosts -----------------------------------------------------------------------------------

/// Embed host with a fake monotonic clock that only `idle_until` moves.
#[derive(Default)]
struct DevHost {
    lines: Vec<String>,
    reclaimed: Vec<ERes>,
    failures: Vec<(u32, EmbedError)>,
    now_ns: i64,
    /// Every deadline `idle_until` was asked to wait for.
    idled: Vec<i64>,
}

impl EmbedHost for DevHost {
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
    fn mono_now_ns(&mut self) -> i64 {
        self.now_ns
    }
    fn idle_until(&mut self, deadline_ns: i64) {
        self.idled.push(deadline_ns);
        self.now_ns = self.now_ns.max(deadline_ns);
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

fn hex(src: &str) -> String {
    SubgraphHash(commit(src).hash).to_hex()
}

fn exec_bytes(src: &str) -> Vec<u8> {
    compile_to_bytecode(&commit(src)).to_exec_bytes()
}

// ---- running ---------------------------------------------------------------------------------

/// What an embed run left behind.
struct Run {
    res: Result<Vec<HostResult>, EmbedError>,
    host: DevHost,
}

/// Runs `root` (with subgraphs `libs`) on the embed VM. `STR` is the arena size: each task
/// owns an eighth of it (and of the 256 registers).
fn run_dev_in<const STR: usize>(
    root: &str,
    libs: &[String],
    eargs: &[EArg<'_>],
    fuel: u64,
    mut host: DevHost,
) -> Run {
    let lib_bytes: Vec<Vec<u8>> = libs.iter().map(|s| exec_bytes(s)).collect();
    let xips: Vec<XipImage<'_>> = lib_bytes
        .iter()
        .map(|b| XipImage::validate(b, u64::MAX).expect("embed accepts the library image"))
        .collect();
    let bytes = exec_bytes(root);
    let xip = XipImage::validate(&bytes, u64::MAX).expect("embed accepts the root image");
    let mut scratch: VmScratch<256, STR> = VmScratch::new();
    let res = embed_exec(
        &xip,
        eargs,
        &mut host,
        &SliceResolver(&xips),
        &mut scratch,
        fuel,
    )
    .map(|outs| embed_outputs_to_host(&xip, &outs).expect("outputs convert"));
    Run { res, host }
}

fn run_dev(root: &str, libs: &[String], eargs: &[EArg<'_>], fuel: u64) -> Run {
    run_dev_in::<2048>(root, libs, eargs, fuel, DevHost::default())
}

/// The std BIRC VM over `RecordingHost` on the same program.
fn run_std(
    root: &str,
    libs: &[String],
    args: Vec<HostArg>,
    fuel: u64,
) -> (Result<Vec<HostResult>, VmError>, RecordingHost) {
    let mut map = Lib::default();
    for src in libs {
        let p = commit(src);
        map.0.insert(SubgraphHash(p.hash), p);
    }
    let mut rec = RecordingHost::default();
    let r = vm_exec(
        &compile_to_bytecode(&commit(root)),
        args,
        &mut rec,
        &map,
        fuel,
    );
    (r, rec)
}

/// Runs on both engines and asserts the results (and stdout) agree. Only for programs whose
/// outcome does not depend on whether a task runs inline at `spawn` or when the spawner parks.
fn both(root: &str, libs: &[String], args: &[ResourceId]) -> Run {
    let eargs: Vec<EArg<'static>> = args.iter().map(|r| earg(r.clone())).collect();
    let run = run_dev(root, libs, &eargs, 10_000);
    let (std_res, rec) = run_std(
        root,
        libs,
        args.iter().map(|r| HostArg::Cap(r.clone())).collect(),
        10_000,
    );
    assert_eq!(
        run.res.as_ref().expect("embed run"),
        &std_res.expect("std run"),
        "embed != std"
    );
    assert_eq!(run.host.lines, rec.lines, "stdout differs");
    run
}

fn earg(r: ResourceId) -> EArg<'static> {
    EArg::Cap(match r {
        ResourceId::Sched => ERes::Sched,
        ResourceId::Stdout => ERes::Stdout,
        ResourceId::Mono => ERes::Mono,
        other => panic!("no embed arg for {other:?}"),
    })
}

// ---- program generation ----------------------------------------------------------------------
//
// Every root program has one fixed result shape per test (a list of `Slot`s), because the arms
// of a `match` must agree. The failure arm of each `chan_new`/`tx_dup`/... closes what is live
// and fills the same slots; the success arm pads the slots it does not use with empty values.

const TXS: &str = "(sum () ((cap tx) i64))";
const RXS: &str = "(sum () ((cap rx) i64))";
/// A task holding a rx, a tx and a stdout: the spawn sum's failure arm.
const S_RTO: &str = "(sum () ((cap rx) (cap tx) (cap stdout) i64))";

#[derive(Clone)]
enum Slot {
    /// A live cap passed through unchanged (`sched`, `mono`): the failure arm supplies it.
    Cap(&'static str),
    TxS,
    RxS,
    /// `(sum () ((cap NAME)))`: a cap the failure arm returns; padded empty on success.
    Wrap(&'static str),
    /// Any other sum, padded with its empty first variant.
    Sum(&'static str),
    I64,
    Bytes,
}

impl Slot {
    fn ty(&self) -> String {
        match self {
            Slot::Cap(n) => format!("(cap {n})"),
            Slot::TxS => TXS.to_string(),
            Slot::RxS => RXS.to_string(),
            Slot::Wrap(n) => format!("(sum () ((cap {n})))"),
            Slot::Sum(t) => (*t).to_string(),
            Slot::I64 => "i64".to_string(),
            Slot::Bytes => "bytes".to_string(),
        }
    }
}

fn types(layout: &[Slot]) -> String {
    layout.iter().map(Slot::ty).collect::<Vec<_>>().join(" ")
}

fn fresh() -> usize {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    N.fetch_add(1, Ordering::Relaxed)
}

/// `(results ...)` for `layout`, with `None` slots padded by an empty value.
fn results(layout: &[Slot], vals: &[Option<&str>]) -> String {
    assert_eq!(layout.len(), vals.len());
    let mut out = String::new();
    let mut names = Vec::new();
    for (slot, v) in layout.iter().zip(vals) {
        if let Some(v) = v {
            names.push((*v).to_string());
            continue;
        }
        let n = format!("%pad{}", fresh());
        let stmt = match slot {
            Slot::Cap(c) => panic!("a {c} slot cannot be padded"),
            Slot::I64 => format!("({n} (const i64 -1))"),
            Slot::Bytes => format!("({n} (const bytes #x\"\"))"),
            other => format!("({n} (inject {} 0))", other.ty()),
        };
        out.push_str(&stmt);
        out.push('\n');
        names.push(n);
    }
    out.push_str(&format!("(results {})", names.join(" ")));
    out
}

/// A failure arm: closes the live `Tx`/`Rx` ends (their sums go to the first `TxS`/`RxS`
/// slots), wraps live caps `(cap name, var)` into `Wrap` slots, and passes the `Cap` slots
/// (`caps`, in order) and `ints` through.
struct Fail<'a> {
    caps: &'a [&'a str],
    tx: &'a [&'a str],
    rx: &'a [&'a str],
    wraps: &'a [(&'a str, &'a str)],
    ints: &'a [&'a str],
}

fn fail_arm(layout: &[Slot], f: Fail<'_>) -> String {
    let mut stmts = String::new();
    let mut tx = Vec::<String>::new();
    let mut rx = Vec::<String>::new();
    let mut wraps = Vec::<(String, String)>::new();
    let mut ints: Vec<String> = f.ints.iter().rev().map(|s| s.to_string()).collect();
    let mut caps: Vec<String> = f.caps.iter().rev().map(|s| s.to_string()).collect();
    for v in f.tx {
        let n = format!("%fc{}", fresh());
        stmts.push_str(&format!("({n} (bedrock tx_close {v}))\n"));
        tx.push(n);
    }
    for v in f.rx {
        let n = format!("%fc{}", fresh());
        stmts.push_str(&format!("({n} (bedrock rx_close {v}))\n"));
        rx.push(n);
    }
    for (name, v) in f.wraps {
        let n = format!("%fw{}", fresh());
        stmts.push_str(&format!("({n} (inject (sum () ((cap {name}))) 1 {v}))\n"));
        wraps.push((name.to_string(), n));
    }
    let vals: Vec<Option<String>> = layout
        .iter()
        .map(|slot| match slot {
            Slot::Cap(_) => Some(caps.pop().expect("a cap for every Cap slot")),
            Slot::TxS => (!tx.is_empty()).then(|| tx.remove(0)),
            Slot::RxS => (!rx.is_empty()).then(|| rx.remove(0)),
            Slot::Wrap(name) => wraps
                .iter()
                .position(|w| w.0 == *name)
                .map(|i| wraps.remove(i).1),
            Slot::I64 => ints.pop(),
            _ => None,
        })
        .collect();
    assert!(
        tx.is_empty() && rx.is_empty() && wraps.is_empty() && caps.is_empty(),
        "layout has too few slots for the live caps"
    );
    let vals: Vec<Option<&str>> = vals.iter().map(|o| o.as_deref()).collect();
    format!("{stmts}{}", results(layout, &vals))
}

/// `((outs) (match scrut (arm 0 (vars) arm0) (arm 1 (e) arm1)))`.
fn bind_match(outs: &str, scrut: &str, vars: &str, arm0: &str, e: &str, arm1: &str) -> String {
    format!("(({outs})\n (match {scrut}\n  (arm 0 ({vars})\n{arm0})\n  (arm 1 ({e})\n{arm1})))")
}

fn outs(layout: &[Slot], p: &str) -> String {
    (0..layout.len())
        .map(|i| format!("%{p}{i}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// A root program: `chan_new` on `%s`, then `body` (which gets `%s1 %tx %rx` and must end in a
/// `(results ...)` for `layout`); a refused `chan_new` hands `fail.caps` on with its errno
/// (`%cerr`, which `fail.ints` may name).
fn chan_root(effects: &str, params: &str, layout: &[Slot], fail: Fail<'_>, body: &str) -> String {
    let fail = fail_arm(layout, fail);
    let o = outs(layout, "o");
    format!(
        "(program [{effects}] ({params}) -> ({})\n ((%s1 %ch) (bedrock chan_new %s))\n {}\n (results {o}))",
        types(layout),
        bind_match(&o, "%ch", "%tx %rx", body, "%cerr", &fail)
    )
}

/// A task that sends each of `msgs` on its `Tx`, then closes it.
fn sender(msgs: &[&[u8]]) -> String {
    let mut s = String::from("(program [sched] ((%tx0 (cap tx))) -> ((sum () ((cap tx) i64)))\n");
    for (i, m) in msgs.iter().enumerate() {
        let h: String = m.iter().map(|b| format!("{b:02x}")).collect();
        s.push_str(&format!(
            "  (%m{i} (const bytes #x\"{h}\"))\n  ((%tx{} %ok{i} %er{i}) (bedrock chan_send %tx{i} %m{i}))\n",
            i + 1
        ));
    }
    s.push_str(&format!(
        "  (%z (bedrock tx_close %tx{}))\n  (results %z))",
        msgs.len()
    ));
    s
}

/// `n` receives in a row on `%rx`, returning the thread of names: `(rx_n, [bytes_i], [err_i])`.
fn recvs(first: &str, n: usize) -> (String, String, Vec<String>, Vec<String>) {
    let mut s = String::new();
    let mut rx = first.to_string();
    let (mut gs, mut es) = (Vec::new(), Vec::new());
    for _ in 0..n {
        let k = fresh();
        s.push_str(&format!(
            "((%rx{k} %ok{k} %g{k} %e{k}) (bedrock chan_recv {rx}))\n"
        ));
        rx = format!("%rx{k}");
        gs.push(format!("%g{k}"));
        es.push(format!("%e{k}"));
    }
    (s, rx, gs, es)
}

fn tag(r: &HostResult) -> u16 {
    match r {
        HostResult::Sum { tag, .. } => *tag,
        o => panic!("not a sum: {o:?}"),
    }
}

fn bytes(r: &HostResult) -> Vec<u8> {
    match r {
        HostResult::Bytes(b) => b.clone(),
        o => panic!("not bytes: {o:?}"),
    }
}

fn int(r: &HostResult) -> i64 {
    match r {
        HostResult::I64(v) => *v,
        o => panic!("not an i64: {o:?}"),
    }
}

// ---- producer / consumer, fan-in, worker pool -------------------------------------------------

fn layout_pc() -> Vec<Slot> {
    vec![
        Slot::Cap("sched"),
        Slot::TxS,
        Slot::TxS,
        Slot::TxS,
        Slot::RxS,
        Slot::I64,
        Slot::Bytes,
        Slot::Bytes,
        Slot::Bytes,
        Slot::Bytes,
        Slot::Bytes,
        Slot::Bytes,
    ]
}

#[test]
fn producer_task_feeds_the_root_across_a_block() {
    let producer = sender(&[b"a", b"b", b"c"]);
    let layout = layout_pc();
    let (recv_stmts, rx_n, gs, es) = recvs("%rx_s", 4);
    let body = format!(
        "((%s2 %sp) (spawn #{} [sched] ((cap tx)) %s1 %tx))
((%rx_s %s2_s %sp_s) (seq %rx %s2 %sp))
{recv_stmts}
(%rc (bedrock rx_close {rx_n}))
{}",
        hex(&producer),
        results(
            &layout,
            &[
                Some("%s2_s"),
                Some("%sp_s"),
                None,
                None,
                Some("%rc"),
                Some(&es[3]),
                Some(&gs[0]),
                Some(&gs[1]),
                Some(&gs[2]),
                None,
                None,
                None,
            ]
        )
    );
    let root = chan_root(
        "sched",
        "(%s (cap sched))",
        &layout,
        Fail {
            caps: &["%s1"],
            tx: &[],
            rx: &[],
            wraps: &[],
            ints: &["%cerr"],
        },
        &body,
    );
    // The root parks in its first `chan_recv` (a live `Tx` is out with the producer); the
    // producer runs, sends all three and closes; the root wakes to three messages and then
    // end of stream. The std VM runs the producer inline at `spawn`: same results.
    let run = both(&root, &[producer], &[ResourceId::Sched]);
    let r = run.res.unwrap();
    assert_eq!(tag(&r[1]), 0, "the spawn was accepted");
    assert_eq!(tag(&r[4]), 0, "rx_close");
    assert_eq!(bytes(&r[6]), b"a");
    assert_eq!(bytes(&r[7]), b"b");
    assert_eq!(bytes(&r[8]), b"c");
    assert_eq!(int(&r[5]), EPIPE, "end of stream after every Tx is closed");
    assert!(run.host.failures.is_empty());
}

fn fields(r: &HostResult) -> Vec<HostResult> {
    match r {
        HostResult::Sum { fields, .. } => fields.clone(),
        o => panic!("not a sum: {o:?}"),
    }
}

/// `tx_dup` of `tx_in`: the original continues as `%txo{n}`, the copy is `%tdup{n}` inside
/// `rest` (arm 0); a refused dup closes the ends live at that point (`fail_tx`, `fail_rx`).
fn dup_then(
    layout: &[Slot],
    n: usize,
    tx_in: &str,
    rest: &str,
    fail: (&[&str], &[&str]),
    caps: &[&str],
) -> String {
    let o = outs(layout, &format!("d{n}_"));
    let fail = fail_arm(
        layout,
        Fail {
            caps,
            tx: fail.0,
            rx: fail.1,
            wraps: &[],
            ints: &[&format!("%de{n}")],
        },
    );
    format!(
        "((%txo{n} %dupres{n}) (bedrock tx_dup {tx_in}))\n{}\n(results {o})",
        bind_match(
            &o,
            &format!("%dupres{n}"),
            &format!("%tdup{n}"),
            rest,
            &format!("%de{n}"),
            &fail
        )
    )
}

fn pc_fail<'a>() -> Fail<'a> {
    Fail {
        caps: &["%s1"],
        tx: &[],
        rx: &[],
        wraps: &[],
        ints: &["%cerr"],
    }
}

#[test]
fn several_senders_fan_in_keep_each_senders_order() {
    let (sx, sy, sz) = (
        sender(&[b"X0", b"X1"]),
        sender(&[b"Y0", b"Y1"]),
        sender(&[b"Z0", b"Z1"]),
    );
    let layout = layout_pc();
    let (recv_stmts, rx_n, gs, es) = recvs("%rx_s", 7);
    // Three senders: the original Tx and two dups.
    let spawns = format!(
        "((%s2 %p1) (spawn #{} [sched] ((cap tx)) %s1 %txo2))
((%s3 %p2) (spawn #{} [sched] ((cap tx)) %s2 %tdup1))
((%s4 %p3) (spawn #{} [sched] ((cap tx)) %s3 %tdup2))
((%rx_s %s4_s %p1s %p2s %p3s) (seq %rx %s4 %p1 %p2 %p3))
{recv_stmts}
(%rc (bedrock rx_close {rx_n}))
{}",
        hex(&sx),
        hex(&sy),
        hex(&sz),
        results(
            &layout,
            &[
                Some("%s4_s"),
                Some("%p1s"),
                Some("%p2s"),
                Some("%p3s"),
                Some("%rc"),
                Some(&es[6]),
                Some(&gs[0]),
                Some(&gs[1]),
                Some(&gs[2]),
                Some(&gs[3]),
                Some(&gs[4]),
                Some(&gs[5]),
            ]
        )
    );
    let inner = dup_then(
        &layout,
        2,
        "%txo1",
        &spawns,
        (&["%txo2", "%tdup1"], &["%rx"]),
        &["%s1"],
    );
    let body = dup_then(&layout, 1, "%tx", &inner, (&["%txo1"], &["%rx"]), &["%s1"]);
    let root = chan_root("sched", "(%s (cap sched))", &layout, pc_fail(), &body);
    // The root parks in its first receive; the three senders then run in spawn order, each to
    // its end, so the queue is XXYYZZ and the root reads it all without parking again. The std
    // VM runs them inline at `spawn`: same order, same results.
    let run = both(&root, &[sx, sy, sz], &[ResourceId::Sched]);
    let r = run.res.unwrap();
    let got: Vec<Vec<u8>> = (6..12).map(|i| bytes(&r[i])).collect();
    assert_eq!(
        got,
        [b"X0", b"X1", b"Y0", b"Y1", b"Z0", b"Z1"].map(|m| m.to_vec())
    );
    assert_eq!(int(&r[5]), EPIPE, "all three senders closed");
}

/// A worker for the pool: receives once on its `Rx` and prints `label` + the message.
fn worker(label: &str) -> String {
    format!(
        r#"(program [io sched] ((%rx (cap rx)) (%o (cap stdout))) -> ((sum () ((cap rx) i64)) (cap stdout))
  ((%rx1 %ok %g %e) (bedrock chan_recv %rx))
  ((%okb %s) (prim str_from_bytes %g))
  (%l (const str "{label}"))
  (%m (prim str_concat %l %s))
  (%o1 (bedrock stdout_write %o %m))
  (%c (bedrock rx_close %rx1))
  (results %c %o1))"#
    )
}

#[test]
fn rx_dup_workers_share_one_queue_each_message_goes_to_one_worker() {
    let (w1, w2) = (worker("w1:"), worker("w2:"));
    let s_ro = "(sum () ((cap rx) (cap stdout) i64))";
    let layout = vec![
        Slot::Cap("sched"),
        Slot::TxS,
        Slot::RxS,
        Slot::Sum(s_ro),
        Slot::Sum(s_ro),
        Slot::Wrap("stdout"),
        Slot::Wrap("stdout"),
    ];
    let o = outs(&layout, "r");
    // `%rxo` is the original receiver after the dup, `%rdup` the copy.
    let fail_dup = fail_arm(
        &layout,
        Fail {
            caps: &["%s1"],
            tx: &["%tx"],
            rx: &["%rxo"],
            wraps: &[("stdout", "%out1"), ("stdout", "%out2")],
            ints: &[],
        },
    );
    let ok = format!(
        "((%s2 %p1) (spawn #{} [io sched] ((cap rx) (cap stdout)) %s1 %rxo %out1))
((%s3 %p2) (spawn #{} [io sched] ((cap rx) (cap stdout)) %s2 %rdup %out2))
(%m1 (const bytes #x\"6d31\"))
((%tx1 %k1 %e1) (bedrock chan_send %tx %m1))
(%m2 (const bytes #x\"6d32\"))
((%tx2 %k2 %e2) (bedrock chan_send %tx1 %m2))
(%tc (bedrock tx_close %tx2))
{}",
        hex(&w1),
        hex(&w2),
        results(
            &layout,
            &[
                Some("%s3"),
                Some("%tc"),
                None,
                Some("%p1"),
                Some("%p2"),
                None,
                None
            ]
        )
    );
    let body = format!(
        "((%rxo %dres) (bedrock rx_dup %rx))\n{}\n(results {o})",
        bind_match(&o, "%dres", "%rdup", &ok, "%derr", &fail_dup)
    );
    let fail_new = Fail {
        caps: &["%s1"],
        tx: &[],
        rx: &[],
        wraps: &[("stdout", "%out1"), ("stdout", "%out2")],
        ints: &[],
    };
    let root = chan_root(
        "io sched",
        "(%s (cap sched)) (%out1 (cap stdout)) (%out2 (cap stdout))",
        &layout,
        fail_new,
        &body,
    );
    let run = run_dev(
        &root,
        &[w1, w2],
        &[
            EArg::Cap(ERes::Sched),
            EArg::Cap(ERes::Stdout),
            EArg::Cap(ERes::Stdout),
        ],
        10_000,
    );
    let r = run.res.unwrap();
    assert_eq!(tag(&r[3]), 0);
    assert_eq!(tag(&r[4]), 0);
    // The root queued both messages before either worker ran; the first worker takes the
    // first message and the second the next: one each, in FIFO order.
    assert_eq!(run.host.lines, vec!["w1:m1", "w2:m2"]);
    assert!(run.host.failures.is_empty(), "{:?}", run.host.failures);
    assert_eq!(
        run.host.reclaimed.len(),
        2,
        "each worker's stdout, reclaimed"
    );
}

fn layout_small() -> Vec<Slot> {
    vec![
        Slot::Cap("sched"),
        Slot::TxS,
        Slot::RxS,
        Slot::I64,
        Slot::I64,
        Slot::I64,
    ]
}

#[test]
fn send_after_the_last_receiver_closed_is_epipe() {
    let layout = layout_small();
    let o = outs(&layout, "c");
    let fail = fail_arm(
        &layout,
        Fail {
            caps: &["%s1"],
            tx: &["%tx"],
            rx: &["%rb"],
            wraps: &[],
            ints: &["%rce"],
        },
    );
    let ok = format!(
        "(%m (const bytes #x\"78\"))
((%tx1 %okf %er) (bedrock chan_send %tx %m))
(%tc (bedrock tx_close %tx1))
{}",
        results(
            &layout,
            &[Some("%s1"), Some("%tc"), None, Some("%er"), None, None]
        )
    );
    let body = format!(
        "(%rcl (bedrock rx_close %rx))\n{}\n(results {o})",
        bind_match(&o, "%rcl", "", &ok, "%rb %rce", &fail)
    );
    let root = chan_root("sched", "(%s (cap sched))", &layout, pc_fail(), &body);
    let run = both(&root, &[], &[ResourceId::Sched]);
    let r = run.res.unwrap();
    assert_eq!(int(&r[3]), EPIPE, "no receiver is left");
}

/// Sends `msgs` (hex payloads) on `%tx` in order; returns the statements, the last `Tx` and
/// each send's errno variable.
fn send_chain(msgs: &[String]) -> (String, String, Vec<String>) {
    let mut s = String::new();
    let mut tx = "%tx".to_string();
    let mut errs = Vec::new();
    for h in msgs {
        let k = fresh();
        s.push_str(&format!(
            "(%sm{k} (const bytes #x\"{h}\"))\n((%st{k} %sk{k} %se{k}) (bedrock chan_send {tx} %sm{k}))\n"
        ));
        tx = format!("%st{k}");
        errs.push(format!("%se{k}"));
    }
    (s, tx, errs)
}

/// Sends `msgs` and reports the errnos of the sends at `report`.
fn queue_limit_program(msgs: &[String], report: [usize; 3]) -> String {
    let layout = layout_small();
    let (stmts, tx, errs) = send_chain(msgs);
    // The receiver closes only after the last send (`seq`), or the sends would see EPIPE.
    let body = format!(
        "{stmts}((%rxs %txs) (seq %rx {tx}))\n(%tc (bedrock tx_close %txs))\n(%rc (bedrock rx_close %rxs))\n{}",
        results(
            &layout,
            &[
                Some("%s1"),
                Some("%tc"),
                Some("%rc"),
                Some(&errs[report[0]]),
                Some(&errs[report[1]]),
                Some(&errs[report[2]]),
            ]
        )
    );
    chan_root("sched", "(%s (cap sched))", &layout, pc_fail(), &body)
}

#[test]
fn a_send_past_the_message_budget_is_enobufs() {
    // MAX_QUEUED_MSGS one-byte messages fit; the next does not.
    let msgs: Vec<String> = (0..=MAX_QUEUED_MSGS).map(|_| "01".to_string()).collect();
    let root = queue_limit_program(&msgs, [0, MAX_QUEUED_MSGS - 1, MAX_QUEUED_MSGS]);
    let run = run_dev(&root, &[], &[EArg::Cap(ERes::Sched)], 10_000);
    let r = run.res.unwrap();
    assert_eq!(int(&r[3]), 0);
    assert_eq!(int(&r[4]), 0, "the last message that fits");
    assert_eq!(int(&r[5]), ENOBUFS, "one more than MAX_QUEUED_MSGS");
}

#[test]
fn a_send_past_the_byte_budget_is_enobufs() {
    let hex_of = |n: usize| "ab".repeat(n);
    // 200 + 200 queued; a message that would make CHAN_QUEUE_BYTES + 1 is refused (and takes
    // nothing), one that fills the budget exactly is accepted.
    let rest = CHAN_QUEUE_BYTES - 400;
    let msgs = vec![hex_of(200), hex_of(200), hex_of(rest + 1), hex_of(rest)];
    let root = queue_limit_program(&msgs, [1, 2, 3]);
    let run = run_dev(&root, &[], &[EArg::Cap(ERes::Sched)], 10_000);
    let r = run.res.unwrap();
    assert_eq!(int(&r[3]), 0, "second message: 400 bytes queued");
    assert_eq!(int(&r[4]), ENOBUFS, "one byte over the budget");
    assert_eq!(int(&r[5]), 0, "exactly the budget fits");
}

#[test]
fn spawn_past_max_tasks_is_eagain_and_hands_the_arguments_back() {
    let id = "(program [] ((%n i64)) -> (i64)\n  (results %n))".to_string();
    let spawns = MAX_TASKS + 1;
    let sum_ty = "(sum () (i64 i64))";
    let mut body = String::new();
    let mut s = "%s".to_string();
    let mut names = Vec::new();
    for i in 0..spawns {
        body.push_str(&format!(
            "(%n{i} (const i64 {}))\n((%s{i} %sp{i}) (spawn #{} [] (i64) {s} %n{i}))\n",
            100 + i,
            hex(&id)
        ));
        s = format!("%s{i}");
        names.push(format!("%sp{i}"));
    }
    let tys = vec![sum_ty; spawns].join(" ");
    let root = format!(
        "(program [sched] ((%s (cap sched))) -> ((cap sched) {tys})\n{body}(results {s} {}))",
        names.join(" ")
    );
    let run = run_dev(&root, &[id], &[EArg::Cap(ERes::Sched)], 10_000);
    let r = run.res.unwrap();
    // The root takes one of the MAX_TASKS slots, so MAX_TASKS - 1 tasks are accepted.
    for i in 0..MAX_TASKS - 1 {
        assert_eq!(tag(&r[1 + i]), 0, "spawn {i} accepted");
    }
    for i in MAX_TASKS - 1..spawns {
        assert_eq!(tag(&r[1 + i]), 1, "spawn {i} refused");
        assert_eq!(
            fields(&r[1 + i]),
            vec![HostResult::I64(100 + i as i64), HostResult::I64(EAGAIN)],
            "the argument comes back with EAGAIN"
        );
    }
    assert!(run.host.failures.is_empty());
}

#[test]
fn a_receive_with_a_live_sender_and_nothing_to_wait_for_is_edeadlk() {
    let layout = layout_small();
    let (recv_stmts, rx_n, _gs, es) = recvs("%rx", 1);
    let body = format!(
        "{recv_stmts}(%tc (bedrock tx_close %tx))
(%rc (bedrock rx_close {rx_n}))
{}",
        results(
            &layout,
            &[
                Some("%s1"),
                Some("%tc"),
                Some("%rc"),
                Some(&es[0]),
                None,
                None
            ]
        )
    );
    let root = chan_root("sched", "(%s (cap sched))", &layout, pc_fail(), &body);
    let run = both(&root, &[], &[ResourceId::Sched]);
    // Nothing else can send (the root holds the only Tx and is the only task): released at once.
    assert_eq!(int(&run.res.unwrap()[3]), EDEADLK);
}

/// A task of the crossed pair: waits on its `Rx`, prints `label` + the errno it got, then
/// closes its ends (the `Tx` after the print, so the other side's wait is not ended early).
fn crossed_task(label: &str) -> String {
    format!(
        r#"(program [io sched] ((%rx (cap rx)) (%tx (cap tx)) (%o (cap stdout))) -> ((sum () ((cap rx) i64)) (sum () ((cap tx) i64)) (cap stdout))
  ((%rx1 %ok %g %e) (bedrock chan_recv %rx))
  (%es (prim i64_to_str %e))
  (%l (const str "{label}"))
  (%m (prim str_concat %l %es))
  (%o1 (bedrock stdout_write %o %m))
  ((%txs %o1s) (seq %tx %o1))
  (%c1 (bedrock rx_close %rx1))
  (%c2 (bedrock tx_close %txs))
  (results %c1 %c2 %o1s))"#
    )
}

/// Two channels and two tasks over them: A gets (rx of 1, tx of 2), B gets (rx of 2, tx of 1),
/// each with a stdout. The root holds nothing afterwards and finishes.
fn two_chan_root(a: &str, b: &str) -> String {
    let layout = vec![
        Slot::Cap("sched"),
        Slot::Sum(S_RTO),
        Slot::Sum(S_RTO),
        Slot::TxS,
        Slot::RxS,
        Slot::Wrap("stdout"),
        Slot::Wrap("stdout"),
    ];
    let o = outs(&layout, "t");
    let outer_fail = fail_arm(
        &layout,
        Fail {
            caps: &["%s1"],
            tx: &[],
            rx: &[],
            wraps: &[("stdout", "%out1"), ("stdout", "%out2")],
            ints: &[],
        },
    );
    let inner_fail = fail_arm(
        &layout,
        Fail {
            caps: &["%s2"],
            tx: &["%tx1"],
            rx: &["%rx1"],
            wraps: &[("stdout", "%out1"), ("stdout", "%out2")],
            ints: &[],
        },
    );
    let ok = format!(
        "((%s3 %pa) (spawn #{} [io sched] ((cap rx) (cap tx) (cap stdout)) %s2 %rx1 %tx2 %out1))
((%s4 %pb) (spawn #{} [io sched] ((cap rx) (cap tx) (cap stdout)) %s3 %rx2 %tx1 %out2))
{}",
        hex(a),
        hex(b),
        results(
            &layout,
            &[
                Some("%s4"),
                Some("%pa"),
                Some("%pb"),
                None,
                None,
                None,
                None
            ]
        )
    );
    let inner = format!(
        "((%s2 %ch2) (bedrock chan_new %s1))\n{}\n(results {o})",
        bind_match(&o, "%ch2", "%tx2 %rx2", &ok, "%cerr2", &inner_fail)
    );
    format!(
        "(program [io sched] ((%s (cap sched)) (%out1 (cap stdout)) (%out2 (cap stdout))) -> ({})\n ((%s1 %ch1) (bedrock chan_new %s))\n {}\n (results {o}))",
        types(&layout),
        bind_match(&o, "%ch1", "%tx1 %rx1", &inner, "%cerr1", &outer_fail)
    )
}

const ROOT_SCO: [ResourceId; 3] = [ResourceId::Sched, ResourceId::Stdout, ResourceId::Stdout];

#[test]
fn two_tasks_waiting_on_each_other_are_both_released_with_edeadlk() {
    let (a, b) = (crossed_task("A="), crossed_task("B="));
    let root = two_chan_root(&a, &b);
    // The root ends; A and B park in turn; nothing is ready and nothing is pending, so both
    // are released, in the order they parked. (Not a differential: std runs A inline at
    // `spawn`, A closes its Tx on the way out, and B then sees end of stream, `EPIPE`.)
    let eargs: Vec<EArg<'static>> = ROOT_SCO.iter().map(|r| earg(r.clone())).collect();
    let run = run_dev(&root, &[a, b], &eargs, 10_000);
    run.res.as_ref().unwrap();
    assert_eq!(run.host.lines, vec!["A=35", "B=35"]);
    assert!(run.host.failures.is_empty(), "{:?}", run.host.failures);
}

// ---- timers ----------------------------------------------------------------------------------

fn layout_timer() -> Vec<Slot> {
    vec![
        Slot::Cap("sched"),
        Slot::Cap("mono"),
        Slot::TxS,
        Slot::TxS,
        Slot::RxS,
        Slot::I64,
        Slot::Bytes,
        Slot::Bytes,
    ]
}

const TIMER_PARAMS: &str = "(%s (cap sched)) (%m (cap mono))";
const TIMER_ARGS: [ResourceId; 2] = [ResourceId::Sched, ResourceId::Mono];

fn timer_fail<'a>() -> Fail<'a> {
    Fail {
        caps: &["%s1", "%m"],
        tx: &[],
        rx: &[],
        wraps: &[],
        ints: &["%cerr"],
    }
}

/// Select by fan-in with a timeout: the root dups the channel's `Tx`, aims a timer of `ms` at
/// one copy, hands the other to a worker that sends "w" and closes, then receives three times:
/// the worker's message, the timer's "t", end of stream (the fired timer closed its copy).
fn fan_in_timeout_root(ms: i64) -> (String, String) {
    let layout = layout_timer();
    let worker = sender(&[b"w"]);
    let (recv_stmts, rx_n, gs, es) = recvs("%rx_s", 3);
    let o = outs(&layout, "q");
    let fail_send = fail_arm(
        &layout,
        Fail {
            caps: &["%s1", "%m1"],
            tx: &["%txo1", "%tb"],
            rx: &["%rx"],
            wraps: &[],
            ints: &["%er"],
        },
    );
    let go = format!(
        "((%s2 %sp) (spawn #{} [sched] ((cap tx)) %s1 %txo1))
((%rx_s %s2s %sps %m1s) (seq %rx %s2 %sp %m1))
{recv_stmts}
(%rc (bedrock rx_close {rx_n}))
{}",
        hex(&worker),
        results(
            &layout,
            &[
                Some("%s2s"),
                Some("%m1s"),
                Some("%sps"),
                None,
                Some("%rc"),
                Some(&es[2]),
                Some(&gs[0]),
                Some(&gs[1]),
            ]
        )
    );
    let rest = format!(
        "(%ms (const i64 {ms}))
(%tick (const bytes #x\"74\"))
((%m1 %ar) (bedrock chan_send_after %m %ms %tick %tdup1))
{}
(results {o})",
        bind_match(&o, "%ar", "", &go, "%tb %er", &fail_send)
    );
    let body = dup_then(
        &layout,
        1,
        "%tx",
        &rest,
        (&["%txo1"], &["%rx"]),
        &["%s1", "%m"],
    );
    (
        chan_root("sched clock", TIMER_PARAMS, &layout, timer_fail(), &body),
        worker,
    )
}

#[test]
fn a_timeout_beats_a_silent_sender_by_fan_in_and_idles_for_it() {
    let (root, worker) = fan_in_timeout_root(250);
    // The same program on std agrees (the fake clock there is advanced by the receive).
    let both_run = both(&root, std::slice::from_ref(&worker), &TIMER_ARGS);
    let r = both_run.res.unwrap();
    assert_eq!(bytes(&r[6]), b"w");
    assert_eq!(bytes(&r[7]), b"t");
    assert_eq!(int(&r[5]), EPIPE, "the fired timer closed its Tx");
    // On the device the worker's message is queued first; the root's second receive parks with
    // only the timer left, and the VM idles until the timer's due time: armed at 7 ns, 250 ms.
    let host = DevHost {
        now_ns: 7,
        ..DevHost::default()
    };
    let eargs = [EArg::Cap(ERes::Sched), EArg::Cap(ERes::Mono)];
    let run = run_dev_in::<2048>(&root, std::slice::from_ref(&worker), &eargs, 10_000, host);
    run.res.as_ref().unwrap();
    assert_eq!(run.host.idled, vec![7 + 250_000_000]);
    assert_eq!(run.host.now_ns, 7 + 250_000_000);

    // Idling is not fuel: the least fuel that runs the program is the same however long the
    // timer is, and it is far below a count of the wait.
    let min_fuel = |ms: i64| {
        let (root, worker) = fan_in_timeout_root(ms);
        (0..50)
            .find(|&f| {
                run_dev(&root, std::slice::from_ref(&worker), &eargs, f)
                    .res
                    .is_ok()
            })
            .expect("runs on a few units of fuel")
    };
    assert_eq!(min_fuel(250), min_fuel(3_000_000));
    let long = run_dev(&fan_in_timeout_root(3_000_000).0, &[worker], &eargs, 50);
    assert_eq!(long.host.idled, vec![3_000_000 * 1_000_000]);
}

/// `ms`-delayed timer onto the root's own only `Tx`; `arm0` runs when the timer was accepted.
fn lone_timer_root(ms: i64, mode: &str) -> String {
    let layout = layout_timer();
    let o = outs(&layout, "q");
    let fail = fail_arm(
        &layout,
        Fail {
            caps: &["%s1", "%m1"],
            tx: &["%t3"],
            rx: &["%rx"],
            wraps: &[],
            ints: &["%er"],
        },
    );
    let arm0 = match mode {
        // Receive: the timer's message, then end of stream.
        "recv" => {
            let (recv_stmts, rx_n, gs, es) = recvs("%rx", 2);
            format!(
                "{recv_stmts}(%rc (bedrock rx_close {rx_n}))\n{}",
                results(
                    &layout,
                    &[
                        Some("%s1"),
                        Some("%m1"),
                        None,
                        None,
                        Some("%rc"),
                        Some(&es[1]),
                        Some(&gs[0]),
                        None,
                    ]
                )
            )
        }
        // Never receive: the run ends with the timer still pending.
        _ => format!(
            "(%rc (bedrock rx_close %rx))\n{}",
            results(
                &layout,
                &[
                    Some("%s1"),
                    Some("%m1"),
                    None,
                    None,
                    Some("%rc"),
                    None,
                    None,
                    None,
                ]
            )
        ),
    };
    format!(
        "(program [sched clock] ({TIMER_PARAMS}) -> ({})
 ((%s1 %ch) (bedrock chan_new %s))
 {}
 (results {o}))",
        types(&layout),
        bind_match(
            &o,
            "%ch",
            "%tx %rx",
            &format!(
                "(%ms (const i64 {ms}))
(%tick (const bytes #x\"74\"))
((%m1 %ar) (bedrock chan_send_after %m %ms %tick %tx))
{}
(results {o})",
                bind_match(&o, "%ar", "", &arm0, "%t3 %er", &fail)
            ),
            "%cerr",
            &fail_arm(&layout, timer_fail_ref())
        )
    )
}

fn timer_fail_ref<'a>() -> Fail<'a> {
    timer_fail()
}

#[test]
fn a_pending_timer_is_a_sender_so_the_wait_is_not_a_deadlock() {
    let root = lone_timer_root(5, "recv");
    // The only Tx is inside the timer. Without the timer rule the root's first receive would be
    // released with EDEADLK; instead the VM idles until it fires, and the second receive sees
    // the stream end.
    let run = both(&root, &[], &TIMER_ARGS);
    let r = run.res.unwrap();
    assert_eq!(bytes(&r[6]), b"t");
    assert_eq!(int(&r[5]), EPIPE);
    let eargs = [EArg::Cap(ERes::Sched), EArg::Cap(ERes::Mono)];
    let run = run_dev(&root, &[], &eargs, 100);
    assert_eq!(run.host.idled, vec![5_000_000]);
}

#[test]
fn timers_still_pending_when_the_run_ends_are_dropped() {
    let root = lone_timer_root(60_000, "drop");
    let eargs = [EArg::Cap(ERes::Sched), EArg::Cap(ERes::Mono)];
    let run = run_dev(&root, &[], &eargs, 100);
    run.res.as_ref().expect("the run ends");
    assert!(
        run.host.idled.is_empty(),
        "nobody waited for a dropped timer"
    );
}

#[test]
fn a_negative_delay_is_einval_and_hands_the_tx_back() {
    let root = lone_timer_root(-1, "recv");
    let eargs = [EArg::Cap(ERes::Sched), EArg::Cap(ERes::Mono)];
    let run = run_dev(&root, &[], &eargs, 100);
    let r = run.res.unwrap();
    // The failure arm of the hand-off sum returned the Tx (which the program closed).
    assert_eq!(tag(&r[2]), 0, "the returned Tx closed cleanly");
    assert_eq!(int(&r[5]), EINVAL);
    assert!(run.host.idled.is_empty());
}

// ---- fuel, failure, memory -------------------------------------------------------------------

#[test]
fn fuel_is_one_counter_for_every_task() {
    const LOOP: &str = "(%r (theta ((%i i64 %zz)) (%one (const i64 1)) (%j (prim add %i %one)) (%lim (const i64 60)) (%c (prim lt %j %lim)) (results %c %j)))";
    let burner = format!(
        "(program [sched] ((%tx (cap tx))) -> ((sum () ((cap tx) i64)) i64)
  (%zz (const i64 0))
  {LOOP}
  (%m (const bytes #x\"78\"))
  ((%t1 %k %e) (bedrock chan_send %tx %m))
  (%z (bedrock tx_close %t1))
  (results %z %r))"
    );
    let layout = vec![
        Slot::Cap("sched"),
        Slot::TxS,
        Slot::RxS,
        Slot::I64,
        Slot::Bytes,
    ];
    let (recv_stmts, rx_n, gs, _es) = recvs("%rx_s", 1);
    let body = format!(
        "((%s2 %sp) (spawn #{} [sched] ((cap tx)) %s1 %tx))
((%rx_s %s2s %sps) (seq %rx %s2 %sp))
{recv_stmts}(%z0 (const i64 0))
((%zz %rxd) (seq %z0 {rx_n}))
{}
(%rc (bedrock rx_close %rxd))
{}",
        hex(&burner),
        LOOP.replace("(%r (theta", "(%rr (theta"),
        results(
            &layout,
            &[
                Some("%s2s"),
                Some("%sps"),
                Some("%rc"),
                Some("%rr"),
                Some(&gs[0])
            ]
        )
    );
    let root = chan_root(
        "sched",
        "(%s (cap sched))",
        &layout,
        Fail {
            caps: &["%s1"],
            tx: &[],
            rx: &[],
            wraps: &[],
            ints: &["%cerr"],
        },
        &body,
    );
    let eargs = [EArg::Cap(ERes::Sched)];
    let libs = [burner];
    // 1 (spawn) + 60 (the task's loop) + 60 (the root's loop), at least: both are charged to
    // the same counter, in whatever order they run.
    let min = (0..400u64)
        .find(|&f| run_dev(&root, &libs, &eargs, f).res.is_ok())
        .expect("runs");
    assert!((121..=130).contains(&min), "least fuel {min}");
    // 100 units would do for either loop alone (std gives the task its own copy of what is
    // left, and succeeds), but not for both together: the root runs out after the task ran.
    let short = run_dev(&root, &libs, &eargs, 100);
    assert!(
        matches!(short.res, Err(EmbedError::OutOfFuel { .. })),
        "{:?}",
        short.res
    );
    let (std_res, _) = run_std(&root, &libs, vec![HostArg::Cap(ResourceId::Sched)], 100);
    assert!(std_res.is_ok(), "std: each task has its own copy");
}

const BAD_CALL: &str =
    "(call #9999999999999999999999999999999999999999999999999999999999999999 [] (i64) -> (i64) %z)";

#[test]
fn a_failed_task_gives_back_its_caps_so_its_channel_ends() {
    let failer = format!(
        "(program [sched] ((%tx (cap tx))) -> ((cap tx) i64)
  (%z (const i64 1))
  (%r {BAD_CALL})
  (results %tx %r))"
    );
    let layout = vec![Slot::Cap("sched"), Slot::TxS, Slot::RxS, Slot::I64];
    let (recv_stmts, rx_n, _gs, es) = recvs("%rx_s", 1);
    let body = format!(
        "((%s2 %sp) (spawn #{} [sched] ((cap tx)) %s1 %tx))
((%rx_s %s2s %sps) (seq %rx %s2 %sp))
{recv_stmts}(%rc (bedrock rx_close {rx_n}))
{}",
        hex(&failer),
        results(
            &layout,
            &[Some("%s2s"), Some("%sps"), Some("%rc"), Some(&es[0])]
        )
    );
    let root = chan_root(
        "sched",
        "(%s (cap sched))",
        &layout,
        Fail {
            caps: &["%s1"],
            tx: &[],
            rx: &[],
            wraps: &[],
            ints: &["%cerr"],
        },
        &body,
    );
    let run = run_dev(&root, &[failer], &[EArg::Cap(ERes::Sched)], 1_000);
    // The root parks (the task holds the only Tx); the task fails at its call; its Tx is
    // reclaimed, i.e. closed, which ends the stream for the root: EPIPE, not EDEADLK. The run
    // still passes the root's conservation check (the ledger is exact).
    let r = run.res.as_ref().unwrap();
    assert_eq!(int(&r[3]), EPIPE);
    assert!(matches!(
        run.host.failures[..],
        [(0, EmbedError::CalleeNotFound)]
    ));
}

/// One end of a ping-pong over two channels. `first` sends the seed before receiving; each side
/// receives three times, appending its mark to what it got and sending it back, and prints the
/// last message it received.
fn pinger(label: &str, mark: u8, first: bool) -> String {
    let seed: String = b"seed-0123456789-abcdefghij"
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut s = String::from(
        "(program [io sched] ((%rx (cap rx)) (%tx (cap tx)) (%o (cap stdout))) -> ((sum () ((cap rx) i64)) (sum () ((cap tx) i64)) (cap stdout))\n",
    );
    s.push_str(&format!("  (%mark (const bytes #x\"{mark:02x}\"))\n"));
    let (mut rx, mut tx) = ("%rx".to_string(), "%tx".to_string());
    if first {
        s.push_str(&format!(
            "  (%seed (const bytes #x\"{seed}\"))\n  ((%tx0 %k0 %e0) (bedrock chan_send {tx} %seed))\n  ((%rx0 %tx0s) (seq {rx} %tx0))\n"
        ));
        (rx, tx) = ("%rx0".to_string(), "%tx0s".to_string());
    }
    let mut last = String::new();
    for i in 1..=3 {
        s.push_str(&format!(
            "  ((%rx{i} %ok{i} %g{i} %er{i}) (bedrock chan_recv {rx}))\n"
        ));
        last = format!("%g{i}");
        rx = format!("%rx{i}");
        // The last receive of the side that does not go first still answers (its partner's last
        // receive needs it); the first side's last receive is the end of the exchange.
        if i < 3 || !first {
            s.push_str(&format!(
                "  (%m{i} (prim bytes_concat %g{i} %mark))\n  ((%t{i} %sk{i} %se{i}) (bedrock chan_send {tx} %m{i}))\n  ((%rxs{i} %ts{i}) (seq {rx} %t{i}))\n"
            ));
            rx = format!("%rxs{i}");
            tx = format!("%ts{i}");
        }
    }
    s.push_str(&format!(
        "  ((%okk %str) (prim str_from_bytes {last}))
  (%l (const str \"{label}\"))
  (%line (prim str_concat %l %str))
  (%o1 (bedrock stdout_write %o %line))
  ((%txf %o1s) (seq {tx} %o1))
  (%c1 (bedrock rx_close {rx}))
  (%c2 (bedrock tx_close %txf))
  (results %c1 %c2 %o1s))"
    ));
    s
}

#[test]
fn two_tasks_interleaving_their_arena_use_never_see_each_others_bytes() {
    // `two_chan_root(a, b)`: a receives on channel 1 and sends on 2; b the other way round.
    // So b (the `first` side, "P") sends the seed, and a ("Q") answers it.
    let q = pinger("Q:", b'Q', false);
    let p = pinger("P:", b'P', true);
    let root = two_chan_root(&q, &p);
    let eargs: Vec<EArg<'static>> = ROOT_SCO.iter().map(|r| earg(r.clone())).collect();
    let run = run_dev(&root, &[q, p], &eargs, 10_000);
    run.res.as_ref().unwrap();
    assert!(run.host.failures.is_empty(), "{:?}", run.host.failures);
    // The seed grows by one mark per hop and every task allocates between parking and waking:
    // P:   seed        ->(Q)-> seed Q  ->(P)-> seed QP  ->(Q)-> seed QPQ -> (P) ->
    //                                                  Q reads (seed QPQP), P reads (seed QPQPQ)
    assert_eq!(
        run.host.lines,
        vec![
            "Q:seed-0123456789-abcdefghijQPQP",
            "P:seed-0123456789-abcdefghijQPQPQ"
        ]
    );
}

#[test]
fn a_task_that_outgrows_its_arena_slice_fails_alone_and_cleanly() {
    let hog = "(program [] ((%n i64)) -> (i64 str)
  (%a (const str \"0123456789012345678901234567890123456789\"))
  (%b (prim str_concat %a %a))
  (%c (prim str_concat %b %b))
  (results %n %c))"
        .to_string();
    let printer = r#"(program [io] ((%o (cap stdout)) (%n i64)) -> ((cap stdout))
  (%m (const str "ok"))
  (%o1 (bedrock stdout_write %o %m))
  (results %o1))"#
        .to_string();
    let root = format!(
        "(program [io sched] ((%s (cap sched)) (%o (cap stdout))) -> ((cap sched) (sum () (i64 i64)) (sum () ((cap stdout) i64 i64)))
  (%n (const i64 1))
  ((%s1 %sp1) (spawn #{} [] (i64) %s %n))
  ((%s2 %sp2) (spawn #{} [io] ((cap stdout) i64) %s1 %o %n))
  (results %s2 %sp1 %sp2))",
        hex(&hog),
        hex(&printer)
    );
    // 1 KiB of arena: 128 bytes per task. The hog needs 80 + 160.
    let eargs = [EArg::Cap(ERes::Sched), EArg::Cap(ERes::Stdout)];
    let run = run_dev_in::<1024>(&root, &[hog, printer], &eargs, 1_000, DevHost::default());
    run.res.as_ref().unwrap();
    assert!(
        matches!(
            run.host.failures[..],
            [(0, EmbedError::StringArenaOverflow { .. })]
        ),
        "{:?}",
        run.host.failures
    );
    assert_eq!(run.host.lines, vec!["ok"], "the other task is untouched");
}

// ---- long-running loops in bounded memory ----------------------------------------------------

/// Runs on the default `<128, 1024>` scratch (a task gets 16 registers and 128 bytes of arena).
fn run_small(root: &str, libs: &[String], eargs: &[EArg<'_>], fuel: u64) -> Run {
    let lib_bytes: Vec<Vec<u8>> = libs.iter().map(|s| exec_bytes(s)).collect();
    let xips: Vec<XipImage<'_>> = lib_bytes
        .iter()
        .map(|b| XipImage::validate(b, u64::MAX).expect("embed accepts the library image"))
        .collect();
    let bytes = exec_bytes(root);
    let xip = XipImage::validate(&bytes, u64::MAX).expect("embed accepts the root image");
    let mut scratch: VmScratch<128, 1024> = VmScratch::new();
    let mut host = DevHost::default();
    let res = embed_exec(
        &xip,
        eargs,
        &mut host,
        &SliceResolver(&xips),
        &mut scratch,
        fuel,
    )
    .map(|outs| embed_outputs_to_host(&xip, &outs).expect("outputs convert"));
    Run { res, host }
}

#[test]
fn a_theta_that_builds_bytes_every_iteration_runs_in_bounded_memory() {
    // 48 bytes of arena per iteration, 10,000 iterations, 16 live: the arena is compacted at
    // the back-edge whenever less than half of it is free. The slice rotates the bytes by 8
    // each time, so the value is checkable.
    let root = r#"(program [] () -> (i64 bytes)
  (%z (const i64 0))
  (%b0 (const bytes #x"000102030405060708090a0b0c0d0e0f"))
  ((%n %acc)
    (theta ((%i i64 %z) (%a bytes %b0))
      (%k1 (const i64 1))
      (%cat (prim bytes_concat %a %a))
      (%s8 (const i64 8))
      (%s16 (const i64 16))
      ((%ok %sl) (prim bytes_slice %cat %s8 %s16))
      (%j (prim add %i %k1))
      (%lim (const i64 10000))
      (%c (prim lt %j %lim))
      (results %c %j %sl)))
  (results %n %acc))"#;
    let run = run_small(root, &[], &[], 1_000_000);
    let (std_res, _) = run_std(root, &[], vec![], 1_000_000);
    let got = run.res.expect("runs forever in bounded memory");
    assert_eq!(got, std_res.unwrap());
    assert_eq!(int(&got[0]), 10_000);
    // 10,000 is even, so the 8-byte rotation has come all the way round.
    assert_eq!(bytes(&got[1]), (0u8..16).collect::<Vec<_>>());
}

#[test]
fn a_task_receiving_ten_thousand_messages_runs_in_bounded_memory() {
    let msg: String = (0..32u8).map(|b| format!("{:02x}", b ^ 0x5a)).collect();
    let consumer = r#"(program [io sched] ((%rx (cap rx)) (%tx (cap tx)) (%o (cap stdout))) -> ((sum () ((cap rx) i64)) (sum () ((cap tx) i64)) (cap stdout))
  (%z (const i64 0))
  ((%rxf %txf %n)
    (theta ((%r (cap rx) %rx) (%t (cap tx) %tx) (%i i64 %z))
      ((%r1 %ok %g %e) (bedrock chan_recv %r))
      ((%t1 %sk %se) (bedrock chan_send %t %g))
      (%k1 (const i64 1))
      (%j (prim add %i %k1))
      (results %ok %r1 %t1 %j)))
  (%ns (prim i64_to_str %n))
  (%l (const str "n="))
  (%line (prim str_concat %l %ns))
  (%o1 (bedrock stdout_write %o %line))
  (%c1 (bedrock rx_close %rxf))
  (%c2 (bedrock tx_close %txf))
  (results %c1 %c2 %o1))"#
        .to_string();
    // The producer sends a message, waits for it to be echoed back (so the queue never fills),
    // and stops early if an echo is not the message.
    let producer = format!(
        r#"(program [io sched] ((%rx (cap rx)) (%tx (cap tx)) (%o (cap stdout))) -> ((sum () ((cap rx) i64)) (sum () ((cap tx) i64)) (cap stdout))
  (%z (const i64 0))
  ((%rxf %txf %n)
    (theta ((%r (cap rx) %rx) (%t (cap tx) %tx) (%i i64 %z))
      (%msg (const bytes #x"{msg}"))
      (%lim (const i64 10000))
      ((%t1 %sk %se) (bedrock chan_send %t %msg))
      ((%r0 %t2) (seq %r %t1))
      ((%r1 %ok %g %e) (bedrock chan_recv %r0))
      (%k1 (const i64 1))
      (%j (prim add %i %k1))
      (%c0 (prim lt %j %lim))
      (%same (prim bytes_eq %g %msg))
      (%c (prim and %c0 %same))
      (results %c %r1 %t2 %j)))
  (%c1 (bedrock rx_close %rxf))
  (%c2 (bedrock tx_close %txf))
  (results %c1 %c2 %o))"#
    );
    let root = two_chan_root(&consumer, &producer);
    let eargs = [
        EArg::Cap(ERes::Sched),
        EArg::Cap(ERes::Stdout),
        EArg::Cap(ERes::Stdout),
    ];
    let run = run_small(&root, &[consumer, producer], &eargs, 10_000_000);
    run.res.as_ref().expect("the run ends");
    assert!(run.host.failures.is_empty(), "{:?}", run.host.failures);
    // Every one of the 10,000 messages came back intact, and the consumer then saw the end of
    // the stream: 10,001 receives.
    assert_eq!(run.host.lines, vec!["n=10001"]);
}

#[test]
fn a_theta_that_builds_sums_holding_bytes_keeps_them_across_compaction() {
    // Each iteration unpacks the loop-carried sum, rebuilds one around a fresh bytes value
    // (new sum-pool block and new arena bytes, the old ones garbage), and counts; 10,000
    // iterations on 64 sum-pool slots and 1 KiB of arena. The bytes inside must survive every
    // move: a final 16-byte value rotated by 8 an even number of times.
    let root = r#"(program [] () -> (i64 bytes)
  (%z (const i64 0))
  (%b0 (const bytes #x"000102030405060708090a0b0c0d0e0f"))
  (%s0 (inject (sum (bytes) (i64)) 0 %b0))
  ((%n %sf)
    (theta ((%i i64 %z) (%s (sum (bytes) (i64)) %s0))
      (%k1 (const i64 1))
      (%s1
        (match %s
          (arm 0 (%a)
            (%cat (prim bytes_concat %a %a))
            (%s8 (const i64 8))
            (%s16 (const i64 16))
            ((%ok %sl) (prim bytes_slice %cat %s8 %s16))
            (%r (inject (sum (bytes) (i64)) 0 %sl))
            (results %r))
          (arm 1 (%x)
            (%e (const bytes #x""))
            (%r (inject (sum (bytes) (i64)) 0 %e))
            (results %r))))
      (%j (prim add %i %k1))
      (%lim (const i64 10000))
      (%c (prim lt %j %lim))
      (results %c %j %s1)))
  (%out
    (match %sf
      (arm 0 (%a) (results %a))
      (arm 1 (%x) (%e (const bytes #x"")) (results %e))))
  (results %n %out))"#;
    let run = run_small(root, &[], &[], 1_000_000);
    let (std_res, _) = run_std(root, &[], vec![], 1_000_000);
    let got = run.res.expect("bounded memory");
    assert_eq!(got, std_res.unwrap());
    assert_eq!(bytes(&got[1]), (0u8..16).collect::<Vec<_>>());
}
