//! v0.14 phase 3b: `chan_send_after_t` and the typed watchers (`gpio_watch_t`, `touch_watch_t`,
//! `stdin_watch_t`) on the `#![no_std]` VM, driven by a test host that scripts events through
//! `EmbedHost::poll_event` on a fake monotonic clock. The spec's event loop runs on the device
//! and, with the equivalent script, on interp/BIRC over `RecordingHost`; the counts must match.

use std::collections::{HashMap, VecDeque};

use binaric::bytecode::{compile_to_bytecode, vm_exec};
use binaric::embed_demo::embed_outputs_to_host;
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::interp::{HostArg, HostResult, InterpError, RecordingHost, SubgraphResolver};
use binaric::ir::{ResourceId, SubgraphHash};
use binaric::sexpr::parse_program;
use binaric_embed::{
    vm_exec as embed_exec, DeviceEvent, EmbedError, EmbedHost, HostArg as EArg, ResourceId as ERes,
    SliceResolver, VmScratch, XipImage, STDIN_EVENT_BYTES,
};

const EBUSY: i64 = 16;
const EINVAL: i64 = 22;
const ENOSYS: i64 = 38;

const T: &str = "(sum (bool i64) (i64 i64 i64) ())";

// ---- the test host ---------------------------------------------------------------------------

/// A device host with a fake monotonic clock and a script of events, each due at a time.
/// `poll_event` hands out the events that are due; `idle_until` plays the world: it moves the
/// clock to the next event (returning early, as the contract allows) or to the deadline.
struct EvHost {
    now_ns: i64,
    /// `(due_ns, event)` in order; one is available once `now_ns >= due_ns`.
    script: VecDeque<(i64, DeviceEvent)>,
    /// A paced script: `idle_until` makes the next event due now (one per idle), so a receiver
    /// is never overrun. Used by the long run.
    paced: bool,
    /// Events held back until this many `poll_event` calls have been made.
    gate_polls: u32,
    polls: u32,
    has_gpio: bool,
    has_touch: bool,
    has_stdin: bool,
    watched_gpio: Vec<(u16, u8)>,
    unwatched_gpio: Vec<u16>,
    watched_touch: Vec<u16>,
    unwatched_touch: Vec<u16>,
    watch_stdin: u32,
    unwatched_stdin: u32,
    idles: Vec<i64>,
    stdin_reads: u32,
    closed: Vec<ERes>,
    reclaimed: Vec<ERes>,
}

impl EvHost {
    fn new() -> Self {
        EvHost {
            now_ns: 0,
            script: VecDeque::new(),
            paced: false,
            gate_polls: 0,
            polls: 0,
            has_gpio: true,
            has_touch: true,
            has_stdin: true,
            watched_gpio: vec![],
            unwatched_gpio: vec![],
            watched_touch: vec![],
            unwatched_touch: vec![],
            watch_stdin: 0,
            unwatched_stdin: 0,
            idles: vec![],
            stdin_reads: 0,
            closed: vec![],
            reclaimed: vec![],
        }
    }

    fn gpio(&mut self, due_ms: i64, pin: u16, level: bool, mono_ns: i64) {
        self.script.push_back((
            due_ms * 1_000_000,
            DeviceEvent::Gpio {
                pin,
                level,
                mono_ns,
            },
        ));
    }

    fn touch(&mut self, due_ms: i64, panel: u16, count: i64, x: i64, y: i64) {
        self.script.push_back((
            due_ms * 1_000_000,
            DeviceEvent::Touch { panel, count, x, y },
        ));
    }

    fn stdin(&mut self, due_ms: i64, bytes: &[u8]) {
        let mut data = [0u8; STDIN_EVENT_BYTES];
        data[..bytes.len()].copy_from_slice(bytes);
        self.script.push_back((
            due_ms * 1_000_000,
            DeviceEvent::Stdin {
                len: bytes.len() as u8,
                data,
            },
        ));
    }
}

impl EmbedHost for EvHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        self.now_ns / 1_000_000
    }
    fn mono_now_ns(&mut self) -> i64 {
        self.now_ns
    }
    fn stream_read(&mut self, _max: i64, _out: &mut [u8]) -> (bool, usize, i64) {
        self.stdin_reads += 1;
        (true, 0, 0)
    }
    fn cap_close(&mut self, resource: ERes, _tok: u64) -> (bool, i64) {
        self.closed.push(resource);
        (true, 0)
    }
    fn reclaim(&mut self, resource: ERes, _tok: u64) {
        self.reclaimed.push(resource);
    }
    fn watch_gpio(&mut self, pin: u16, edge: u8) -> Result<(), i64> {
        if !self.has_gpio {
            return Err(ENOSYS);
        }
        self.watched_gpio.push((pin, edge));
        Ok(())
    }
    fn watch_touch(&mut self, panel: u16) -> Result<(), i64> {
        if !self.has_touch {
            return Err(ENOSYS);
        }
        self.watched_touch.push(panel);
        Ok(())
    }
    fn watch_stdin(&mut self) -> Result<(), i64> {
        if !self.has_stdin {
            return Err(ENOSYS);
        }
        self.watch_stdin += 1;
        Ok(())
    }
    fn unwatch_gpio(&mut self, pin: u16) {
        self.unwatched_gpio.push(pin);
    }
    fn unwatch_touch(&mut self, panel: u16) {
        self.unwatched_touch.push(panel);
    }
    fn unwatch_stdin(&mut self) {
        self.unwatched_stdin += 1;
    }
    fn poll_event(&mut self) -> Option<DeviceEvent> {
        self.polls += 1;
        if self.polls <= self.gate_polls {
            return None;
        }
        match self.script.front() {
            Some((due, _)) if *due <= self.now_ns => self.script.pop_front().map(|(_, e)| e),
            _ => None,
        }
    }
    fn idle_until(&mut self, deadline_ns: i64) {
        self.idles.push(deadline_ns);
        assert!(self.idles.len() < 100_000, "idling forever");
        if self.paced {
            if let Some(front) = self.script.front_mut() {
                front.0 = self.now_ns;
                return;
            }
        }
        match self.script.front() {
            Some((due, _)) if *due <= deadline_ns => self.now_ns = self.now_ns.max(*due),
            _ => {
                assert!(
                    deadline_ns != i64::MAX,
                    "idle_until(i64::MAX) with no event left would never return"
                );
                self.now_ns = self.now_ns.max(deadline_ns);
            }
        }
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

/// Runs `root` (with subgraphs `libs`) on the device VM against `host`.
fn run_in<const REGS: usize, const STR: usize>(
    root: &str,
    libs: &[&str],
    eargs: &[EArg<'_>],
    host: &mut EvHost,
    fuel: u64,
) -> Result<Vec<HostResult>, EmbedError> {
    let lib_bytes: Vec<Vec<u8>> = libs.iter().map(|s| exec_bytes(s)).collect();
    let xips: Vec<XipImage<'_>> = lib_bytes
        .iter()
        .map(|b| XipImage::validate(b, u64::MAX).expect("embed accepts the library image"))
        .collect();
    let bytes = exec_bytes(root);
    let xip = XipImage::validate(&bytes, u64::MAX).expect("embed accepts the root image");
    let mut scratch: VmScratch<REGS, STR> = VmScratch::new();
    embed_exec(&xip, eargs, host, &SliceResolver(&xips), &mut scratch, fuel)
        .map(|outs| embed_outputs_to_host(&xip, &outs).expect("outputs convert"))
}

fn run(
    root: &str,
    libs: &[&str],
    eargs: &[EArg<'_>],
    host: &mut EvHost,
) -> Result<Vec<HostResult>, EmbedError> {
    run_in::<256, 2048>(root, libs, eargs, host, 1_000_000)
}

fn int(r: &HostResult) -> i64 {
    match r {
        HostResult::I64(v) => *v,
        o => panic!("not an i64: {o:?}"),
    }
}

fn bytes_of(r: &HostResult) -> Vec<u8> {
    match r {
        HostResult::Bytes(b) => b.clone(),
        o => panic!("not bytes: {o:?}"),
    }
}

// ---- the spec's event loop (copied from the 3a test) -----------------------------------------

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

fn loop_eargs(edge: i64, ms: i64) -> Vec<EArg<'static>> {
    vec![
        EArg::Cap(ERes::Sched),
        EArg::Cap(ERes::Pin(4)),
        EArg::Cap(ERes::Touch(0)),
        EArg::Cap(ERes::Mono),
        EArg::I64(edge),
        EArg::I64(ms),
    ]
}

fn loop_std_args(edge: i64, ms: i64) -> Vec<HostArg> {
    vec![
        HostArg::Cap(ResourceId::Sched),
        HostArg::Cap(ResourceId::Pin(4)),
        HostArg::Cap(ResourceId::Touch(0)),
        HostArg::Cap(ResourceId::Mono),
        HostArg::I64(edge),
        HostArg::I64(ms),
    ]
}

fn counts(r: &[HostResult]) -> (i64, i64, i64, i64) {
    (int(&r[4]), int(&r[5]), int(&r[6]), int(&r[7]))
}

fn is_ok_close(r: &HostResult) -> bool {
    matches!(r, HostResult::Sum { tag: 0, fields, .. } if fields.is_empty())
}

/// Pin 4: rise, fall, rise, fall; panel 0: down, up, down. All due at once, as the
/// `RecordingHost` script has them.
fn scripted() -> (EvHost, RecordingHost) {
    let mut d = EvHost::new();
    for (i, level) in [true, false, true, false].into_iter().enumerate() {
        d.gpio(0, 4, level, 100 * (i as i64 + 1));
    }
    d.touch(0, 0, 1, 10, 20);
    d.touch(0, 0, 0, 10, 20);
    d.touch(0, 0, 1, 30, 40);
    let mut s = RecordingHost::default();
    s.gpio_script.insert(
        4,
        VecDeque::from([(true, 100), (false, 200), (true, 300), (false, 400)]),
    );
    s.touch_script
        .insert(0, VecDeque::from([(1, 10, 20), (0, 10, 20), (1, 30, 40)]));
    (d, s)
}

fn std_run(src: &str, args: Vec<HostArg>, mut host: RecordingHost) -> Vec<HostResult> {
    let (r, _) = (
        vm_exec(
            &compile_to_bytecode(&commit(src)),
            args,
            &mut host,
            &Lib::default(),
            1_000_000,
        )
        .expect("std run"),
        (),
    );
    r
}

#[test]
fn the_event_loop_counts_scripted_events_by_arm_like_recording_host() {
    let src = event_loop_src();
    for (edge, want) in [(3, (4, 3, 1, 0)), (1, (2, 3, 1, 0)), (2, (2, 3, 1, 0))] {
        let (mut d, s) = scripted();
        let got = run(&src, &[], &loop_eargs(edge, 50), &mut d).expect("device run");
        let std = std_run(&src, loop_std_args(edge, 50), s);
        assert_eq!(counts(&got), want, "edge {edge}");
        assert_eq!(got, std, "device != std for edge {edge}");
        assert!(got[8..].iter().all(is_ok_close), "{:?}", &got[8..]);
        // The timer fired at its due time, after every event; every source is gone.
        assert_eq!(d.now_ns, 50_000_000);
        assert_eq!(d.watched_gpio, vec![(4, edge as u8)]);
        assert_eq!(d.watched_touch, vec![0]);
        // The receiver closed: the watchers were dropped and the host told to stop.
        assert_eq!(d.unwatched_gpio, vec![4]);
        assert_eq!(d.unwatched_touch, vec![0]);
        // Idled once, to the timer (not to MAX): the watchers' events were all there already.
        assert!(d.idles.contains(&50_000_000), "{:?}", d.idles);
    }
    // No events at all: just the timeout.
    let mut d = EvHost::new();
    let got = run(&src, &[], &loop_eargs(3, 5), &mut d).unwrap();
    assert_eq!(counts(&got), (0, 0, 1, 0));
    assert_eq!(
        got,
        std_run(&src, loop_std_args(3, 5), RecordingHost::default())
    );
}

#[test]
fn events_arrive_while_the_chip_idles_and_in_time_order() {
    // Events at 10, 20 and 30 ms with the timeout at 50: each is picked up by a poll after the
    // clock moved there. The loop does not need them all queued up front.
    let src = event_loop_src();
    let mut d = EvHost::new();
    d.gpio(10, 4, true, 10_000_000);
    d.touch(20, 0, 1, 5, 6);
    d.gpio(30, 4, false, 30_000_000);
    let got = run(&src, &[], &loop_eargs(3, 50), &mut d).unwrap();
    assert_eq!(counts(&got), (2, 1, 1, 0));
    assert_eq!(d.now_ns, 50_000_000);
    // Each rest was asked for until the timer; the host returned early at each event.
    assert_eq!(d.idles, vec![50_000_000; 4]);
}

#[test]
fn a_bad_edge_is_einval_the_tx_comes_back_and_nothing_is_watched() {
    let src = event_loop_src();
    for edge in [0, 4, -1] {
        let (mut d, s) = scripted();
        let got = run(&src, &[], &loop_eargs(edge, 50), &mut d).unwrap();
        assert_eq!(counts(&got), (0, 0, 0, EINVAL), "edge {edge}");
        assert!(got[8..].iter().all(is_ok_close), "{:?}", &got[8..]);
        assert_eq!(got, std_run(&src, loop_std_args(edge, 50), s));
        assert!(d.watched_gpio.is_empty() && d.watched_touch.is_empty());
        assert!(d.idles.is_empty(), "no source, so nothing to rest for");
    }
}

#[test]
fn a_host_without_the_source_answers_enosys_and_hands_the_tx_back() {
    let src = event_loop_src();
    let mut d = EvHost::new();
    d.has_gpio = false;
    let got = run(&src, &[], &loop_eargs(3, 50), &mut d).unwrap();
    assert_eq!(counts(&got), (0, 0, 0, ENOSYS));
    assert!(got[8..].iter().all(is_ok_close), "{:?}", &got[8..]);
    // Touch refused instead: the gpio watcher was already installed and is dropped with the
    // failure arm's receiver close.
    let mut d = EvHost::new();
    d.has_touch = false;
    let got = run(&src, &[], &loop_eargs(3, 50), &mut d).unwrap();
    assert_eq!(counts(&got), (0, 0, 0, ENOSYS));
    assert_eq!(d.watched_gpio, vec![(4, 3)]);
    assert_eq!(
        d.unwatched_gpio,
        vec![4],
        "dropped when the receiver closed"
    );
}

#[test]
fn a_negative_timer_is_einval_and_a_full_queue_drops_the_newest_events() {
    let src = event_loop_src();
    let mut d = EvHost::new();
    let got = run(&src, &[], &loop_eargs(3, -1), &mut d).unwrap();
    assert_eq!(counts(&got), (0, 0, 0, EINVAL));
    assert!(got[8..].iter().all(is_ok_close), "{:?}", &got[8..]);
    assert_eq!(
        d.unwatched_gpio,
        vec![4],
        "the watchers the failure arm left behind go with its receiver"
    );

    // 40 edges are reported at once: the queue holds MAX_QUEUED_MSGS (16) messages, so the
    // first 16 are queued, the 24 newest are dropped, and the program then sees its timeout.
    let mut d = EvHost::new();
    for i in 0..40 {
        d.gpio(0, 4, i % 2 == 0, i);
    }
    let got = run(&src, &[], &loop_eargs(3, 50), &mut d).unwrap();
    assert_eq!(counts(&got), (16, 0, 1, 0));
}

#[test]
fn ten_thousand_events_run_in_bounded_memory() {
    // One edge per rest: the host makes each due as the chip idles, the loop takes it, and so
    // on. The default scratch: 16 registers, 128 bytes of arena and 8 sum slots per task.
    let src = event_loop_src();
    let mut d = EvHost::new();
    d.paced = true;
    for i in 0..10_000 {
        d.gpio(0, 4, i % 2 == 0, i);
    }
    for e in d.script.iter_mut() {
        e.0 = i64::MAX; // only a rest makes the next one due
    }
    let got = run_in::<128, 1024>(&src, &[], &loop_eargs(3, 1_000_000), &mut d, 20_000_000)
        .expect("runs forever in bounded memory");
    assert_eq!(counts(&got), (10_000, 0, 1, 0));
    assert!(got[8..].iter().all(is_ok_close), "{:?}", &got[8..]);
}

// ---- one source at a time --------------------------------------------------------------------

fn dummy(ty: &str, name: &str) -> String {
    match ty {
        "i64" => format!("({name} (const i64 0))"),
        "bool" => format!("({name} (const bool false))"),
        "bytes" => format!("({name} (const bytes #x\"\"))"),
        other => panic!("no dummy for {other}"),
    }
}

/// One watcher on one channel, one receive. `rs` are the decoded fields of arm 0 (typed
/// names `%f0..`); the result is `(sched, source cap, fields.., err, ok, hand close, rx close)`.
/// A failed watcher gives `ok = false` with the closed `Tx` in the hand slot.
struct One<'a> {
    eff: &'a str,
    src_ty: &'a str,
    extra_param: &'a str,
    t: &'a str,
    watch: &'a str,
    rs: &'a [&'a str],
    /// Spawn this (no-arg, i64-result) worker before the receive.
    worker: Option<String>,
}

fn one(o: &One<'_>) -> String {
    let One {
        eff,
        src_ty,
        extra_param,
        t,
        watch,
        rs,
        worker,
    } = o;
    let txs = format!("(sum () ((cap (tx_t {t})) i64))");
    let rxs = format!("(sum () ((cap (rx_t {t})) i64))");
    let rty = rs.join(" ");
    let n = 6 + rs.len();
    let outs: Vec<String> = (0..n).map(|i| format!("%o{i}")).collect();
    let outs = outs.join(" ");
    let binds: Vec<String> = (0..rs.len()).map(|i| format!("%f{i}")).collect();
    let binds = binds.join(" ");
    let dummies: String = rs
        .iter()
        .enumerate()
        .map(|(i, ty)| dummy(ty, &format!("%g{i}")))
        .collect::<Vec<_>>()
        .join("\n        ");
    let gs: Vec<String> = (0..rs.len()).map(|i| format!("%g{i}")).collect();
    let gs = gs.join(" ");
    let (spawn, sfin) = match worker {
        Some(w) => (format!("((%s2 %sp) (spawn #{} [] () %s1))", hex(w)), "%s2"),
        None => (String::new(), "%s1"),
    };
    // On a failed `chan_new_t` everything is a dummy.
    let fail_dummies: String = rs
        .iter()
        .enumerate()
        .map(|(i, ty)| dummy(ty, &format!("%z{i}")))
        .collect::<Vec<_>>()
        .join("\n      ");
    let zs: Vec<String> = (0..rs.len()).map(|i| format!("%z{i}")).collect();
    let zs = zs.join(" ");
    format!(
        r#"(program [{eff}] ((%s (cap sched)) (%src {src_ty}) {extra_param}) -> ((cap sched) {src_ty} {rty} i64 bool {txs} {rxs})
  ((%s1 %ch) (typed chan_new_t {t} %s))
  (({outs}) (match %ch
    (arm 0 (%tx %rx)
      {spawn}
      ((%src1 %h) {watch})
      (%hc (match %h
        (arm 0 () (%d (inject {txs} 0)) (results %d))
        (arm 1 (%tr %er) (%c (typed tx_close_t {t} %tr)) (results %c))))
      ((%rxs %hcs) (seq %rx %hc))
      ((%rx1 %ok %v %e) (typed chan_recv_t {t} %rxs))
      (({binds}) (match %v
        (arm 0 ({binds}) (results {binds}))
        (arm 1 ()
        {dummies}
        (results {gs}))))
      (%rc (typed rx_close_t {t} %rx1))
      (results {sfin} %src1 {binds} %e %ok %hcs %rc))
    (arm 1 (%ce)
      {fail_dummies}
      (%zb (const bool false))
      (%zt (inject {txs} 0))
      (%zr (inject {rxs} 0))
      (results %s1 %src {zs} %ce %zb %zt %zr))))
  (results {outs}))"#
    )
}

fn gpio_one(edge_param: bool) -> String {
    let t = "(sum (bool i64) ())";
    one(&One {
        eff: "sched hw",
        src_ty: "(cap pin:4)",
        extra_param: if edge_param { "(%edge i64)" } else { "" },
        t,
        watch: &format!("(typed gpio_watch_t {t} 0 4 %src %edge %tx)"),
        rs: &["bool", "i64"],
        worker: None,
    })
}

fn gpio_eargs(edge: i64) -> Vec<EArg<'static>> {
    vec![
        EArg::Cap(ERes::Sched),
        EArg::Cap(ERes::Pin(4)),
        EArg::I64(edge),
    ]
}

#[test]
fn a_gpio_edge_arrives_as_level_and_timestamp_while_the_only_wait_is_for_the_event() {
    let src = gpio_one(true);
    let mut d = EvHost::new();
    d.gpio(3, 4, true, 3_000_000); // rising: not wanted
    d.gpio(7, 4, false, 7_000_000);
    d.gpio(9, 9, false, 9_000_000); // another pin: nobody watches it
    let got = run(&src, &[], &gpio_eargs(2), &mut d).expect("run");
    assert_eq!(got[2], HostResult::Bool(false), "level");
    assert_eq!(int(&got[3]), 7_000_000, "timestamp");
    assert_eq!(int(&got[4]), 0, "no EDEADLK: the watcher is a live sender");
    assert_eq!(got[5], HostResult::Bool(true));
    assert!(got[6..].iter().all(is_ok_close));
    // No timer: the chip rested "until an event", and the host woke it for each one.
    assert!(!d.idles.is_empty() && d.idles.iter().all(|&x| x == i64::MAX));
    assert_eq!(d.watched_gpio, vec![(4, 2)]);
    assert_eq!(d.unwatched_gpio, vec![4], "the receiver closed");
    // The same loop on RecordingHost, with the equivalent script.
    let mut s = RecordingHost::default();
    s.gpio_script
        .insert(4, VecDeque::from([(true, 3_000_000), (false, 7_000_000)]));
    let std = std_run(
        &src,
        vec![
            HostArg::Cap(ResourceId::Sched),
            HostArg::Cap(ResourceId::Pin(4)),
            HostArg::I64(2),
        ],
        s,
    );
    assert_eq!(got, std);
}

#[test]
fn a_touch_arrives_as_count_x_y() {
    let t = "(sum (i64 i64 i64) ())";
    let src = one(&One {
        eff: "sched hw",
        src_ty: "(cap touch:0)",
        extra_param: "",
        t,
        watch: &format!("(typed touch_watch_t {t} 0 0 %src %tx)"),
        rs: &["i64", "i64", "i64"],
        worker: None,
    });
    let mut d = EvHost::new();
    d.touch(2, 1, 5, 5, 5); // another panel
    d.touch(4, 0, 2, 120, 240);
    let got = run(
        &src,
        &[],
        &[EArg::Cap(ERes::Sched), EArg::Cap(ERes::Touch(0))],
        &mut d,
    )
    .unwrap();
    assert_eq!((int(&got[2]), int(&got[3]), int(&got[4])), (2, 120, 240));
    assert_eq!(int(&got[5]), 0);
    assert_eq!(d.watched_touch, vec![0]);
    assert_eq!(d.unwatched_touch, vec![0]);
}

#[test]
fn stdin_chunks_arrive_as_bytes_and_stdin_is_exclusive() {
    let t = "(sum (bytes) ())";
    let src = one(&One {
        eff: "sched io",
        src_ty: "(cap stdin)",
        extra_param: "",
        t,
        watch: &format!("(typed stdin_watch_t {t} 0 %src %tx)"),
        rs: &["bytes"],
        worker: None,
    });
    let mut d = EvHost::new();
    d.stdin(1, b"hello");
    let got = run(
        &src,
        &[],
        &[EArg::Cap(ERes::Sched), EArg::Cap(ERes::Stdin)],
        &mut d,
    )
    .unwrap();
    assert_eq!(bytes_of(&got[2]), b"hello");
    assert_eq!(d.watch_stdin, 1);
    assert_eq!(d.unwatched_stdin, 1);

    // A host with no console: ENOSYS, and the Tx comes back (closed through the hand slot).
    let mut d = EvHost::new();
    d.has_stdin = false;
    let got = run(
        &src,
        &[],
        &[EArg::Cap(ERes::Sched), EArg::Cap(ERes::Stdin)],
        &mut d,
    )
    .unwrap();
    assert_eq!(got[4], HostResult::Bool(false));
    assert!(got[5..].iter().all(is_ok_close));
}

#[test]
fn a_second_stdin_watcher_is_ebusy_and_so_is_stream_read() {
    let t = "(sum (bytes) ())";
    let txs = format!("(sum () ((cap (tx_t {t})) i64))");
    let rxs = format!("(sum () ((cap (rx_t {t})) i64))");
    let src = format!(
        r#"(program [sched io] ((%s (cap sched)) (%in (cap stdin))) -> ((cap sched) (cap stdin) i64 bool i64 {txs} {txs} {rxs})
  ((%s1 %ch) (typed chan_new_t {t} %s))
  ((%o0 %o1 %o2 %o3 %o4 %o5 %o6 %o7) (match %ch
    (arm 0 (%tx %rx)
      ((%txa %d) (typed tx_dup_t {t} %tx))
      ((%p0 %p1 %p2 %p3 %p4 %p5 %p6 %p7) (match %d
        (arm 0 (%txb)
          ((%in1 %h1) (typed stdin_watch_t {t} 0 %in %txa))
          ((%in2 %h2) (typed stdin_watch_t {t} 0 %in1 %txb))
          (%c1 (match %h1
            (arm 0 () (%dd (inject {txs} 0)) (results %dd))
            (arm 1 (%tr %er) (%cc (typed tx_close_t {t} %tr)) (results %cc))))
          ((%c2 %e2) (match %h2
            (arm 0 () (%dd (inject {txs} 0)) (%z (const i64 0)) (results %dd %z))
            (arm 1 (%tr %er) (%cc (typed tx_close_t {t} %tr)) (results %cc %er))))
          (%max (const i64 16))
          ((%in3 %rok %rdata %rerr) (bedrock stream_read %in2 %max))
          (%rc (typed rx_close_t {t} %rx))
          (results %s1 %in3 %e2 %rok %rerr %c1 %c2 %rc))
        (arm 1 (%de)
          (%c1 (typed tx_close_t {t} %txa))
          (%z (const i64 0))
          (%zb (const bool false))
          (%zt (inject {txs} 0))
          (%rc (typed rx_close_t {t} %rx))
          (results %s1 %in %z %zb %z %c1 %zt %rc))))
      (results %p0 %p1 %p2 %p3 %p4 %p5 %p6 %p7))
    (arm 1 (%ce)
      (%z (const i64 0))
      (%zb (const bool false))
      (%zt (inject {txs} 0))
      (%zt2 (inject {txs} 0))
      (%zr (inject {rxs} 0))
      (results %s1 %in %z %zb %z %zt %zt2 %zr))))
  (results %o0 %o1 %o2 %o3 %o4 %o5 %o6 %o7))"#
    );
    let mut d = EvHost::new();
    let got = run(
        &src,
        &[],
        &[EArg::Cap(ERes::Sched), EArg::Cap(ERes::Stdin)],
        &mut d,
    )
    .unwrap();
    assert_eq!(int(&got[2]), EBUSY, "the second watcher");
    assert_eq!(got[3], HostResult::Bool(false), "stream_read refused");
    assert_eq!(int(&got[4]), EBUSY, "stream_read's errno");
    assert_eq!(d.stdin_reads, 0, "the host never saw the read");
    assert_eq!(d.watch_stdin, 1);
    assert!(is_ok_close(&got[5]) && is_ok_close(&got[6]));
}

#[test]
fn events_reach_a_receiver_at_the_next_task_switch_while_another_task_is_busy() {
    let t = "(sum (bool i64) ())";
    let worker = r#"(program [] () -> (i64)
  (%z (const i64 0))
  ((%n)
    (theta ((%i i64 %z))
      (%one (const i64 1))
      (%j (prim add %i %one))
      (%lim (const i64 3000))
      (%c (prim lt %j %lim))
      (results %c %j)))
  (results %n))"#
        .to_string();
    let src = one(&One {
        eff: "sched hw",
        src_ty: "(cap pin:4)",
        extra_param: "(%edge i64)",
        t,
        watch: &format!("(typed gpio_watch_t {t} 0 4 %src %edge %tx)"),
        rs: &["bool", "i64"],
        worker: Some(worker.clone()),
    });
    let mut d = EvHost::new();
    d.gate_polls = 1; // nothing is reported until the second poll
    d.gpio(0, 4, true, 42);
    let got = run(&src, &[&worker], &gpio_eargs(3), &mut d).expect("run");
    assert_eq!(int(&got[3]), 42);
    assert_eq!(int(&got[4]), 0);
    assert!(d.polls >= 2, "polled at the switch after the busy task ran");
    assert!(d.idles.is_empty(), "the event was there before any rest");
}

#[test]
fn watchers_are_dropped_at_the_end_of_the_run_and_the_ledger_is_exact() {
    let t = "(sum (bool i64) ())";
    let txs = format!("(sum () ((cap (tx_t {t})) i64))");
    let held = format!("(sum ((cap (rx_t {t}))) (i64))");
    // The root watches pin 4 and returns without reading: the receiver leaves with it.
    let src = format!(
        r#"(program [sched hw] ((%s (cap sched)) (%pin (cap pin:4))) -> ((cap sched) (cap pin:4) {txs} {held})
  ((%s1 %ch) (typed chan_new_t {t} %s))
  ((%o0 %o1 %o2 %o3) (match %ch
    (arm 0 (%tx %rx)
      (%e1 (const i64 1))
      ((%pin1 %h) (typed gpio_watch_t {t} 0 4 %pin %e1 %tx))
      (%hc (match %h
        (arm 0 () (%d (inject {txs} 0)) (results %d))
        (arm 1 (%tr %er) (%c (typed tx_close_t {t} %tr)) (results %c))))
      (%rr (inject {held} 0 %rx))
      (results %s1 %pin1 %hc %rr))
    (arm 1 (%ce)
      (%zt (inject {txs} 0))
      (%zr (inject {held} 1 %ce))
      (results %s1 %pin %zt %zr))))
  (results %o0 %o1 %o2 %o3))"#
    );
    let mut d = EvHost::new();
    let got = run(
        &src,
        &[],
        &[EArg::Cap(ERes::Sched), EArg::Cap(ERes::Pin(4))],
        &mut d,
    )
    .unwrap();
    assert_eq!(d.watched_gpio, vec![(4, 1)]);
    assert_eq!(
        d.unwatched_gpio,
        vec![4],
        "stopped reporting when the run ended"
    );
    assert!(is_ok_close(&got[2]));
}
