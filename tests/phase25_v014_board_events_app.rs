//! v0.14 on the board: `firmware/esp32s3/apps/events_loop` (silent; BOOT button, touch panel,
//! serial input and a timeout on one typed channel). The committed `.birc` must be what its
//! `.sexpr` compiles to; a scripted run (BOOT down/up, a touch down/up, a serial chunk, then the
//! timeout) must give the same results on the std engine over `RecordingHost` and on the
//! `#![no_std]` VM over a fake device host; and the firmware's Events policy must admit it.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;

use binaric::bundle::Bundle;
use binaric::bytecode::{compile_to_bytecode, vm_exec};
use binaric::device::{DevicePolicy, Violation};
use binaric::embed_demo::embed_outputs_to_host;
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::interp::{HostArg, HostResult, InterpError, RecordingHost, SubgraphResolver};
use binaric::ir::{EffectMask, ResourceId, SubgraphHash};
use binaric::sexpr::parse_program;
use binaric::store::Store;
use binaric_embed::{
    vm_exec as embed_exec, DeviceEvent, EmbedHost, HostArg as EArg, HwGrants, OtaSlotManager,
    PinSet, ResourceId as ERes, SliceResolver, TextStyle, VmScratch, XipImage, EFFECT_CLOCK,
    EFFECT_HW, EFFECT_IO, EFFECT_SCHED, STDIN_EVENT_BYTES,
};

const ENOSYS: i64 = 38;
const TIMEOUT_MS: i64 = 50;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn sexpr() -> String {
    std::fs::read_to_string(root().join("firmware/esp32s3/apps/events_loop.sexpr")).unwrap()
}

fn commit(src: &str) -> CommittedProgram {
    canonicalize_and_hash(&parse_program(src).unwrap_or_else(|e| panic!("{e}")))
        .unwrap_or_else(|e| panic!("{e:?}"))
}

fn fresh_birc() -> Vec<u8> {
    compile_to_bytecode(&commit(&sexpr())).to_exec_bytes()
}

#[test]
fn events_loop_birc_is_not_stale() {
    let committed = std::fs::read(root().join("firmware/esp32s3/apps/events_loop.birc")).unwrap();
    assert_eq!(
        fresh_birc(),
        committed,
        "events_loop.birc is stale: binaric bytecode firmware/esp32s3/apps/events_loop.sexpr --emit firmware/esp32s3/apps/events_loop.birc"
    );
}

// ---- the fake device host ---------------------------------------------------------------------

/// A device host with a fake monotonic clock, a script of events (each due at a time) and a
/// record of what was drawn. `idle_until` moves the clock to the next event or the deadline.
#[derive(Default)]
struct EvHost {
    now_ns: i64,
    script: VecDeque<(i64, DeviceEvent)>,
    no_gpio: bool,
    watched_gpio: Vec<(u16, u8)>,
    watched_touch: Vec<u16>,
    watch_stdin: u32,
    unwatched: u32,
    texts: Vec<String>,
    rects: Vec<(i64, i64, i64, i64, i64)>,
}

impl EvHost {
    fn stdin(&mut self, bytes: &[u8]) {
        let mut data = [0u8; STDIN_EVENT_BYTES];
        data[..bytes.len()].copy_from_slice(bytes);
        let len = bytes.len() as u8;
        self.script.push_back((0, DeviceEvent::Stdin { len, data }));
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
        (true, 0, 0)
    }
    fn cap_close(&mut self, _resource: ERes, _tok: u64) -> (bool, i64) {
        (true, 0)
    }
    fn reclaim(&mut self, _resource: ERes, _tok: u64) {}
    fn watch_gpio(&mut self, pin: u16, edge: u8) -> Result<(), i64> {
        if self.no_gpio {
            return Err(ENOSYS);
        }
        self.watched_gpio.push((pin, edge));
        Ok(())
    }
    fn watch_touch(&mut self, panel: u16) -> Result<(), i64> {
        self.watched_touch.push(panel);
        Ok(())
    }
    fn watch_stdin(&mut self) -> Result<(), i64> {
        self.watch_stdin += 1;
        Ok(())
    }
    fn unwatch_gpio(&mut self, _pin: u16) {
        self.unwatched += 1;
    }
    fn unwatch_touch(&mut self, _panel: u16) {
        self.unwatched += 1;
    }
    fn unwatch_stdin(&mut self) {
        self.unwatched += 1;
    }
    fn poll_event(&mut self) -> Option<DeviceEvent> {
        match self.script.front() {
            Some((due, _)) if *due <= self.now_ns => self.script.pop_front().map(|(_, e)| e),
            _ => None,
        }
    }
    fn idle_until(&mut self, deadline_ns: i64) {
        match self.script.front() {
            Some((due, _)) if *due <= deadline_ns => self.now_ns = self.now_ns.max(*due),
            _ => {
                assert!(deadline_ns != i64::MAX, "idling forever");
                self.now_ns = self.now_ns.max(deadline_ns);
            }
        }
    }
    fn fill_rect(&mut self, _d: u16, x: i64, y: i64, w: i64, h: i64, c: i64) -> (bool, i64) {
        self.rects.push((x, y, w, h, c));
        (true, 0)
    }
    fn draw_text(&mut self, _d: u16, _x: i64, _y: i64, text: &str, _s: TextStyle) -> (bool, i64) {
        self.texts.push(text.to_string());
        (true, 0)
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

// ---- running it -------------------------------------------------------------------------------

fn std_args(ms: i64) -> Vec<HostArg> {
    vec![
        HostArg::Cap(ResourceId::Sched),
        HostArg::Cap(ResourceId::Pin(0)),
        HostArg::Cap(ResourceId::Touch(0)),
        HostArg::Cap(ResourceId::Display(0)),
        HostArg::Cap(ResourceId::Mono),
        HostArg::Cap(ResourceId::Stdin),
        HostArg::I64(ms),
    ]
}

fn dev_args(ms: i64) -> Vec<EArg<'static>> {
    vec![
        EArg::Cap(ERes::Sched),
        EArg::Cap(ERes::Pin(0)),
        EArg::Cap(ERes::Touch(0)),
        EArg::Cap(ERes::Display(0)),
        EArg::Cap(ERes::Mono),
        EArg::Cap(ERes::Stdin),
        EArg::I64(ms),
    ]
}

/// The firmware's scratch (`VmScratch<160, 1024>`).
fn device_run(ms: i64, host: &mut EvHost) -> Vec<HostResult> {
    let bytes = std::fs::read(root().join("firmware/esp32s3/apps/events_loop.birc")).unwrap();
    let xip = XipImage::validate(&bytes, u64::MAX).expect("embed accepts the image");
    let mut scratch: VmScratch<160, 1024> = VmScratch::new();
    let outs = embed_exec(
        &xip,
        &dev_args(ms),
        host,
        &SliceResolver(&[]),
        &mut scratch,
        2_000_000,
    )
    .expect("device run");
    embed_outputs_to_host(&xip, &outs).expect("outputs convert")
}

fn std_run(ms: i64, mut host: RecordingHost) -> (Vec<HostResult>, RecordingHost) {
    let r = vm_exec(
        &compile_to_bytecode(&commit(&sexpr())),
        std_args(ms),
        &mut host,
        &Lib::default(),
        2_000_000,
    )
    .expect("std run");
    (r, host)
}

fn int(r: &HostResult) -> i64 {
    match r {
        HostResult::I64(v) => *v,
        o => panic!("not an i64: {o:?}"),
    }
}

/// `(gpio events, touch events, stdin chunks, timeouts, errno)`.
fn counts(r: &[HostResult]) -> [i64; 5] {
    std::array::from_fn(|i| int(&r[6 + i]))
}

fn is_ok_close(r: &HostResult) -> bool {
    matches!(r, HostResult::Sum { tag: 0, fields, .. } if fields.is_empty())
}

fn scripted_std() -> RecordingHost {
    let mut s = RecordingHost::default();
    s.gpio_script
        .insert(0, VecDeque::from([(false, 100), (true, 200)]));
    s.touch_script
        .insert(0, VecDeque::from([(1, 30, 40), (0, 0, 0)]));
    s.stdin_chunks = VecDeque::from([b"hi".to_vec()]);
    s
}

fn scripted_device() -> EvHost {
    let mut d = EvHost::default();
    for (i, level) in [false, true].into_iter().enumerate() {
        d.script.push_back((
            0,
            DeviceEvent::Gpio {
                pin: 0,
                level,
                mono_ns: 100 * (i as i64 + 1),
            },
        ));
    }
    for (count, x, y) in [(1, 30, 40), (0, 0, 0)] {
        d.script.push_back((
            0,
            DeviceEvent::Touch {
                panel: 0,
                count,
                x,
                y,
            },
        ));
    }
    d.stdin(b"hi");
    d
}

#[test]
fn scripted_events_run_the_same_on_std_and_on_the_device_vm() {
    let want = [2, 2, 1, 1, 0];

    let (std_out, host) = std_run(TIMEOUT_MS, scripted_std());
    assert_eq!(counts(&std_out), want);

    let mut d = scripted_device();
    let dev_out = device_run(TIMEOUT_MS, &mut d);
    assert_eq!(counts(&dev_out), want);
    assert_eq!(dev_out, std_out, "device != std");

    // Every cap came back, in order, and every tx and the rx closed cleanly.
    let caps = [
        ResourceId::Sched,
        ResourceId::Pin(0),
        ResourceId::Touch(0),
        ResourceId::Display(0),
        ResourceId::Mono,
        ResourceId::Stdin,
    ];
    for (r, cap) in dev_out.iter().zip(caps) {
        assert!(matches!(r, HostResult::Cap(c) if *c == cap), "{r:?}");
    }
    assert!(
        dev_out[11..].iter().all(is_ok_close),
        "{:?}",
        &dev_out[11..]
    );

    // The device idled to the timer: no event was due after the clock reached it.
    assert_eq!(d.now_ns, TIMEOUT_MS * 1_000_000);
    assert_eq!(d.watched_gpio, vec![(0, 3)], "BOOT, both edges");
    assert_eq!(d.watched_touch, vec![0]);
    assert_eq!(d.watch_stdin, 1);
    assert_eq!(d.unwatched, 3, "the receiver's close stops every source");

    // What the screen showed, on both engines: the title, the counts, the serial chunk, a dot.
    let std_texts: Vec<&str> = host
        .periph
        .texts
        .iter()
        .map(|(_, _, _, t)| t.as_str())
        .collect();
    for texts in [
        std_texts,
        d.texts.iter().map(String::as_str).collect::<Vec<_>>(),
    ] {
        for needle in [
            "v0.14 events",
            "press BOOT",
            "BOOT down",
            "BOOT up  ",
            "presses: 1    ",
            "touches: 1    ",
        ] {
            assert!(texts.contains(&needle), "missing {needle:?} in {texts:?}");
        }
        assert!(
            texts.iter().any(|t| t.starts_with("rx: hi")),
            "serial text missing: {texts:?}"
        );
    }
    assert!(d.rects.contains(&(27, 37, 6, 6, 65248)), "{:?}", d.rects);
    assert!(host.periph.rects.iter().any(|r| r.1 == 27 && r.2 == 37));
}

#[test]
fn no_events_just_times_out_and_a_run_can_repeat() {
    let mut d = EvHost::default();
    let out = device_run(5, &mut d);
    assert_eq!(counts(&out), [0, 0, 0, 1, 0]);
    assert_eq!(out, std_run(5, RecordingHost::default()).0);
    // The firmware loops: a second run on the same host starts clean.
    let again = device_run(5, &mut d);
    assert_eq!(counts(&again), [0, 0, 0, 1, 0]);
}

#[test]
fn a_host_without_the_button_hands_everything_back_with_enosys() {
    let mut d = scripted_device();
    d.no_gpio = true;
    let out = device_run(TIMEOUT_MS, &mut d);
    assert_eq!(counts(&out), [0, 0, 0, 0, ENOSYS]);
    assert!(matches!(out[1], HostResult::Cap(ResourceId::Pin(0))));
    assert!(matches!(out[3], HostResult::Cap(ResourceId::Display(0))));
    assert!(out[11..].iter().all(is_ok_close), "{:?}", &out[11..]);
}

// ---- the policy -------------------------------------------------------------------------------

fn bnr(dir: &std::path::Path) -> Vec<u8> {
    let store = Store::open(dir.join("store")).unwrap();
    let h = store.put(&commit(&sexpr())).unwrap();
    store.bind_name("events", h).unwrap();
    Bundle::export_from_store(&store, &["events".to_string()], true, None)
        .unwrap()
        .0
}

#[test]
fn the_events_policy_admits_the_app_and_needs_pin_0() {
    let dir = std::env::temp_dir().join(format!("binaric_p25_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let raw = bnr(&dir);
    let policy = DevicePolicy::load(&root().join("devices/policies/fnk0104-events.policy.json"))
        .expect("events policy loads against the board (pin 0 is grantable)");
    let report = policy.check_bytes(&raw);
    assert!(report.accepted(), "{report:?}");

    let mut no_pin = policy.clone();
    no_pin.pins.clear();
    let r = no_pin.check_bytes(&raw);
    assert!(
        r.violations
            .iter()
            .any(|v| matches!(v, Violation::PinDenied { pin: 0, .. })),
        "{r:?}"
    );
    let mut no_io = policy;
    no_io.allow_effects = EffectMask::HW;
    assert!(!no_io.check_bytes(&raw).accepted());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_firmware_events_grants_install_the_app_and_nothing_wider_is_needed() {
    // Mirror of `ALLOWED_EFFECTS` / `GRANTS` in firmware/esp32s3/src/bin/main.rs for Events mode.
    let effects = EFFECT_HW | EFFECT_SCHED | EFFECT_CLOCK | EFFECT_IO;
    let grants = HwGrants {
        pins: PinSet::NONE.with(0),
        pwm: 0,
        i2c: 0,
        spi: 0,
        audio: 1,
        led: 1,
        touch: 1,
        display: 1,
        dir: 1,
    };
    let birc = std::fs::read(root().join("firmware/esp32s3/apps/events_loop.birc")).unwrap();
    let mut mgr: OtaSlotManager<4096> = OtaSlotManager::new(effects).with_hw(grants);
    mgr.install_initial(&birc)
        .expect("installs under Events grants");
    // Without the pin grant it is refused at load.
    let mut mgr: OtaSlotManager<4096> = OtaSlotManager::new(effects).with_hw(HwGrants {
        pins: PinSet::NONE,
        ..grants
    });
    assert!(mgr.install_initial(&birc).is_err());
}
