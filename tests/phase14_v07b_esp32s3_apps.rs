//! The ESP32-S3 firmware (`firmware/esp32s3`) embeds committed `.birc` images. These tests keep
//! them honest on the host: each image must be exactly what its `.sexpr` compiles to, and the
//! firmware's compiled-in policy (effect `HW`, cap `pwm:0`, no pins) must accept the breathing
//! apps and reject the pin apps, with the same `#![no_std]` VM the board runs. The GPIO blink
//! apps are still checked under their own pin-45 policy (the previous firmware revision).

use binaric::bytecode::compile_to_bytecode;
use binaric::hash::canonicalize_and_hash;
use binaric::sexpr::parse_program;
use binaric_embed::{
    vm_exec, EmbedError, EmbedHost, HostArg, HostResult, HwGrants, OtaApplyOutcome, OtaSlotManager,
    PinSet, ResourceId, SliceResolver, VmScratch, EFFECT_HW,
};
use std::path::PathBuf;

const APPS: [&str; 18] = [
    "blink_tick",
    "blink_tick_v2",
    "rogue_pin",
    "breathe_tick",
    "breathe_tick_v2",
    "ode_tick",
    "ode_tick_v2",
    "disco_tick",
    "disco_tick_v2",
    "piano_tick",
    "piano_tick_v2",
    "keys_tick",
    "keys_tick_v2",
    "jukebox_tick",
    "sketch_tick",
    "echo_tick",
    "canvas_tick",
    "canvas_tick_v2",
];

/// Pin-45 policy used by the GPIO blink revision of the firmware.
const GRANTS: HwGrants = HwGrants {
    pins: PinSet::NONE.with(45),
    pwm: 0,
    i2c: 0,
    spi: 0,
    audio: 0,
    led: 0,
    touch: 0,
    display: 0,
    dir: 0,
};

fn app_path(name: &str, ext: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("firmware/esp32s3/apps")
        .join(format!("{name}.{ext}"))
}

fn birc(name: &str) -> Vec<u8> {
    std::fs::read(app_path(name, "birc")).unwrap()
}

#[derive(Default)]
struct PinHost {
    level: bool,
    writes: Vec<bool>,
}

impl EmbedHost for PinHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
    fn gpio_set(&mut self, pin: u16, level: bool) {
        assert_eq!(pin, 45);
        self.level = level;
        self.writes.push(level);
    }
    fn gpio_get(&mut self, pin: u16) -> bool {
        assert_eq!(pin, 45);
        self.level
    }
}

fn run_ticks(
    mgr: &mut OtaSlotManager<512>,
    host: &mut PinHost,
    ticks: std::ops::Range<i64>,
) -> Vec<bool> {
    let mut scratch: VmScratch<32, 64> = VmScratch::new();
    let mut out = Vec::new();
    for t in ticks {
        mgr.begin_frame().unwrap();
        let img = mgr.active_image().unwrap();
        let res = vm_exec(
            &img,
            &[HostArg::Cap(ResourceId::Pin(45)), HostArg::I64(t)],
            host,
            &SliceResolver(&[]),
            &mut scratch,
            10_000,
        )
        .unwrap();
        match res.as_slice() {
            [HostResult::Cap(ResourceId::Pin(45)), HostResult::Bool(b)] => out.push(*b),
            other => panic!("unexpected outputs {other:?}"),
        }
        mgr.end_frame_quiescent();
    }
    out
}

#[test]
fn esp32s3_birc_fixtures_match_their_sources() {
    for name in APPS {
        let src = std::fs::read_to_string(app_path(name, "sexpr")).unwrap();
        let committed = canonicalize_and_hash(&parse_program(&src).unwrap()).unwrap();
        let fresh = compile_to_bytecode(&committed).to_exec_bytes();
        assert_eq!(
            fresh,
            birc(name),
            "{name}.birc is stale: binaric bytecode firmware/esp32s3/apps/{name}.sexpr --emit firmware/esp32s3/apps/{name}.birc"
        );
    }
}

#[test]
fn esp32s3_policy_runs_blink_rejects_rogue_and_hot_swaps() {
    let (v1, v2, rogue) = (birc("blink_tick"), birc("blink_tick_v2"), birc("rogue_pin"));
    let mut mgr: OtaSlotManager<512> = OtaSlotManager::new(EFFECT_HW).with_hw(GRANTS);
    mgr.install_initial(&v1).unwrap();

    // A well-formed image that names an ungranted pin never reaches the VM.
    assert_eq!(mgr.apply_ota(&rogue).unwrap_err(), EmbedError::PinDenied(6));

    let mut host = PinHost::default();
    assert_eq!(
        run_ticks(&mut mgr, &mut host, 0..4),
        [false, true, false, true]
    );

    // Between frames the swap is immediate; v2 blinks at half the rate.
    assert!(matches!(
        mgr.apply_ota(&v2),
        Ok(OtaApplyOutcome::SwappedImmediately(_))
    ));
    assert_eq!(
        run_ticks(&mut mgr, &mut host, 4..8),
        [false, false, true, true]
    );
    assert_eq!(host.writes.len(), 8);

    // Same images on a device that grants no pins: nothing installs.
    let mut locked: OtaSlotManager<512> = OtaSlotManager::new(EFFECT_HW);
    assert_eq!(
        locked.install_initial(&v1).unwrap_err(),
        EmbedError::PinDenied(45)
    );
}

/// Mirror of the firmware's compiled-in policy (`firmware/esp32s3/src/bin/main.rs`).
const BREATHE_GRANTS: HwGrants = HwGrants {
    pins: PinSet::NONE,
    pwm: 1,
    i2c: 0,
    spi: 0,
    audio: 0,
    led: 0,
    touch: 0,
    display: 0,
    dir: 0,
};

#[derive(Default)]
struct PwmHost {
    duties: Vec<i64>,
}

impl EmbedHost for PwmHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
    fn pwm_set(&mut self, ch: u16, freq_hz: i64, duty_bp: i64) -> (bool, i64) {
        assert_eq!((ch, freq_hz), (0, 5000));
        assert!((0..=10_000).contains(&duty_bp));
        self.duties.push(duty_bp);
        (true, 0)
    }
}

fn breathe(mgr: &mut OtaSlotManager<512>, host: &mut PwmHost, ticks: &[i64]) {
    let mut scratch: VmScratch<32, 64> = VmScratch::new();
    for &t in ticks {
        mgr.begin_frame().unwrap();
        let img = mgr.active_image().unwrap();
        let res = vm_exec(
            &img,
            &[HostArg::Cap(ResourceId::Pwm(0)), HostArg::I64(t)],
            host,
            &SliceResolver(&[]),
            &mut scratch,
            10_000,
        )
        .unwrap();
        assert!(matches!(
            res.as_slice(),
            [
                HostResult::Cap(ResourceId::Pwm(0)),
                HostResult::Bool(true),
                HostResult::I64(0)
            ]
        ));
        mgr.end_frame_quiescent();
    }
}

#[test]
fn esp32s3_breathing_backlight_policy_and_curve() {
    let mut mgr: OtaSlotManager<512> = OtaSlotManager::new(EFFECT_HW).with_hw(BREATHE_GRANTS);

    // The backlight is granted as a PWM channel, not as a raw pin.
    assert_eq!(
        mgr.install_initial(&birc("blink_tick")).unwrap_err(),
        EmbedError::PinDenied(45)
    );
    mgr.install_initial(&birc("breathe_tick")).unwrap();
    assert_eq!(
        mgr.apply_ota(&birc("rogue_pin")).unwrap_err(),
        EmbedError::PinDenied(6)
    );

    // Triangle wave (period 64 ticks), squared: the values the board logs.
    let mut host = PwmHost::default();
    breathe(&mut mgr, &mut host, &[0, 16, 31, 32, 40, 48, 63, 64]);
    assert_eq!(host.duties, [0, 2560, 9610, 9610, 5290, 2250, 0, 0]);

    // v2 breathes twice as fast.
    assert!(matches!(
        mgr.apply_ota(&birc("breathe_tick_v2")),
        Ok(OtaApplyOutcome::SwappedImmediately(_))
    ));
    host.duties.clear();
    breathe(&mut mgr, &mut host, &[320, 336, 352]);
    assert_eq!(host.duties, [0, 9610, 0]);

    // A device that grants no PWM channel refuses the breathing app.
    let mut locked: OtaSlotManager<512> = OtaSlotManager::new(EFFECT_HW);
    assert!(matches!(
        locked.install_initial(&birc("breathe_tick")).unwrap_err(),
        EmbedError::HwDenied { .. }
    ));
}

/// Mirror of the speaker firmware's compiled-in policy.
const SPEAKER_GRANTS: HwGrants = HwGrants {
    pins: PinSet::NONE,
    pwm: 0,
    i2c: 0,
    spi: 0,
    audio: 1,
    led: 0,
    touch: 0,
    display: 0,
    dir: 0,
};

#[derive(Default)]
struct ToneHost {
    tones: Vec<(u16, i64, i64, i64)>,
}

impl EmbedHost for ToneHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
    fn tone_play(
        &mut self,
        out: u16,
        freq_hz: i64,
        duration_ms: i64,
        volume_bp: i64,
    ) -> (bool, i64) {
        self.tones.push((out, freq_hz, duration_ms, volume_bp));
        (true, 0)
    }
}

fn embed_song(mgr: &mut OtaSlotManager<1024>, host: &mut ToneHost, ticks: std::ops::Range<i64>) {
    let mut scratch: VmScratch<64, 64> = VmScratch::new();
    for t in ticks {
        mgr.begin_frame().unwrap();
        let img = mgr.active_image().unwrap();
        let res = vm_exec(
            &img,
            &[HostArg::Cap(ResourceId::Audio(0)), HostArg::I64(t)],
            host,
            &SliceResolver(&[]),
            &mut scratch,
            10_000,
        )
        .unwrap();
        assert!(matches!(
            res.as_slice(),
            [
                HostResult::Cap(ResourceId::Audio(0)),
                HostResult::Bool(true),
                HostResult::I64(0)
            ]
        ));
        mgr.end_frame_quiescent();
    }
}

#[test]
fn esp32s3_speaker_song_three_way_and_policy() {
    use binaric::bytecode::vm_exec as birc_exec;
    use binaric::interp::{
        exec_with_resolver, EmptyResolver, HostArg as StdArg, HostResult as StdRes, RecordingHost,
    };
    use binaric::ir::ResourceId as StdId;

    let src = std::fs::read_to_string(app_path("ode_tick", "sexpr")).unwrap();
    let committed = canonicalize_and_hash(&parse_program(&src).unwrap()).unwrap();
    let image = compile_to_bytecode(&committed);

    // Interp and the std BIRC VM over one pass of the song.
    let mut h_interp = RecordingHost::default();
    let mut h_birc = RecordingHost::default();
    for t in 0..32 {
        let args = vec![StdArg::Cap(StdId::Audio(0)), StdArg::I64(t)];
        let a = exec_with_resolver(
            &committed,
            args.clone(),
            &mut h_interp,
            &EmptyResolver,
            10_000,
        )
        .unwrap();
        let b = birc_exec(&image, args, &mut h_birc, &EmptyResolver, 10_000).unwrap();
        assert_eq!(a, b);
        assert_eq!(a[1..], [StdRes::Bool(true), StdRes::I64(0)]);
    }
    assert_eq!(h_interp.periph.tones, h_birc.periph.tones);

    // The no_std VM, under the firmware's policy, plays the same notes.
    let mut mgr: OtaSlotManager<1024> = OtaSlotManager::new(EFFECT_HW).with_hw(SPEAKER_GRANTS);
    assert!(matches!(
        mgr.install_initial(&birc("breathe_tick")).unwrap_err(),
        EmbedError::HwDenied {
            family: 3,
            instance: 0
        }
    ));
    mgr.install_initial(&birc("ode_tick")).unwrap();
    assert_eq!(
        mgr.apply_ota(&birc("rogue_pin")).unwrap_err(),
        EmbedError::PinDenied(6)
    );
    let mut host = ToneHost::default();
    embed_song(&mut mgr, &mut host, 0..32);
    assert_eq!(host.tones, h_interp.periph.tones);

    // Each step is a note then a 30 ms rest; the song opens E5 E5 F5 G5 and ends on two rests.
    assert_eq!(host.tones.len(), 64);
    let notes: Vec<i64> = host.tones.iter().step_by(2).map(|t| t.1).collect();
    assert_eq!(notes[..4], [659, 659, 698, 784]);
    assert_eq!(notes[30..], [0, 0]);
    assert!(host
        .tones
        .iter()
        .skip(1)
        .step_by(2)
        .all(|t| *t == (0, 0, 30, 0)));
    assert_eq!(host.tones[0], (0, 659, 270, 800));

    // v2 is the same song an octave up.
    assert!(matches!(
        mgr.apply_ota(&birc("ode_tick_v2")),
        Ok(OtaApplyOutcome::SwappedImmediately(_))
    ));
    let mut up = ToneHost::default();
    embed_song(&mut mgr, &mut up, 32..36);
    let up_notes: Vec<i64> = up.tones.iter().step_by(2).map(|t| t.1).collect();
    assert_eq!(up_notes, [1318, 1318, 1396, 1568]);

    // A device that grants no audio output refuses the song.
    let mut locked: OtaSlotManager<1024> = OtaSlotManager::new(EFFECT_HW);
    assert!(matches!(
        locked.install_initial(&birc("ode_tick")).unwrap_err(),
        EmbedError::HwDenied {
            family: 6,
            instance: 0
        }
    ));
}

#[test]
fn tone_play_ranges_and_board_audio_outputs() {
    use binaric::device::DevicePolicy;
    use binaric::interp::PeriphSim;

    let mut sim = PeriphSim::default();
    assert_eq!(sim.tone_play(0, 440, 100, 5000), (true, 0));
    assert_eq!(sim.tone_play(0, 0, 100, 0), (true, 0)); // rest
    for (f, d, v) in [
        (-1, 100, 0),
        (20_001, 100, 0),
        (440, -1, 0),
        (440, 10_001, 0),
        (440, 100, 10_001),
    ] {
        assert_eq!(sim.tone_play(0, f, d, v), (false, 22), "{f} {d} {v}");
    }
    assert_eq!(sim.tones.len(), 2);

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("devices/policies");
    DevicePolicy::load(&root.join("fnk0104-speaker.policy.json")).expect("speaker policy loads");

    // The FNK0104 board has one audio output: audio:1 is refused when the policy loads.
    let tmp = std::env::temp_dir().join(format!(
        "binaric_p14_audio1_{}.policy.json",
        std::process::id()
    ));
    let board = root.join("../boards/freenove-fnk0104.board.json");
    std::fs::write(
        &tmp,
        format!(
            r#"{{"format":"binaric-device-policy/1","device":"x","board":{:?},"allow_effects":["hw"],"caps":["audio:1"],"pins":[],"require_signed":false,"trust":[]}}"#,
            board.to_str().unwrap()
        ),
    )
    .unwrap();
    let err = DevicePolicy::load(&tmp).unwrap_err();
    let _ = std::fs::remove_file(&tmp);
    assert!(err.to_string().contains("audio output 1"), "{err}");
}

#[derive(Default)]
struct DiscoHost {
    /// `(event, value)`: `("tone", freq)` or `("led", 0xRRGGBB)`, in call order.
    events: Vec<(&'static str, i64)>,
}

impl EmbedHost for DiscoHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
    fn tone_play(
        &mut self,
        _out: u16,
        freq_hz: i64,
        _duration_ms: i64,
        _volume_bp: i64,
    ) -> (bool, i64) {
        self.events.push(("tone", freq_hz));
        (true, 0)
    }
    fn led_write(&mut self, strip: u16, rgb: &[u8]) -> (bool, i64) {
        assert_eq!((strip, rgb.len()), (0, 3));
        self.events.push((
            "led",
            i64::from(rgb[0]) << 16 | i64::from(rgb[1]) << 8 | i64::from(rgb[2]),
        ));
        (true, 0)
    }
}

#[test]
fn esp32s3_disco_led_follows_the_song() {
    use binaric::bytecode::vm_exec as birc_exec;
    use binaric::interp::{exec_with_resolver, EmptyResolver, HostArg as StdArg, RecordingHost};
    use binaric::ir::ResourceId as StdId;

    let src = std::fs::read_to_string(app_path("disco_tick", "sexpr")).unwrap();
    let committed = canonicalize_and_hash(&parse_program(&src).unwrap()).unwrap();
    let image = compile_to_bytecode(&committed);
    let mut h_interp = RecordingHost::default();
    let mut h_birc = RecordingHost::default();
    for t in 0..32 {
        let args = vec![
            StdArg::Cap(StdId::Audio(0)),
            StdArg::Cap(StdId::Led(0)),
            StdArg::I64(t),
        ];
        let a = exec_with_resolver(
            &committed,
            args.clone(),
            &mut h_interp,
            &EmptyResolver,
            10_000,
        )
        .unwrap();
        let b = birc_exec(&image, args, &mut h_birc, &EmptyResolver, 10_000).unwrap();
        assert_eq!(a, b);
    }
    assert_eq!(h_interp.periph.led_frames, h_birc.periph.led_frames);
    assert_eq!(h_interp.periph.tones, h_birc.periph.tones);
    assert_eq!(h_interp.periph.led_frames.len(), 64);

    // Firmware policy: audio:0 + led:0. The audio-only song is a subset and loads; a device
    // granting only audio refuses the disco app (it names led:0).
    let disco_grants = HwGrants {
        led: 1,
        ..SPEAKER_GRANTS
    };
    let mut audio_only: OtaSlotManager<1024> =
        OtaSlotManager::new(EFFECT_HW).with_hw(SPEAKER_GRANTS);
    assert!(matches!(
        audio_only.install_initial(&birc("disco_tick")).unwrap_err(),
        EmbedError::HwDenied {
            family: 7,
            instance: 0
        }
    ));
    let mut mgr: OtaSlotManager<1024> = OtaSlotManager::new(EFFECT_HW).with_hw(disco_grants);
    mgr.install_initial(&birc("ode_tick")).unwrap();
    let mut mgr: OtaSlotManager<1024> = OtaSlotManager::new(EFFECT_HW).with_hw(disco_grants);
    mgr.install_initial(&birc("disco_tick")).unwrap();

    let mut host = DiscoHost::default();
    let mut scratch: VmScratch<64, 64> = VmScratch::new();
    let mut step = |mgr: &mut OtaSlotManager<1024>, host: &mut DiscoHost, t: i64| {
        mgr.begin_frame().unwrap();
        let img = mgr.active_image().unwrap();
        let out = vm_exec(
            &img,
            &[
                HostArg::Cap(ResourceId::Audio(0)),
                HostArg::Cap(ResourceId::Led(0)),
                HostArg::I64(t),
            ],
            host,
            &SliceResolver(&[]),
            &mut scratch,
            10_000,
        )
        .unwrap();
        assert!(matches!(
            out.as_slice(),
            [
                HostResult::Cap(ResourceId::Audio(0)),
                HostResult::Cap(ResourceId::Led(0)),
                HostResult::Bool(true),
                HostResult::I64(0)
            ]
        ));
        mgr.end_frame_quiescent();
    };
    for t in [0, 3, 30] {
        step(&mut mgr, &mut host, t);
    }
    // Colour on, note, dark, rest. E5 = warm yellow, G5 = blue, the closing rests stay dark.
    assert_eq!(
        host.events,
        [
            ("led", 0x201c00),
            ("tone", 659),
            ("led", 0),
            ("tone", 0),
            ("led", 0x001028),
            ("tone", 784),
            ("led", 0),
            ("tone", 0),
            ("led", 0),
            ("tone", 0),
            ("led", 0),
            ("tone", 0),
        ]
    );

    // v2: an octave up, cool palette.
    assert!(matches!(
        mgr.apply_ota(&birc("disco_tick_v2")),
        Ok(OtaApplyOutcome::SwappedImmediately(_))
    ));
    host.events.clear();
    step(&mut mgr, &mut host, 32);
    assert_eq!(host.events[..2], [("led", 0x24001e), ("tone", 1318)]);

    // The std sim refuses strips that aren't whole pixels.
    let mut sim = binaric::interp::PeriphSim::default();
    assert_eq!(sim.led_write(0, &[1, 2]), (false, 22));
    assert_eq!(sim.led_write(0, &[1, 2, 3, 4, 5, 6]), (true, 0));
}

/// Touch piano host: replays a touch script and records touch / LED / tone calls in order.
#[derive(Default)]
struct PianoHost {
    script: std::collections::VecDeque<(i64, i64, i64)>,
    events: Vec<(&'static str, i64)>,
}

impl EmbedHost for PianoHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
    fn touch_read(&mut self, panel: u16) -> (bool, i64, i64, i64, i64) {
        assert_eq!(panel, 0);
        let (count, x, y) = self.script.pop_front().unwrap_or((0, 0, 0));
        self.events.push(("touch", count));
        (true, count, x, y, 0)
    }
    fn tone_play(
        &mut self,
        _out: u16,
        freq_hz: i64,
        duration_ms: i64,
        volume_bp: i64,
    ) -> (bool, i64) {
        assert_eq!((duration_ms, volume_bp), (40, 800));
        self.events.push(("tone", freq_hz));
        (true, 0)
    }
    fn led_write(&mut self, strip: u16, rgb: &[u8]) -> (bool, i64) {
        assert_eq!((strip, rgb.len()), (0, 3));
        self.events.push((
            "led",
            i64::from(rgb[0]) << 16 | i64::from(rgb[1]) << 8 | i64::from(rgb[2]),
        ));
        (true, 0)
    }
}

/// `(count, x, y)` samples: C key, release, two fingers on the A key, G key, junk y past the panel.
const PIANO_SCRIPT: [(i64, i64, i64); 5] = [
    (1, 100, 10),
    (0, 0, 0),
    (2, 50, 300),
    (1, 0, 200),
    (1, 0, 1000),
];

#[test]
fn esp32s3_touch_piano() {
    use binaric::bytecode::vm_exec as birc_exec;
    use binaric::interp::{exec_with_resolver, EmptyResolver, HostArg as StdArg, RecordingHost};
    use binaric::ir::ResourceId as StdId;

    // interp == BIRC on the std side, driven by the same scripted touches.
    let src = std::fs::read_to_string(app_path("piano_tick", "sexpr")).unwrap();
    let committed = canonicalize_and_hash(&parse_program(&src).unwrap()).unwrap();
    let image = compile_to_bytecode(&committed);
    let mut h_interp = RecordingHost::default();
    let mut h_birc = RecordingHost::default();
    h_interp.periph.touch_script = PIANO_SCRIPT.into_iter().collect();
    h_birc.periph.touch_script = PIANO_SCRIPT.into_iter().collect();
    for t in 0..5 {
        let args = vec![
            StdArg::Cap(StdId::Touch(0)),
            StdArg::Cap(StdId::Audio(0)),
            StdArg::Cap(StdId::Led(0)),
            StdArg::I64(t),
        ];
        let a = exec_with_resolver(
            &committed,
            args.clone(),
            &mut h_interp,
            &EmptyResolver,
            10_000,
        )
        .unwrap();
        let b = birc_exec(&image, args, &mut h_birc, &EmptyResolver, 10_000).unwrap();
        assert_eq!(a, b);
    }
    assert_eq!(h_interp.periph.tones, h_birc.periph.tones);
    assert_eq!(h_interp.periph.led_frames, h_birc.periph.led_frames);
    let freqs: Vec<i64> = h_interp.periph.tones.iter().map(|t| t.1).collect();
    assert_eq!(freqs, [523, 0, 880, 784, 0]);

    // Firmware policy: touch:0 + audio:0 + led:0. Without the touch grant the piano is refused.
    let disco_grants = HwGrants {
        led: 1,
        ..SPEAKER_GRANTS
    };
    let piano_grants = HwGrants {
        touch: 1,
        ..disco_grants
    };
    let mut no_touch: OtaSlotManager<1024> = OtaSlotManager::new(EFFECT_HW).with_hw(disco_grants);
    assert!(matches!(
        no_touch.install_initial(&birc("piano_tick")).unwrap_err(),
        EmbedError::HwDenied {
            family: 8,
            instance: 0
        }
    ));
    let mut mgr: OtaSlotManager<1024> = OtaSlotManager::new(EFFECT_HW).with_hw(piano_grants);
    mgr.install_initial(&birc("piano_tick")).unwrap();

    let mut host = PianoHost {
        script: PIANO_SCRIPT.into_iter().collect(),
        ..Default::default()
    };
    let mut scratch: VmScratch<64, 64> = VmScratch::new();
    let mut step = |mgr: &mut OtaSlotManager<1024>, host: &mut PianoHost, t: i64| {
        mgr.begin_frame().unwrap();
        let img = mgr.active_image().unwrap();
        let out = vm_exec(
            &img,
            &[
                HostArg::Cap(ResourceId::Touch(0)),
                HostArg::Cap(ResourceId::Audio(0)),
                HostArg::Cap(ResourceId::Led(0)),
                HostArg::I64(t),
            ],
            host,
            &SliceResolver(&[]),
            &mut scratch,
            10_000,
        )
        .unwrap();
        assert!(matches!(
            out.as_slice(),
            [
                HostResult::Cap(ResourceId::Touch(0)),
                HostResult::Cap(ResourceId::Audio(0)),
                HostResult::Cap(ResourceId::Led(0)),
                HostResult::Bool(true),
                HostResult::I64(0)
            ]
        ));
        mgr.end_frame_quiescent();
    };
    for t in 0..5 {
        step(&mut mgr, &mut host, t);
    }
    // touch -> LED -> tone every tick, in that order. y >= 320 masks into a silent dark entry.
    assert_eq!(
        host.events,
        [
            ("touch", 1),
            ("led", 0x280000),
            ("tone", 523),
            ("touch", 0),
            ("led", 0),
            ("tone", 0),
            ("touch", 2),
            ("led", 0x000c28),
            ("tone", 880),
            ("touch", 1),
            ("led", 0x002800),
            ("tone", 784),
            ("touch", 1),
            ("led", 0),
            ("tone", 0),
        ]
    );

    // v2: C minor pentatonic an octave down.
    assert!(matches!(
        mgr.apply_ota(&birc("piano_tick_v2")),
        Ok(OtaApplyOutcome::SwappedImmediately(_))
    ));
    host.events.clear();
    host.script.push_back((1, 0, 64));
    step(&mut mgr, &mut host, 5);
    assert_eq!(
        host.events,
        [("touch", 1), ("led", 0x180028), ("tone", 311)]
    );
}

#[test]
fn esp32s3_piano_policy_and_board() {
    use binaric::device::DevicePolicy;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let policy =
        DevicePolicy::load(&root.join("devices/policies/fnk0104-piano.policy.json")).unwrap();
    let caps: Vec<&str> = policy.caps.iter().map(String::as_str).collect();
    assert_eq!(caps, ["audio:0", "led:0", "touch:0"]);
    // The board has exactly one touch panel.
    let dir = std::env::temp_dir().join(format!("binaric-touch-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let bad = dir.join("bad.policy.json");
    let text = std::fs::read_to_string(root.join("devices/policies/fnk0104-piano.policy.json"))
        .unwrap()
        .replace("\"touch:0\"", "\"touch:1\"")
        .replace(
            "../boards/",
            &format!(
                "{}/devices/boards/",
                root.display().to_string().replace('\\', "/")
            ),
        );
    std::fs::write(&bad, text).unwrap();
    let err = DevicePolicy::load(&bad).unwrap_err().to_string();
    assert!(
        err.contains("touch panel 1 does not exist on board"),
        "{err}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

fn rgb565(r: u16, g: u16, b: u16) -> u16 {
    (r >> 3) << 11 | (g >> 2) << 5 | (b >> 3)
}

/// Keys host: touch script in, every touch / rect / LED / tone call recorded in order.
#[derive(Default)]
struct KeysHost {
    piano: PianoHost,
    rects: Vec<(i64, i64, i64, i64, i64)>,
}

impl EmbedHost for KeysHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
    fn touch_read(&mut self, panel: u16) -> (bool, i64, i64, i64, i64) {
        self.piano.touch_read(panel)
    }
    fn tone_play(&mut self, out: u16, f: i64, d: i64, v: i64) -> (bool, i64) {
        self.piano.tone_play(out, f, d, v)
    }
    fn led_write(&mut self, strip: u16, rgb: &[u8]) -> (bool, i64) {
        self.piano.led_write(strip, rgb)
    }
    fn fill_rect(&mut self, display: u16, x: i64, y: i64, w: i64, h: i64, c: i64) -> (bool, i64) {
        assert_eq!(display, 0);
        if w > 0 && h > 0 {
            self.piano.events.push(("rect", y));
            self.rects.push((x, y, w, h, c));
        }
        (true, 0)
    }
}

#[test]
fn esp32s3_keys_draws_the_piano() {
    use binaric::bytecode::vm_exec as birc_exec;
    use binaric::interp::{
        exec_with_resolver, EmptyResolver, HostArg as StdArg, HostResult as StdRes, RecordingHost,
    };
    use binaric::ir::ResourceId as StdId;

    // Tick 0 untouched, then E held for two ticks, then A, then release.
    let script = [
        (0, 0, 0),
        (1, 120, 150),
        (1, 120, 160),
        (1, 120, 300),
        (0, 0, 0),
    ];
    let src = std::fs::read_to_string(app_path("keys_tick", "sexpr")).unwrap();
    let committed = canonicalize_and_hash(&parse_program(&src).unwrap()).unwrap();
    let image = compile_to_bytecode(&committed);
    let mut h_interp = RecordingHost::default();
    let mut h_birc = RecordingHost::default();
    h_interp.periph.touch_script = script.into_iter().collect();
    h_birc.periph.touch_script = script.into_iter().collect();
    let dim = [
        rgb565(56, 8, 8),
        rgb565(56, 30, 0),
        rgb565(56, 50, 0),
        rgb565(8, 48, 13),
        rgb565(8, 26, 56),
    ];
    let bright = [
        rgb565(255, 40, 40),
        rgb565(255, 140, 0),
        rgb565(255, 230, 0),
        rgb565(40, 220, 60),
        rgb565(40, 120, 255),
    ];
    let band = |h: &RecordingHost| -> Vec<u16> {
        (0..5).map(|k| h.periph.pixel(100, k * 64 + 30)).collect()
    };
    let mut prev = 7;
    let mut seen = Vec::new();
    for t in 0..5 {
        let args = vec![
            StdArg::Cap(StdId::Touch(0)),
            StdArg::Cap(StdId::Audio(0)),
            StdArg::Cap(StdId::Led(0)),
            StdArg::Cap(StdId::Display(0)),
            StdArg::I64(t),
            StdArg::I64(prev),
        ];
        let a = exec_with_resolver(
            &committed,
            args.clone(),
            &mut h_interp,
            &EmptyResolver,
            10_000,
        )
        .unwrap();
        let b = birc_exec(&image, args, &mut h_birc, &EmptyResolver, 10_000).unwrap();
        assert_eq!(a, b);
        assert_eq!(a[4], StdRes::Bool(true));
        let StdRes::I64(k) = a[6] else {
            panic!("key state")
        };
        prev = k;
        seen.push(band(&h_interp));
    }
    assert_eq!(h_interp.periph.framebuffer, h_birc.periph.framebuffer);
    // Tick 0: all keys dim, with 2 px black gaps between them.
    assert_eq!(seen[0], dim);
    assert_eq!(h_interp.periph.pixel(100, 63), 0);
    // E (key 2) bright while held, then A (key 4), then all dim again.
    let lit = |k: usize| -> Vec<u16> {
        (0..5)
            .map(|i| if i == k { bright[i] } else { dim[i] })
            .collect()
    };
    assert_eq!(seen[1], lit(2));
    assert_eq!(seen[2], lit(2));
    assert_eq!(seen[3], lit(4));
    assert_eq!(seen[4], dim);
    // Redraws only on change: clear + 5 dim bands at tick 0, then 2 rects per key change
    // (zero-height draws are recorded but paint nothing).
    let painted = h_interp
        .periph
        .rects
        .iter()
        .filter(|r| r.3 > 0 && r.4 > 0)
        .count();
    assert_eq!(painted, 6 + 2 + 2 + 2);

    // The no_std VM, under the firmware policy (touch + audio + LED + display).
    let keys_grants = HwGrants {
        touch: 1,
        led: 1,
        display: 1,
        ..SPEAKER_GRANTS
    };
    let mut no_display: OtaSlotManager<2048> = OtaSlotManager::new(EFFECT_HW).with_hw(HwGrants {
        display: 0,
        ..keys_grants
    });
    assert!(matches!(
        no_display.install_initial(&birc("keys_tick")).unwrap_err(),
        EmbedError::HwDenied {
            family: 9,
            instance: 0
        }
    ));
    let mut mgr: OtaSlotManager<2048> = OtaSlotManager::new(EFFECT_HW).with_hw(keys_grants);
    mgr.install_initial(&birc("keys_tick")).unwrap();
    let mut host = KeysHost::default();
    host.piano.script = script.into_iter().collect();
    let mut scratch: VmScratch<160, 64> = VmScratch::new();
    let mut prev = 7;
    let mut step = |mgr: &mut OtaSlotManager<2048>, host: &mut KeysHost, t: i64, prev: &mut i64| {
        mgr.begin_frame().unwrap();
        let img = mgr.active_image().unwrap();
        let out = vm_exec(
            &img,
            &[
                HostArg::Cap(ResourceId::Touch(0)),
                HostArg::Cap(ResourceId::Audio(0)),
                HostArg::Cap(ResourceId::Led(0)),
                HostArg::Cap(ResourceId::Display(0)),
                HostArg::I64(t),
                HostArg::I64(*prev),
            ],
            host,
            &SliceResolver(&[]),
            &mut scratch,
            10_000,
        )
        .unwrap();
        match out.as_slice() {
            [HostResult::Cap(ResourceId::Touch(0)), HostResult::Cap(ResourceId::Audio(0)), HostResult::Cap(ResourceId::Led(0)), HostResult::Cap(ResourceId::Display(0)), HostResult::Bool(true), HostResult::I64(0), HostResult::I64(k)] => {
                *prev = *k
            }
            other => panic!("{other:?}"),
        }
        mgr.end_frame_quiescent();
    };
    for t in 0..2 {
        step(&mut mgr, &mut host, t, &mut prev);
    }
    // touch -> draw -> LED -> tone. Tick 0: clear + 5 dim keys, silence; tick 1: E key.
    // (The previous key was "none", entry 7, drawn off-panel at y = 448.)
    assert_eq!(
        host.piano.events,
        [
            ("touch", 0),
            ("rect", 0),
            ("rect", 0),
            ("rect", 64),
            ("rect", 128),
            ("rect", 192),
            ("rect", 256),
            ("led", 0),
            ("tone", 0),
            ("touch", 1),
            ("rect", 448),
            ("rect", 128),
            ("led", 0x1e1e00),
            ("tone", 659),
        ]
    );
    assert_eq!(
        host.rects.last(),
        Some(&(0, 128, 240, 62, i64::from(bright[2])))
    );

    // v2 swaps in: minor pentatonic an octave down, new palette.
    assert!(matches!(
        mgr.apply_ota(&birc("keys_tick_v2")),
        Ok(OtaApplyOutcome::SwappedImmediately(_))
    ));
    host.piano.events.clear();
    host.piano.script.clear();
    host.piano.script.push_back((1, 0, 64));
    step(&mut mgr, &mut host, 2, &mut prev);
    assert_eq!(
        host.piano.events,
        [
            ("touch", 1),
            ("rect", 128),
            ("rect", 64),
            ("led", 0x180028),
            ("tone", 311)
        ]
    );

    // The std sim: bad sizes and colours are EINVAL; off-panel rects clip to nothing.
    let mut sim = binaric::interp::PeriphSim::default();
    assert_eq!(sim.fill_rect(0, 0, 0, -1, 4, 0), (false, 22));
    assert_eq!(sim.fill_rect(0, 0, 0, 4, 4, 0x1_0000), (false, 22));
    assert_eq!(sim.fill_rect(0, -10, 300, 20, 100, 0xFFFF), (true, 0));
    assert_eq!(
        (sim.pixel(9, 319), sim.pixel(10, 319), sim.pixel(9, 299)),
        (0xFFFF, 0, 0)
    );
}

/// Jukebox host: an in-memory directory plus ordered events.
#[derive(Default)]
struct JukeHost {
    files: std::collections::BTreeMap<String, Vec<u8>>,
    events: Vec<(&'static str, i64)>,
}

impl EmbedHost for JukeHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
    fn file_read(
        &mut self,
        dir: u16,
        name: &str,
        offset: i64,
        out: &mut [u8],
    ) -> (bool, usize, i64) {
        assert_eq!((dir, name), (0, "SONG.BIN"));
        let Some(f) = self.files.get(name) else {
            self.events.push(("read", -2));
            return (false, 0, 2);
        };
        let start = (offset as usize).min(f.len());
        let n = out.len().min(f.len() - start);
        out[..n].copy_from_slice(&f[start..start + n]);
        self.events.push(("read", n as i64));
        (true, n, 0)
    }
    fn file_write(&mut self, dir: u16, name: &str, data: &[u8]) -> (bool, i64) {
        assert_eq!(dir, 0);
        self.events.push(("write", data.len() as i64));
        self.files.insert(name.to_string(), data.to_vec());
        (true, 0)
    }
    fn tone_play(
        &mut self,
        _out: u16,
        freq_hz: i64,
        duration_ms: i64,
        _volume_bp: i64,
    ) -> (bool, i64) {
        self.events.push(("tone", freq_hz * 100_000 + duration_ms));
        (true, 0)
    }
    fn led_write(&mut self, strip: u16, rgb: &[u8]) -> (bool, i64) {
        assert_eq!(strip, 0);
        let v = rgb.iter().fold(0i64, |acc, &b| acc << 8 | i64::from(b));
        self.events
            .push(("led", if rgb.is_empty() { -1 } else { v }));
        (true, 0)
    }
}

#[test]
fn esp32s3_jukebox_plays_the_card() {
    use binaric::bytecode::vm_exec as birc_exec;
    use binaric::interp::{exec_with_resolver, EmptyResolver, HostArg as StdArg, RecordingHost};
    use binaric::ir::ResourceId as StdId;

    let src = std::fs::read_to_string(app_path("jukebox_tick", "sexpr")).unwrap();
    let committed = canonicalize_and_hash(&parse_program(&src).unwrap()).unwrap();
    let image = compile_to_bytecode(&committed);
    let std_args = |t: i64| {
        vec![
            StdArg::Cap(StdId::Audio(0)),
            StdArg::Cap(StdId::Led(0)),
            StdArg::Cap(StdId::Dir(0)),
            StdArg::I64(t),
        ]
    };
    // Fresh card: tick 0 writes the built-in song, and every engine ends with the same card.
    let mut h_interp = RecordingHost::default();
    let mut h_birc = RecordingHost::default();
    for t in 0..3 {
        let a = exec_with_resolver(
            &committed,
            std_args(t),
            &mut h_interp,
            &EmptyResolver,
            10_000,
        )
        .unwrap();
        let b = birc_exec(&image, std_args(t), &mut h_birc, &EmptyResolver, 10_000).unwrap();
        assert_eq!(a, b);
    }
    assert_eq!(h_interp.periph.files, h_birc.periph.files);
    let song = h_interp.periph.files[&(0, "SONG.BIN".to_string())].clone();
    assert_eq!(song.len(), 256);
    assert_eq!(&song[..4], &[0x02, 0x93, 30, 8]); // E5 = 659 Hz, 300 ms, 8 %
    let freqs: Vec<i64> = h_interp.periph.tones.iter().map(|t| t.1).collect();
    assert_eq!(freqs, [659, 0, 659, 0, 698, 0]);

    // The no_std VM under the firmware policy.
    let juke_grants = HwGrants {
        led: 1,
        dir: 1,
        ..SPEAKER_GRANTS
    };
    let mut no_dir: OtaSlotManager<2048> = OtaSlotManager::new(EFFECT_HW).with_hw(HwGrants {
        dir: 0,
        ..juke_grants
    });
    assert!(matches!(
        no_dir.install_initial(&birc("jukebox_tick")).unwrap_err(),
        EmbedError::HwDenied {
            family: 10,
            instance: 0
        }
    ));
    let mut mgr: OtaSlotManager<2048> = OtaSlotManager::new(EFFECT_HW).with_hw(juke_grants);
    mgr.install_initial(&birc("jukebox_tick")).unwrap();
    let mut scratch: VmScratch<160, 1024> = VmScratch::new();
    let mut step = |mgr: &mut OtaSlotManager<2048>, host: &mut JukeHost, t: i64| {
        mgr.begin_frame().unwrap();
        let img = mgr.active_image().unwrap();
        let out = vm_exec(
            &img,
            &[
                HostArg::Cap(ResourceId::Audio(0)),
                HostArg::Cap(ResourceId::Led(0)),
                HostArg::Cap(ResourceId::Dir(0)),
                HostArg::I64(t),
            ],
            host,
            &SliceResolver(&[]),
            &mut scratch,
            10_000,
        )
        .unwrap();
        assert!(matches!(
            out.as_slice(),
            [
                HostResult::Cap(ResourceId::Audio(0)),
                HostResult::Cap(ResourceId::Led(0)),
                HostResult::Cap(ResourceId::Dir(0)),
                HostResult::Bool(true),
                HostResult::I64(0)
            ]
        ));
        mgr.end_frame_quiescent();
    };
    let mut host = JukeHost::default();
    step(&mut mgr, &mut host, 0);
    step(&mut mgr, &mut host, 1);
    // read (missing) -> write -> LED -> note -> dark -> rest; then from the card, no write.
    assert_eq!(
        host.events,
        [
            ("read", -2),
            ("write", 256),
            ("led", 0x002800),
            ("tone", 659 * 100_000 + 270),
            ("led", 0),
            ("tone", 30),
            ("read", 8),
            ("led", 0x002800),
            ("tone", 659 * 100_000 + 270),
            ("led", 0),
            ("tone", 30),
        ]
    );
    assert_eq!(host.files["SONG.BIN"], song);

    // A user's two-note song: slot 2 is past the end, so it is silent and zero-length.
    let mut host = JukeHost::default();
    host.files.insert(
        "SONG.BIN".into(),
        vec![
            0x01, 0x06, 20, 8, 40, 0, 0, 0, 0x01, 0x4a, 10, 8, 0, 0, 40, 0,
        ],
    );
    for t in 0..3 {
        step(&mut mgr, &mut host, t);
    }
    assert_eq!(
        host.events,
        [
            ("read", 8),
            ("led", 0x280000),
            ("tone", 262 * 100_000 + 170),
            ("led", 0),
            ("tone", 30),
            ("read", 8),
            ("led", 0x000028),
            ("tone", 330 * 100_000 + 70),
            ("led", 0),
            ("tone", 30),
            ("read", 0),
            ("led", -1),
            ("tone", 0),
            ("led", 0),
            ("tone", 0),
        ]
    );
}

#[test]
fn dir_names_stay_inside_the_directory() {
    use binaric::interp::PeriphSim;
    use binaric_embed::is_short_name;
    for ok in ["SONG.BIN", "a", "README", "x_1-2.TXT", "song.bin"] {
        assert!(is_short_name(ok), "{ok}");
    }
    for bad in [
        "",
        "../SONG.BIN",
        "A/B",
        "TOOLONGNAME",
        "SONG.BINX",
        ".BIN",
        "SONG.",
        "A.B.C",
        "SÖNG",
        "C:X",
    ] {
        assert!(!is_short_name(bad), "{bad}");
    }
    let mut sim = PeriphSim::default();
    assert_eq!(sim.file_read(0, "SONG.BIN", 0, 8), (false, vec![], 2));
    assert_eq!(sim.file_write(0, "../X", b"no"), (false, 22));
    assert_eq!(sim.file_write(0, "song.bin", b"hello"), (true, 0));
    assert_eq!(
        sim.file_read(0, "SONG.BIN", 3, 10),
        (true, b"lo".to_vec(), 0)
    );
    assert_eq!(sim.file_read(1, "SONG.BIN", 0, 1), (false, vec![], 2)); // another dir
    assert_eq!(sim.file_read(0, "SONG.BIN", -1, 1), (false, vec![], 22));

    // The engines refuse a bad name before the host sees it.
    let src = r#"(program [hw] ((%s (cap dir:0))) -> ((cap dir:0) bool i64)
  (%n (const str "../ESCAPE"))
  (%d (const bytes #x"00"))
  ((%s1 %ok %err) (periph file_write 0 %s %n %d))
  (results %s1 %ok %err))"#;
    let committed = canonicalize_and_hash(&parse_program(src).unwrap()).unwrap();
    let mut h = binaric::interp::RecordingHost::default();
    let out = binaric::interp::exec_with_resolver(
        &committed,
        vec![binaric::interp::HostArg::Cap(binaric::ir::ResourceId::Dir(
            0,
        ))],
        &mut h,
        &binaric::interp::EmptyResolver,
        100,
    )
    .unwrap();
    assert_eq!(format!("{:?}", &out[1..]), "[Bool(false), I64(22)]");
    assert!(h.periph.files.is_empty());
}

#[test]
fn esp32s3_sd_policy_matches_the_board() {
    use binaric::device::DevicePolicy;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let policy = DevicePolicy::load(&root.join("devices/policies/fnk0104-sd.policy.json")).unwrap();
    let caps: Vec<&str> = policy.caps.iter().map(String::as_str).collect();
    assert_eq!(caps, ["audio:0", "dir:0", "display:0", "led:0", "touch:0"]);
}

/// Writes the simulated panel as a PNG (only when `BINARIC_DUMP_PNG` names a file).
fn dump_png(sim: &binaric::interp::PeriphSim) {
    let Ok(path) = std::env::var("BINARIC_DUMP_PNG") else {
        return;
    };
    let (w, h) = (
        binaric::interp::DISPLAY_SIM_W as usize,
        binaric::interp::DISPLAY_SIM_H as usize,
    );
    let mut raw = Vec::with_capacity(h * (1 + w * 3));
    for y in 0..h {
        raw.push(0);
        for x in 0..w {
            let p = sim.pixel(x as i64, y as i64);
            raw.extend([
                ((p >> 11) << 3) as u8,
                (((p >> 5) & 63) << 2) as u8,
                ((p & 31) << 3) as u8,
            ]);
        }
    }
    // Stored (uncompressed) deflate blocks keep this dependency-free.
    let mut z = vec![0x78, 0x01];
    for (i, chunk) in raw.chunks(65535).enumerate() {
        let last = (i + 1) * 65535 >= raw.len();
        z.push(u8::from(last));
        z.extend((chunk.len() as u16).to_le_bytes());
        z.extend((!(chunk.len() as u16)).to_le_bytes());
        z.extend(chunk);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for &x in &raw {
        a = (a + u32::from(x)) % 65521;
        b = (b + a) % 65521;
    }
    z.extend((b << 16 | a).to_be_bytes());
    let crc = |data: &[u8]| {
        let mut c = 0xFFFF_FFFFu32;
        for &x in data {
            c ^= u32::from(x);
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
        }
        !c
    };
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut chunk = |kind: &[u8], data: &[u8]| {
        png.extend((data.len() as u32).to_be_bytes());
        let mut body = kind.to_vec();
        body.extend(data);
        png.extend(&body);
        png.extend(crc(&body).to_be_bytes());
    };
    let mut ihdr = (w as u32).to_be_bytes().to_vec();
    ihdr.extend((h as u32).to_be_bytes());
    ihdr.extend([8, 2, 0, 0, 0]);
    chunk(b"IHDR", &ihdr);
    chunk(b"IDAT", &z);
    chunk(b"IEND", &[]);
    std::fs::write(path, png).unwrap();
}

/// Sketch host: replays touches, records the order of touch and display calls.
#[derive(Default)]
struct SketchHost {
    script: std::collections::VecDeque<(i64, i64, i64)>,
    events: Vec<&'static str>,
    texts: Vec<String>,
    files: std::collections::BTreeMap<String, Vec<u8>>,
}

impl EmbedHost for SketchHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
    fn touch_read(&mut self, _panel: u16) -> (bool, i64, i64, i64, i64) {
        let (c, x, y) = self.script.pop_front().unwrap_or((0, 0, 0));
        self.events.push("touch");
        (true, c, x, y, 0)
    }
    fn fill_rect(&mut self, _d: u16, _x: i64, _y: i64, _w: i64, _h: i64, _c: i64) -> (bool, i64) {
        self.events.push("rect");
        (true, 0)
    }
    fn draw_text(
        &mut self,
        _d: u16,
        _x: i64,
        _y: i64,
        text: &str,
        style: binaric_embed::TextStyle,
    ) -> (bool, i64) {
        assert!(style.is_valid());
        self.events.push("text");
        self.texts.push(text.to_string());
        (true, 0)
    }
    fn tone_play(&mut self, _out: u16, _f: i64, _d: i64, _v: i64) -> (bool, i64) {
        self.events.push("tone");
        (true, 0)
    }
    fn led_write(&mut self, _strip: u16, _rgb: &[u8]) -> (bool, i64) {
        self.events.push("led");
        (true, 0)
    }
    fn file_read(
        &mut self,
        _dir: u16,
        name: &str,
        offset: i64,
        out: &mut [u8],
    ) -> (bool, usize, i64) {
        self.events.push("read");
        let Some(data) = self.files.get(name) else {
            return (false, 0, 2);
        };
        let rest = data.get(offset as usize..).unwrap_or(&[]);
        let n = rest.len().min(out.len());
        out[..n].copy_from_slice(&rest[..n]);
        (true, n, 0)
    }
    fn file_write(&mut self, _dir: u16, name: &str, data: &[u8]) -> (bool, i64) {
        self.events.push("write");
        self.files.insert(name.to_string(), data.to_vec());
        (true, 0)
    }
}

#[test]
fn esp32s3_sketch_draws_text_and_dots() {
    use binaric::bytecode::vm_exec as birc_exec;
    use binaric::interp::{exec_with_resolver, EmptyResolver, HostArg as StdArg, RecordingHost};
    use binaric::ir::ResourceId as StdId;

    let src = std::fs::read_to_string(app_path("sketch_tick", "sexpr")).unwrap();
    let committed = canonicalize_and_hash(&parse_program(&src).unwrap()).unwrap();
    let image = compile_to_bytecode(&committed);
    let script = [
        (0, 0, 0),
        (1, 120, 200),
        (1, 100, 210),
        (2, 50, 150),
        (1, 60, 160),
    ];
    let mut h_interp = RecordingHost::default();
    let mut h_birc = RecordingHost::default();
    h_interp.periph.touch_script = script.into_iter().collect();
    h_birc.periph.touch_script = script.into_iter().collect();
    let (bg, ink) = (rgb565(0, 0, 48), rgb565(255, 220, 0));
    let mut snaps = Vec::new();
    for t in 0..5 {
        let args = vec![
            StdArg::Cap(StdId::Touch(0)),
            StdArg::Cap(StdId::Display(0)),
            StdArg::I64(t),
        ];
        let a = exec_with_resolver(
            &committed,
            args.clone(),
            &mut h_interp,
            &EmptyResolver,
            10_000,
        )
        .unwrap();
        let b = birc_exec(&image, args, &mut h_birc, &EmptyResolver, 10_000).unwrap();
        assert_eq!(a, b);
        assert_eq!(h_interp.periph.framebuffer, h_birc.periph.framebuffer);
        snaps.push(h_interp.periph.clone());
    }
    // Tick 0: the title's "B" (top-left pixel of its first row, at scale 4) is white.
    assert_eq!(snaps[0].pixel(36, 16), 0xFFFF);
    assert_eq!(snaps[0].pixel(5, 200), bg);
    // Dots under the finger, then two fingers clear the canvas, then a new dot.
    assert_eq!(snaps[1].pixel(120, 200), ink);
    assert_eq!(
        (snaps[2].pixel(120, 200), snaps[2].pixel(100, 210)),
        (ink, ink)
    );
    assert_eq!(
        (snaps[3].pixel(120, 200), snaps[3].pixel(50, 150)),
        (bg, bg)
    );
    assert_eq!(snaps[4].pixel(60, 160), ink);
    assert_eq!(snaps[4].texts.last().unwrap().3, "x=60 y=160     ");
    dump_png(&snaps[2]);

    // The no_std VM: touch first, then the display; title text only on redraw frames.
    let sketch_grants = HwGrants {
        touch: 1,
        display: 1,
        ..HwGrants::NONE
    };
    let mut no_touch: OtaSlotManager<2048> = OtaSlotManager::new(EFFECT_HW).with_hw(HwGrants {
        touch: 0,
        ..sketch_grants
    });
    assert!(matches!(
        no_touch.install_initial(&birc("sketch_tick")).unwrap_err(),
        EmbedError::HwDenied {
            family: 8,
            instance: 0
        }
    ));
    let mut mgr: OtaSlotManager<2048> = OtaSlotManager::new(EFFECT_HW).with_hw(sketch_grants);
    mgr.install_initial(&birc("sketch_tick")).unwrap();
    let mut host = SketchHost {
        script: script.into_iter().collect(),
        ..Default::default()
    };
    let mut scratch: VmScratch<160, 256> = VmScratch::new();
    for t in 0..2 {
        mgr.begin_frame().unwrap();
        let img = mgr.active_image().unwrap();
        let out = vm_exec(
            &img,
            &[
                HostArg::Cap(ResourceId::Touch(0)),
                HostArg::Cap(ResourceId::Display(0)),
                HostArg::I64(t),
            ],
            &mut host,
            &SliceResolver(&[]),
            &mut scratch,
            10_000,
        )
        .unwrap();
        assert!(matches!(
            out.as_slice(),
            [_, _, HostResult::Bool(true), HostResult::I64(0)]
        ));
        mgr.end_frame_quiescent();
    }
    let tick = [
        "touch", "rect", "text", "text", "text", "text", "rect", "text",
    ];
    assert_eq!(host.events, [tick, tick].concat());
    assert_eq!(
        host.texts[..5],
        [
            "Binaric",
            "on ESP32-S3",
            "draw with a finger",
            "two fingers clear",
            "x=0 y=0     "
        ]
    );
    assert_eq!(host.texts[9], "x=120 y=200     ");
}

#[test]
fn draw_text_style_and_font() {
    use binaric_embed::{text_runs, TextStyle};
    let mut sim = binaric::interp::PeriphSim::default();
    let bad = [
        TextStyle {
            scale: 0,
            fg: 0,
            bg: 0,
        },
        TextStyle {
            scale: 9,
            fg: 0,
            bg: 0,
        },
        TextStyle {
            scale: 1,
            fg: 0x1_0000,
            bg: 0,
        },
        TextStyle {
            scale: 1,
            fg: 0,
            bg: -2,
        },
    ];
    for st in bad {
        assert_eq!(sim.draw_text(0, 0, 0, "x", st), (false, 22));
    }
    assert_eq!(
        sim.draw_text(
            0,
            0,
            0,
            &"x".repeat(256),
            TextStyle {
                scale: 1,
                fg: 1,
                bg: 0
            }
        ),
        (false, 22)
    );
    // "I" at scale 1, opaque: its cell is 6x8; the stem is the middle column.
    let mut sim = binaric::interp::PeriphSim::default();
    assert_eq!(
        sim.draw_text(
            0,
            10,
            20,
            "I",
            TextStyle {
                scale: 1,
                fg: 0xFFFF,
                bg: 0x0001
            }
        ),
        (true, 0)
    );
    let col: Vec<u16> = (20..28).map(|y| sim.pixel(12, y)).collect();
    assert_eq!(
        col,
        [0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0001, 0x0001]
    );
    assert_eq!(sim.pixel(15, 20), 0x0001); // spacing column
    assert_eq!(sim.pixel(16, 20), 0); // outside the cell
                                      // Transparent background paints only the glyph; non-ASCII draws as '?'.
    let mut n = 0;
    text_runs(
        "\u{e9}",
        0,
        0,
        TextStyle {
            scale: 2,
            fg: 1,
            bg: -1,
        },
        |_, _, w, h, c| {
            assert_eq!((h, c), (2, 1));
            n += w / 2;
        },
    );
    let q: u32 = binaric_embed::glyph(b'?')
        .iter()
        .map(|r| r.count_ones())
        .sum();
    assert_eq!(n as u32, q);
}

/// Echo's sequence: splitmix64(seed + (k + 1) * golden) & 3, as gen_echo.py emits it.
fn echo_pad(seed: i64, k: i64) -> i64 {
    let mut h = (seed as u64).wrapping_add(((k + 1) as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    h = (h ^ (h >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h = (h ^ (h >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    ((h ^ (h >> 31)) & 3) as i64
}

fn echo_touch(pad: i64) -> (i64, i64, i64) {
    (1, 60 + 120 * (pad & 1), 110 + 140 * (pad >> 1))
}

#[test]
fn esp32s3_echo_plays_a_game() {
    use binaric::bytecode::vm_exec as birc_exec;
    use binaric::interp::{
        exec_with_resolver, EmptyResolver, HostArg as StdArg, HostResult as StdRes, RecordingHost,
    };
    use binaric::ir::ResourceId as StdId;

    let src = std::fs::read_to_string(app_path("echo_tick", "sexpr")).unwrap();
    let committed = canonicalize_and_hash(&parse_program(&src).unwrap()).unwrap();
    let image = compile_to_bytecode(&committed);
    let mut hi = RecordingHost::default();
    let mut hb = RecordingHost::default();
    let (mut s0, mut s1) = (0i64, 0i64);
    let mut t = 0i64;
    let mut step = |touch: (i64, i64, i64), hi: &mut RecordingHost, hb: &mut RecordingHost| {
        hi.periph.touch_script.push_back(touch);
        hb.periph.touch_script.push_back(touch);
        let args = vec![
            StdArg::Cap(StdId::Touch(0)),
            StdArg::Cap(StdId::Audio(0)),
            StdArg::Cap(StdId::Led(0)),
            StdArg::Cap(StdId::Display(0)),
            StdArg::Cap(StdId::Dir(0)),
            StdArg::I64(t),
            StdArg::I64(s0),
            StdArg::I64(s1),
        ];
        let a = exec_with_resolver(&committed, args.clone(), hi, &EmptyResolver, 10_000).unwrap();
        let b = birc_exec(&image, args, hb, &EmptyResolver, 10_000).unwrap();
        assert_eq!(a, b);
        assert_eq!(hi.periph.framebuffer, hb.periph.framebuffer);
        let [.., StdRes::Bool(ok), StdRes::I64(err), StdRes::I64(n0), StdRes::I64(n1)] =
            a.as_slice()
        else {
            panic!("{a:?}")
        };
        assert!(*ok, "err {err}");
        (s0, s1) = (*n0, *n1);
        t += 1;
        (s0, s1)
    };
    let none = (0, 0, 0);
    let phase = |s1: i64| s1 & 15;
    let status = |h: &RecordingHost| h.periph.texts.last().unwrap().3.clone();

    // Attract: the board is drawn, nothing plays.
    let (_, s) = step(none, &mut hi, &mut hb);
    assert_eq!(phase(s), 0);
    assert_eq!(status(&hi), "tap!  best:0 ");
    assert_eq!(hi.periph.texts[0].3, "ECHO");
    // A tap starts round 1; the seed is the tap's time and place.
    let (seed, s) = step(echo_touch(0), &mut hi, &mut hb);
    assert_eq!(seed, 2_654_435_761 + 60 * 31 + 110);
    assert_eq!(phase(s), 1);
    assert_eq!(status(&hi), "watch round1 ");
    // The board shows one pad (with its note and LED color), then it is the player's turn.
    let notes_before = hi.periph.tones.len();
    let (_, s) = step(none, &mut hi, &mut hb);
    assert_eq!(phase(s), 2);
    let first = echo_pad(seed, 0);
    let freqs = [392, 523, 659, 784];
    let played: Vec<i64> = hi.periph.tones[notes_before..]
        .iter()
        .map(|t| t.1)
        .filter(|&f| f > 0)
        .collect();
    assert_eq!(played, [freqs[first as usize]]);
    // Correct: round 2 replays two pads.
    let (_, s) = step(echo_touch(first), &mut hi, &mut hb);
    assert_eq!((phase(s), (s >> 4) & 255), (1, 2));
    assert_eq!(status(&hi), "watch round2 ");
    let (_, s) = step(none, &mut hi, &mut hb);
    assert_eq!(phase(s), 1);
    let (_, s) = step(none, &mut hi, &mut hb);
    assert_eq!(phase(s), 2);
    assert_eq!(status(&hi), "go!   round2 ");
    let (_, s) = step(echo_touch(first), &mut hi, &mut hb);
    assert_eq!(phase(s), 2);
    // Holding a finger down is one press, not many.
    let (_, s) = step(echo_touch(first), &mut hi, &mut hb);
    assert_eq!((phase(s), (s >> 12) & 255), (2, 1));
    step(none, &mut hi, &mut hb);
    dump_png(&hi.periph);
    // Wrong pad: buzz, then back to attract with the score.
    let wrong = (echo_pad(seed, 1) + 1) & 3;
    let (_, s) = step(echo_touch(wrong), &mut hi, &mut hb);
    assert_eq!(phase(s), 3);
    let (_, s) = step(none, &mut hi, &mut hb);
    assert_eq!(phase(s), 0);
    assert_eq!(hi.periph.tones.last().unwrap().1, 0);
    assert!(hi.periph.tones.iter().any(|t| t.1 == 110 && t.2 == 700));
    assert_eq!(status(&hi), "tap!  best:1 ");
    // The best score went to the card, and the attract screen shows it.
    assert_eq!(hi.periph.files[&(0, "ECHO.BIN".to_string())], [1]);
    assert_eq!((s >> 24) & 255, 1);
    // Touches in the status bar are not pads.
    let (_, s) = step((1, 60, 20), &mut hi, &mut hb);
    assert_eq!(phase(s), 0);
    assert_eq!(status(&hi), "tap!  best:1 ");
    // A fresh boot with the same card reads the best score back.
    let mut fresh = RecordingHost::default();
    fresh.periph.files = hi.periph.files.clone();
    fresh.periph.touch_script.push_back(none);
    let args = vec![
        StdArg::Cap(StdId::Touch(0)),
        StdArg::Cap(StdId::Audio(0)),
        StdArg::Cap(StdId::Led(0)),
        StdArg::Cap(StdId::Display(0)),
        StdArg::Cap(StdId::Dir(0)),
        StdArg::I64(0),
        StdArg::I64(0),
        StdArg::I64(0),
    ];
    exec_with_resolver(&committed, args, &mut fresh, &EmptyResolver, 10_000).unwrap();
    assert_eq!(status(&fresh), "tap!  best:1 ");

    // The no_std VM, with the firmware's register budget, agrees on state.
    let grants = HwGrants {
        touch: 1,
        audio: 1,
        led: 1,
        display: 1,
        dir: 1,
        ..HwGrants::NONE
    };
    let mut mgr: OtaSlotManager<4096> = OtaSlotManager::new(EFFECT_HW).with_hw(grants);
    mgr.install_initial(&birc("echo_tick")).unwrap();
    let mut host = SketchHost {
        script: [none, echo_touch(2)].into_iter().collect(),
        ..Default::default()
    };
    let mut scratch: VmScratch<160, 256> = VmScratch::new();
    let mut state = (0, 0);
    for t in 0..2 {
        mgr.begin_frame().unwrap();
        let img = mgr.active_image().unwrap();
        let args = [
            HostArg::Cap(ResourceId::Touch(0)),
            HostArg::Cap(ResourceId::Audio(0)),
            HostArg::Cap(ResourceId::Led(0)),
            HostArg::Cap(ResourceId::Display(0)),
            HostArg::Cap(ResourceId::Dir(0)),
            HostArg::I64(t),
            HostArg::I64(state.0),
            HostArg::I64(state.1),
        ];
        let out = vm_exec(
            &img,
            &args,
            &mut host,
            &SliceResolver(&[]),
            &mut scratch,
            10_000,
        )
        .unwrap();
        let [.., HostResult::Bool(true), HostResult::I64(0), HostResult::I64(a), HostResult::I64(b)] =
            out.as_slice()
        else {
            panic!("echo returned an error")
        };
        state = (*a, *b);
        mgr.end_frame_quiescent();
    }
    assert_eq!(state.0, 2_654_435_761 + 60 * 31 + 250);
    assert_eq!(state.1 & 15, 1);
    // One tick's effect order: touch, screen, pause, LED on, pad lit, note, LED off, pad dim, rest.
    // Tick 0 also reads the best score; the card is independent of the screen, so it lands where the schedule puts it.
    let tick0 = [
        "touch", "rect", "read", "rect", "rect", "rect", "rect", "text", "text", "tone", "led",
        "rect", "tone", "led", "rect", "tone",
    ];
    let tick = [
        "touch", "rect", "rect", "rect", "rect", "rect", "text", "text", "tone", "led", "rect",
        "tone", "led", "rect", "tone",
    ];
    assert_eq!(host.events, [&tick0[..], &tick[..]].concat());
    // Register allocation reuses registers: Echo fits the budget every other app uses.
    assert!(scratch.peak_regs_used <= 80, "{}", scratch.peak_regs_used);
}

#[test]
fn esp32s3_canvas_saves_to_the_card() {
    use binaric::bytecode::vm_exec as birc_exec;
    use binaric::interp::{
        exec_with_resolver, EmptyResolver, HostArg as StdArg, HostResult as StdRes, RecordingHost,
    };
    use binaric::ir::ResourceId as StdId;

    const NBYTES: usize = 139;
    let src = std::fs::read_to_string(app_path("canvas_tick", "sexpr")).unwrap();
    let committed = canonicalize_and_hash(&parse_program(&src).unwrap()).unwrap();
    let image = compile_to_bytecode(&committed);
    let (bg, ink) = (6u16, 65248u16);
    // One "boot" of the board: ticks from 0, state threaded, the card (files) kept across boots.
    let boot = |files: &std::collections::BTreeMap<(u16, String), Vec<u8>>,
                script: &[(i64, i64, i64)]| {
        let mut hi = RecordingHost::default();
        let mut hb = RecordingHost::default();
        hi.periph.files = files.clone();
        hb.periph.files = files.clone();
        hi.periph.touch_script = script.iter().copied().collect();
        hb.periph.touch_script = script.iter().copied().collect();
        let (mut bm, mut s) = (vec![0u8; NBYTES], 0i64);
        let mut frames = Vec::new();
        for t in 0..script.len() as i64 {
            let args = vec![
                StdArg::Cap(StdId::Touch(0)),
                StdArg::Cap(StdId::Display(0)),
                StdArg::Cap(StdId::Dir(0)),
                StdArg::I64(t),
                StdArg::Bytes(bm.clone()),
                StdArg::I64(s),
            ];
            let a = exec_with_resolver(&committed, args.clone(), &mut hi, &EmptyResolver, 100_000)
                .unwrap();
            let b = birc_exec(&image, args, &mut hb, &EmptyResolver, 100_000).unwrap();
            assert_eq!(a, b);
            assert_eq!(hi.periph.framebuffer, hb.periph.framebuffer);
            let [.., StdRes::Bool(true), StdRes::I64(0), StdRes::Bytes(nbm), StdRes::I64(ns)] =
                a.as_slice()
            else {
                panic!("tick {t}: {a:?}")
            };
            (bm, s) = (nbm.clone(), *ns);
            frames.push(hi.periph.clone());
        }
        (hi.periph, frames, bm)
    };
    // Cell (col, row) -> a pixel inside it.
    let at = |c: i64, r: i64| (c * 8 + 3, 24 + r * 8 + 3);

    // First boot, empty card: draw two cells, lift (saves), touch the bar (ignored).
    let empty = Default::default();
    let (sim, frames, bm) = boot(
        &empty,
        &[
            (0, 0, 0),
            (1, 100, 100),
            (1, 140, 100),
            (0, 0, 0),
            (1, 50, 10),
            (0, 0, 0),
        ],
    );
    assert_eq!(frames[0].texts.last().unwrap().3, "Binaric canvas      ");
    assert_eq!(frames[0].pixel(at(12, 9).0, at(12, 9).1), bg);
    assert_eq!(frames[1].pixel(at(12, 9).0, at(12, 9).1), ink);
    assert_eq!(frames[1].texts.last().unwrap().3, "x=100 y=100         ");
    assert_eq!(frames[2].pixel(at(17, 9).0, at(17, 9).1), ink);
    assert_eq!(frames[3].texts.last().unwrap().3, "saved SKETCH.BIN    ");
    let saved = sim
        .files
        .get(&(0, "SKETCH.BIN".to_string()))
        .expect("saved on lift")
        .clone();
    assert_eq!(saved, bm);
    let cell = |i: usize| saved[i / 8] >> (i % 8) & 1;
    assert_eq!(
        (0..1110).filter(|&i| cell(i) == 1).collect::<Vec<_>>(),
        [9 * 30 + 12, 9 * 30 + 17]
    );
    // Only one write: the bar touch changed nothing, so its lift does not save.
    assert_eq!(frames[5].files, frames[3].files);
    dump_png(&frames[2]);

    // Second boot: the drawing comes back from the card.
    let (_, frames, _) = boot(&sim.files, &[(0, 0, 0)]);
    assert_eq!(frames[0].pixel(at(12, 9).0, at(12, 9).1), ink);
    assert_eq!(frames[0].pixel(at(17, 9).0, at(17, 9).1), ink);
    assert_eq!(frames[0].pixel(at(13, 9).0, at(13, 9).1), bg);

    // Two fingers clear, and the cleared canvas is saved on lift.
    let (sim2, frames, bm) = boot(&sim.files, &[(0, 0, 0), (2, 60, 60), (0, 0, 0)]);
    assert_eq!(frames[1].pixel(at(12, 9).0, at(12, 9).1), bg);
    assert_eq!(bm, vec![0; NBYTES]);
    assert_eq!(sim2.files[&(0, "SKETCH.BIN".to_string())], vec![0; NBYTES]);

    // The no_std VM with the firmware's budget: read the card, draw, save.
    let grants = HwGrants {
        touch: 1,
        display: 1,
        dir: 1,
        ..HwGrants::NONE
    };
    let mut mgr: OtaSlotManager<2048> = OtaSlotManager::new(EFFECT_HW).with_hw(grants);
    mgr.install_initial(&birc("canvas_tick")).unwrap();
    let mut host = SketchHost {
        script: [(0, 0, 0), (1, 100, 100), (0, 0, 0)].into_iter().collect(),
        ..Default::default()
    };
    host.files.insert("SKETCH.BIN".into(), saved.clone());
    let mut scratch: VmScratch<160, 1024> = VmScratch::new();
    let (mut bm, mut s) = ([0u8; NBYTES], 0i64);
    for t in 0..3 {
        mgr.begin_frame().unwrap();
        let img = mgr.active_image().unwrap();
        let args = [
            HostArg::Cap(ResourceId::Touch(0)),
            HostArg::Cap(ResourceId::Display(0)),
            HostArg::Cap(ResourceId::Dir(0)),
            HostArg::I64(t),
            HostArg::Bytes(&bm),
            HostArg::I64(s),
        ];
        let out = vm_exec(
            &img,
            &args,
            &mut host,
            &SliceResolver(&[]),
            &mut scratch,
            100_000,
        )
        .unwrap();
        let [.., HostResult::Bool(true), HostResult::I64(0), HostResult::Bytes(nbm), HostResult::I64(ns)] =
            out.as_slice()
        else {
            panic!("canvas returned an error")
        };
        bm.copy_from_slice(nbm);
        s = *ns;
        mgr.end_frame_quiescent();
    }
    // Tick 0 read the card and redrew it; the touch on a set cell changed nothing, so no write.
    assert_eq!(bm.to_vec(), saved);
    assert_eq!(host.events.iter().filter(|e| **e == "read").count(), 1);
    assert_eq!(host.events.iter().filter(|e| **e == "write").count(), 0);
    assert!(scratch.peak_str_used <= 1024);
}
