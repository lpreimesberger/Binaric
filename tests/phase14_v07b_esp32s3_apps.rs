//! The ESP32-S3 firmware (`firmware/esp32s3`) embeds committed `.birc` images. These tests keep
//! them honest on the host: each image must be exactly what its `.sexpr` compiles to, and the
//! firmware's compiled-in policy (effects `HW`, pin 45 only) must accept the blink apps and
//! reject the rogue one, with the same `#![no_std]` VM the board runs.

use binaric::bytecode::compile_to_bytecode;
use binaric::hash::canonicalize_and_hash;
use binaric::sexpr::parse_program;
use binaric_embed::{
    vm_exec, EmbedError, EmbedHost, HostArg, HostResult, HwGrants, OtaApplyOutcome,
    OtaSlotManager, PinSet, ResourceId, SliceResolver, VmScratch, EFFECT_HW,
};
use std::path::PathBuf;

const APPS: [&str; 3] = ["blink_tick", "blink_tick_v2", "rogue_pin"];

/// Mirror of the firmware's compiled-in policy (`firmware/esp32s3/src/bin/main.rs`).
const GRANTS: HwGrants = HwGrants {
    pins: PinSet::NONE.with(45),
    pwm: 0,
    i2c: 0,
    spi: 0,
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

fn run_ticks(mgr: &mut OtaSlotManager<512>, host: &mut PinHost, ticks: std::ops::Range<i64>) -> Vec<bool> {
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
    assert_eq!(run_ticks(&mut mgr, &mut host, 0..4), [false, true, false, true]);

    // Between frames the swap is immediate; v2 blinks at half the rate.
    assert!(matches!(mgr.apply_ota(&v2), Ok(OtaApplyOutcome::SwappedImmediately(_))));
    assert_eq!(run_ticks(&mut mgr, &mut host, 4..8), [false, false, true, true]);
    assert_eq!(host.writes.len(), 8);

    // Same images on a device that grants no pins: nothing installs.
    let mut locked: OtaSlotManager<512> = OtaSlotManager::new(EFFECT_HW);
    assert_eq!(locked.install_initial(&v1).unwrap_err(), EmbedError::PinDenied(45));
}
