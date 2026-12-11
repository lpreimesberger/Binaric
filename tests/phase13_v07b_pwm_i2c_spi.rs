//! v0.7b hardware tier: PWM, I2C and SPI on the same rails as GPIO (generic `PeriphCall`
//! contracts, instance in the cap, HW effect, default-deny grants).

use binaric::bytecode::{compile_to_bytecode, vm_exec};
use binaric::device::{DevicePolicy, Violation};
use binaric::embed_demo::embed_outputs_to_host;
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg, HostResult, I2cRegDevice, PeriphSim, RecordingHost,
    ERRNO_EINVAL, ERRNO_ENXIO,
};
use binaric::ir::{EffectMask, ResourceId};
use binaric::sexpr::parse_program;
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedError, EmbedHost, HostArg as EmbedHostArg, HwGrants,
    OtaSlotManager, ResourceId as EmbedResourceId, SliceResolver, VmScratch, XipImage, EFFECT_HW,
};
use std::path::Path;

const ALL_EMBED_EFFECTS: u64 = 0x3FF;

/// PWM 1 kHz @ 25%, write 3 bytes at EEPROM (0x50) register 0x10, read them back, SPI loopback.
const PERIPH_SRC: &str = r#"(program [hw] ((%pw (cap pwm:0)) (%bus (cap i2c:1)) (%sp (cap spi:0))) -> ((cap pwm:0) bool i64 (cap i2c:1) bool bytes i64 (cap spi:0) bool bytes i64)
  (%f (const i64 1000))
  (%d (const i64 2500))
  ((%pw1 %pok %perr) (periph pwm_set 0 %pw %f %d))
  (%addr (const i64 80))
  (%wr (const bytes #x"10aabbcc"))
  (%z (const i64 0))
  ((%b1 %w_ok %w_d %w_e) (periph i2c_xfer 1 %bus %addr %wr %z))
  (%reg (const bytes #x"10"))
  (%three (const i64 3))
  ((%b2 %r_ok %r_d %r_e) (periph i2c_xfer 1 %b1 %addr %reg %three))
  (%tx (const bytes #x"deadbeef"))
  ((%sp1 %s_ok %s_d %s_e) (periph spi_xfer 0 %sp %tx))
  (results %pw1 %pok %perr %b2 %r_ok %r_d %r_e %sp1 %s_ok %s_d %s_e))"#;

fn compile_src(src: &str) -> CommittedProgram {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}\nsrc:\n{src}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("hash/check failed: {e}\nsrc:\n{src}"))
}

fn sim_with_eeprom() -> PeriphSim {
    let mut sim = PeriphSim::default();
    sim.i2c_devices.insert((1, 0x50), I2cRegDevice::default());
    sim
}

/// `no_std` host over the same simulated bank.
struct SimEmbedHost(PeriphSim);

impl EmbedHost for SimEmbedHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
    fn pwm_set(&mut self, ch: u16, freq_hz: i64, duty_bp: i64) -> (bool, i64) {
        self.0.pwm_set(ch, freq_hz, duty_bp)
    }
    fn i2c_xfer(
        &mut self,
        bus: u16,
        addr: i64,
        write: &[u8],
        out: &mut [u8],
    ) -> (bool, usize, i64) {
        let (ok, data, err) = self.0.i2c_xfer(bus, addr, write, out.len() as i64);
        out[..data.len()].copy_from_slice(&data);
        (ok, data.len(), err)
    }
    fn spi_xfer(&mut self, dev: u16, tx: &[u8], rx: &mut [u8]) -> (bool, usize, i64) {
        let (ok, data, err) = self.0.spi_xfer(dev, tx);
        rx[..data.len()].copy_from_slice(&data);
        (ok, data.len(), err)
    }
}

fn host_args() -> Vec<HostArg> {
    vec![
        HostArg::Cap(ResourceId::Pwm(0)),
        HostArg::Cap(ResourceId::I2c(1)),
        HostArg::Cap(ResourceId::Spi(0)),
    ]
}

#[test]
fn v07b_pwm_i2c_spi_three_way_equivalence() {
    let committed = compile_src(PERIPH_SRC);
    assert!(committed.program.declared_effects.contains(EffectMask::HW));
    let expected = vec![
        HostResult::Cap(ResourceId::Pwm(0)),
        HostResult::Bool(true),
        HostResult::I64(0),
        HostResult::Cap(ResourceId::I2c(1)),
        HostResult::Bool(true),
        HostResult::Bytes(vec![0xaa, 0xbb, 0xcc]),
        HostResult::I64(0),
        HostResult::Cap(ResourceId::Spi(0)),
        HostResult::Bool(true),
        HostResult::Bytes(vec![0xde, 0xad, 0xbe, 0xef]),
        HostResult::I64(0),
    ];

    let mut h = RecordingHost {
        periph: sim_with_eeprom(),
        ..RecordingHost::default()
    };
    let r = exec_with_resolver(&committed, host_args(), &mut h, &EmptyResolver, 10_000).unwrap();
    assert_eq!(r, expected);
    assert_eq!(h.periph.pwm.get(&0), Some(&(1000, 2500)));

    let img = compile_to_bytecode(&committed);
    let mut h = RecordingHost {
        periph: sim_with_eeprom(),
        ..RecordingHost::default()
    };
    assert_eq!(
        vm_exec(&img, host_args(), &mut h, &EmptyResolver, 10_000).unwrap(),
        expected
    );

    let exec_b = img.to_exec_bytes();
    let xip = XipImage::validate(&exec_b, ALL_EMBED_EFFECTS).unwrap();
    let mut h = SimEmbedHost(sim_with_eeprom());
    let mut scratch: VmScratch<64, 256> = VmScratch::new();
    let outs = embed_vm_exec(
        &xip,
        &[
            EmbedHostArg::Cap(EmbedResourceId::Pwm(0)),
            EmbedHostArg::Cap(EmbedResourceId::I2c(1)),
            EmbedHostArg::Cap(EmbedResourceId::Spi(0)),
        ],
        &mut h,
        &SliceResolver(&[]),
        &mut scratch,
        10_000,
    )
    .unwrap();
    assert_eq!(embed_outputs_to_host(&xip, &outs).unwrap(), expected);
}

#[test]
fn v07b_periph_error_paths_are_values_not_crashes() {
    // A bad duty, a missing device and a negative read length come back as (false, errno).
    let src = r#"(program [hw] ((%pw (cap pwm:0)) (%bus (cap i2c:0))) -> ((cap pwm:0) bool i64 (cap i2c:0) bool i64 bool i64)
  (%f (const i64 1000))
  (%bad (const i64 20000))
  ((%pw1 %pok %perr) (periph pwm_set 0 %pw %f %bad))
  (%addr (const i64 80))
  (%none (const bytes #x""))
  (%n (const i64 2))
  ((%b1 %aok %ad %aerr) (periph i2c_xfer 0 %bus %addr %none %n))
  (%neg (const i64 -1))
  ((%b2 %nok %nd %nerr) (periph i2c_xfer 0 %b1 %addr %none %neg))
  (results %pw1 %pok %perr %b2 %aok %aerr %nok %nerr))"#;
    let committed = compile_src(src);
    let args = vec![
        HostArg::Cap(ResourceId::Pwm(0)),
        HostArg::Cap(ResourceId::I2c(0)),
    ];
    let want = vec![
        HostResult::Cap(ResourceId::Pwm(0)),
        HostResult::Bool(false),
        HostResult::I64(ERRNO_EINVAL),
        HostResult::Cap(ResourceId::I2c(0)),
        HostResult::Bool(false),
        HostResult::I64(ERRNO_ENXIO),
        HostResult::Bool(false),
        HostResult::I64(ERRNO_EINVAL),
    ];
    let mut h = RecordingHost::default();
    assert_eq!(
        exec_with_resolver(&committed, args.clone(), &mut h, &EmptyResolver, 1_000).unwrap(),
        want
    );
    let img = compile_to_bytecode(&committed);
    let mut h = RecordingHost::default();
    assert_eq!(
        vm_exec(&img, args, &mut h, &EmptyResolver, 1_000).unwrap(),
        want
    );

    let exec_b = img.to_exec_bytes();
    let xip = XipImage::validate(&exec_b, ALL_EMBED_EFFECTS).unwrap();
    let mut h = SimEmbedHost(PeriphSim::default());
    let mut scratch: VmScratch<64, 256> = VmScratch::new();
    let outs = embed_vm_exec(
        &xip,
        &[
            EmbedHostArg::Cap(EmbedResourceId::Pwm(0)),
            EmbedHostArg::Cap(EmbedResourceId::I2c(0)),
        ],
        &mut h,
        &SliceResolver(&[]),
        &mut scratch,
        1_000,
    )
    .unwrap();
    assert_eq!(embed_outputs_to_host(&xip, &outs).unwrap(), want);
}

#[test]
fn v07b_wrong_instance_and_missing_hw_are_rejected() {
    // A Cap<I2c(1)> cannot be used on bus 0.
    let wrong = r#"(program [hw] ((%bus (cap i2c:1))) -> ((cap i2c:1))
  (%a (const i64 80))
  (%w (const bytes #x""))
  (%z (const i64 0))
  ((%b1 %ok %d %e) (periph i2c_xfer 0 %bus %a %w %z))
  (results %b1))"#;
    assert!(parse_program(wrong).is_err());
    // PWM without [hw].
    let no_hw = r#"(program [] ((%pw (cap pwm:0))) -> ((cap pwm:0))
  (%f (const i64 1000))
  ((%pw1 %ok %e) (periph pwm_set 0 %pw %f %f))
  (results %pw1))"#;
    assert!(binaric::check::check_commit(&parse_program(no_hw).unwrap()).is_err());
}

#[test]
fn v07b_policy_and_embed_grants_cover_pwm_i2c_spi() {
    let dir = std::env::temp_dir().join(format!("binaric_p13_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("devices/boards/esp32s3-devkitc-1.board.json"),
        dir.join("board.json"),
    )
    .unwrap();
    let load = |name: &str, caps: serde_json::Value| {
        let p = dir.join(name);
        std::fs::write(
            &p,
            serde_json::to_vec(&serde_json::json!({
                "format": "binaric-device-policy/1",
                "device": "d",
                "board": "board.json",
                "allow_effects": ["hw"],
                "caps": caps,
            }))
            .unwrap(),
        )
        .unwrap();
        DevicePolicy::load(&p).map_err(|e| e.to_string())
    };
    // The S3 has 8 LEDC channels: pwm:9 is a policy error, not a runtime surprise.
    let e = load("pwm9.json", serde_json::json!(["pwm:9"])).unwrap_err();
    assert!(e.contains("PWM channel 9"), "{e}");
    let e = load("i2c5.json", serde_json::json!(["i2c:5"])).unwrap_err();
    assert!(e.contains("I2C bus 5"), "{e}");

    // check_bundle names exactly which hardware cap is missing.
    let full = load("full.json", serde_json::json!(["pwm:0", "i2c:1", "spi:0"])).unwrap();
    let no_i2c = load("noi2c.json", serde_json::json!(["pwm:0", "spi:0"])).unwrap();
    let store_dir = dir.join("store");
    let store = binaric::store::Store::open(&store_dir).unwrap();
    let h = store.put(&compile_src(PERIPH_SRC)).unwrap();
    store.bind_name("periph", h).unwrap();
    let (bytes, _) =
        binaric::bundle::Bundle::export_from_store(&store, &["periph".to_string()], true, None)
            .unwrap();
    assert!(full.check_bytes(&bytes).accepted());
    let r = no_i2c.check_bytes(&bytes);
    assert!(
        matches!(&r.violations[..], [Violation::CapDenied { cap, .. }] if cap == "i2c:1"),
        "{r:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);

    // On-device: the OTA slot manager refuses an image whose signature names an ungranted bus.
    let birc = compile_to_bytecode(&compile_src(PERIPH_SRC)).to_exec_bytes();
    let all = HwGrants {
        pwm: 1,
        i2c: 1 << 1,
        spi: 1,
        ..HwGrants::NONE
    };
    let mut ok: OtaSlotManager<2048> = OtaSlotManager::new(EFFECT_HW).with_hw(all);
    assert!(ok.install_initial(&birc).is_ok());
    let mut deny: OtaSlotManager<2048> =
        OtaSlotManager::new(EFFECT_HW).with_hw(HwGrants { i2c: 1, ..all });
    assert_eq!(
        deny.install_initial(&birc).unwrap_err(),
        EmbedError::HwDenied {
            family: 4,
            instance: 1
        }
    );
}

#[test]
fn v07b_cli_allow_hw_grants() {
    let bin = env!("CARGO_BIN_EXE_binaric");
    let dir = std::env::temp_dir().join(format!("binaric_p13_cli_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let store = binaric::store::Store::open(dir.join("store")).unwrap();
    let h = store.put(&compile_src(PERIPH_SRC)).unwrap();
    store.bind_name("periph", h).unwrap();
    let (bytes, _) =
        binaric::bundle::Bundle::export_from_store(&store, &["periph".to_string()], true, None)
            .unwrap();
    let bnr = dir.join("periph.bnr");
    std::fs::write(&bnr, bytes).unwrap();
    let run = |extra: &[&str]| {
        std::process::Command::new(bin)
            .arg("run")
            .arg(&bnr)
            .args(extra)
            .output()
            .unwrap()
    };
    let denied = run(&["--allow-hw", "pwm:0", "--allow-hw", "spi:0"]);
    assert!(!denied.status.success());
    let err = String::from_utf8_lossy(&denied.stderr);
    assert!(err.contains("i2c:1") && err.contains("--allow-hw"), "{err}");
    assert!(!err.contains("[pwm sim]"), "{err}");

    let ok = run(&[
        "--allow-hw",
        "pwm:0",
        "--allow-hw",
        "i2c:1",
        "--allow-hw",
        "spi:0",
    ]);
    let err = String::from_utf8_lossy(&ok.stderr);
    assert!(ok.status.success(), "{err}");
    assert!(err.contains("[pwm sim] ch 0 <- 1000 Hz @ 2500 bp"), "{err}");
    assert!(err.contains("[spi sim] dev 0 loopback 4 B"), "{err}");
    // --allow-hw refuses non-hardware caps.
    assert!(!run(&["--allow-hw", "stdout"]).status.success());
    let _ = std::fs::remove_dir_all(&dir);
}
