//! v0.7b device policy, board files, and `ota_apply`.
//! See BEDROCK_CONTRACTS.md §3 "Device policy and OTA".

use binaric::bundle::{load_pubkey_file, Bundle};
use binaric::bytecode::{compile_to_bytecode, vm_exec};
use binaric::device::{
    Board, DevicePolicy, Violation, OTA_ERR_CAP_DENIED, OTA_ERR_EFFECT_DENIED, OTA_ERR_MALFORMED,
    OTA_ERR_NO_POLICY, OTA_ERR_SIGNATURE,
};
use binaric::embed_demo::embed_outputs_to_host;
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::interp::{exec_with_resolver, EmptyResolver, HostArg, HostResult, RecordingHost};
use binaric::ir::{EffectMask, ResourceId};
use binaric::sexpr::parse_program;
use binaric::store::Store;
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedError, EmbedHost, HostArg as EmbedHostArg, OtaSlotManager,
    PinSet, ResourceId as EmbedResourceId, SliceResolver, VmScratch, XipImage, EFFECT_HW,
};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

const BLINK_SRC: &str = r#"(program [hw] ((%p (cap pin:5))) -> ((cap pin:5) bool bool)
  (%hi (const bool true))
  (%lo (const bool false))
  (%p1 (periph gpio_set 5 %p %hi))
  ((%p2 %r1) (periph gpio_get 5 %p1))
  (%p3 (periph gpio_set 5 %p2 %lo))
  ((%p4 %r2) (periph gpio_get 5 %p3))
  (results %p4 %r1 %r2))"#;

const UPDATER_SRC: &str = r#"(program [hw] ((%o (cap ota)) (%b bytes)) -> ((cap ota) bool i64)
  ((%o1 %ok %err) (bedrock ota_apply %o %b))
  (results %o1 %ok %err))"#;

const ALL_EMBED_EFFECTS: u64 = 0x3FF;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("binaric_p12_{label}_{}_{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn compile_src(src: &str) -> CommittedProgram {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}\nsrc:\n{src}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("hash/check failed: {e}\nsrc:\n{src}"))
}

fn blink_on(pin: u16) -> String {
    BLINK_SRC
        .replace("pin:5", &format!("pin:{pin}"))
        .replace(" 5 %", &format!(" {pin} %"))
}

/// Exports `src` as a single-root `.bnr` named `root`.
fn bnr_bytes(dir: &Path, root: &str, src: &str) -> Vec<u8> {
    let store = Store::open(dir.join(format!("store_{root}"))).unwrap();
    let h = store.put(&compile_src(src)).unwrap();
    store.bind_name(root, h).unwrap();
    Bundle::export_from_store(&store, &[root.to_string()], true, None)
        .unwrap()
        .0
}

fn policy(effects: EffectMask, caps: &[&str], pins: &[u16]) -> DevicePolicy {
    DevicePolicy {
        device: "test-device".to_string(),
        allow_effects: effects,
        caps: caps.iter().map(|s| s.to_string()).collect(),
        pins: pins.iter().copied().collect(),
        ..DevicePolicy::default()
    }
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_binaric")
}

fn write_json(path: &Path, v: serde_json::Value) {
    std::fs::write(path, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
}

#[test]
fn v07b_shipped_board_and_policy_files_load() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("devices");
    let board = Board::load(&root.join("boards/esp32s3-devkitc-1.board.json")).unwrap();
    assert!(board.gpio.contains(&48));
    assert!(!board.gpio.contains(&22), "ESP32-S3 has no GPIO22-25");
    assert!(
        board.reserved.contains_key(&27),
        "flash pins must be reserved"
    );

    let p = DevicePolicy::load(&root.join("policies/fridge-door.policy.json")).unwrap();
    assert_eq!(p.pins, BTreeSet::from([4, 5]));
    assert!(p.allow_effects.contains(EffectMask::HW));
    assert!(!p.allow_effects.contains(EffectMask::RAW));
}

#[test]
fn v07b_policy_validation_blocks_footguns() {
    let dir = TempDir::new("validate");
    let board_path = dir.path.join("b.board.json");
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("devices/boards/esp32s3-devkitc-1.board.json"),
        &board_path,
    )
    .unwrap();
    let load = |name: &str, extra: serde_json::Value| {
        let mut v = serde_json::json!({
            "format": "binaric-device-policy/1",
            "device": "d",
            "board": "b.board.json",
            "allow_effects": ["hw"],
            "pins": [5],
        });
        for (k, val) in extra.as_object().unwrap() {
            v[k] = val.clone();
        }
        let p = dir.path.join(name);
        write_json(&p, v);
        DevicePolicy::load(&p).map_err(|e| e.to_string())
    };

    assert!(load("ok.json", serde_json::json!({})).is_ok());
    // A reserved pin (SPI flash) cannot be granted: a typo must not brick the board.
    let e = load("flash.json", serde_json::json!({"pins": [27]})).unwrap_err();
    assert!(e.contains("reserved"), "{e}");
    // A pin that does not exist on the board.
    let e = load("nopin.json", serde_json::json!({"pins": [23]})).unwrap_err();
    assert!(e.contains("does not exist"), "{e}");
    // require_signed with no trust keys would accept any self-signed bundle.
    let e = load("notrust.json", serde_json::json!({"require_signed": true})).unwrap_err();
    assert!(e.contains("trust"), "{e}");
    // Pins without the HW tier make no sense.
    let e = load("nohw.json", serde_json::json!({"allow_effects": ["io"]})).unwrap_err();
    assert!(e.contains("hw"), "{e}");
    // Pins go in "pins", not "caps".
    let e = load("pincap.json", serde_json::json!({"caps": ["pin:5"]})).unwrap_err();
    assert!(e.contains("pins"), "{e}");
    // Unknown effects and fields are errors, not silently ignored.
    assert!(load(
        "badfx.json",
        serde_json::json!({"allow_effects": ["hw", "dma"]})
    )
    .is_err());
    assert!(load(
        "badfield.json",
        serde_json::json!({"allow_everything": true})
    )
    .is_err());
}

#[test]
fn v07b_check_bundle_effects_pins_and_malformed() {
    let dir = TempDir::new("check");
    let blink5 = bnr_bytes(&dir.path, "blink", &blink_on(5));

    let ok = policy(EffectMask::HW, &[], &[5]).check_bytes(&blink5);
    assert!(ok.accepted(), "{ok:?}");
    assert_eq!(ok.status, "ACCEPT");

    let wrong_pin = policy(EffectMask::HW, &[], &[4]).check_bytes(&blink5);
    assert_eq!(wrong_pin.code(), OTA_ERR_CAP_DENIED);
    assert!(matches!(
        wrong_pin.violations[0],
        Violation::PinDenied { pin: 5, .. }
    ));

    // The fridge that only allows io: the HW tier itself is refused, and so is the pin.
    let no_hw = policy(EffectMask::IO, &[], &[]).check_bytes(&blink5);
    assert_eq!(no_hw.code(), OTA_ERR_EFFECT_DENIED);
    assert!(no_hw
        .violations
        .iter()
        .any(|v| matches!(v, Violation::EffectDenied { effects, .. } if effects == &["hw"])));

    let junk = policy(EffectMask::HW, &[], &[5]).check_bytes(b"not a bundle");
    assert_eq!(junk.code(), OTA_ERR_MALFORMED);
}

#[test]
fn v07b_valid_signature_never_overrides_policy() {
    let dir = TempDir::new("signed");
    let blink5 = dir.path.join("blink5.bnr");
    std::fs::write(&blink5, bnr_bytes(&dir.path, "blink", &blink_on(5))).unwrap();
    let key = dir.path.join("vendor");
    let kg = Command::new(bin())
        .args([
            "bundle",
            "keygen",
            "-o",
            key.to_str().unwrap(),
            "--alg",
            "ed25519",
        ])
        .output()
        .unwrap();
    assert!(
        kg.status.success(),
        "{}",
        String::from_utf8_lossy(&kg.stderr)
    );
    let signed = dir.path.join("blink5.signed.bnr");
    let sg = Command::new(bin())
        .args([
            "bundle",
            "sign",
            blink5.to_str().unwrap(),
            "--key",
            dir.path.join("vendor.bkey.json").to_str().unwrap(),
            "-o",
            signed.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        sg.status.success(),
        "{}",
        String::from_utf8_lossy(&sg.stderr)
    );
    let trusted = load_pubkey_file(&dir.path.join("vendor.bpub.json"))
        .unwrap()
        .to_trusted()
        .unwrap();

    let mut p = policy(EffectMask::HW, &[], &[5]);
    p.require_signed = true;
    p.trust = vec![trusted];
    let signed_bytes = std::fs::read(&signed).unwrap();

    // Signed by a trusted key and within policy: accepted.
    let ok = p.check_bytes(&signed_bytes);
    assert!(ok.accepted(), "{ok:?}");
    assert_eq!(ok.trusted_signers.len(), 1);

    // Unsigned under require_signed: rejected on signature.
    let unsigned = p.check_bytes(&std::fs::read(&blink5).unwrap());
    assert_eq!(unsigned.code(), OTA_ERR_SIGNATURE);

    // Same trusted signature, but the device does not grant pin 5: still rejected.
    p.pins = BTreeSet::from([4]);
    let denied = p.check_bytes(&signed_bytes);
    assert!(!denied.accepted());
    assert_eq!(denied.code(), OTA_ERR_CAP_DENIED);
    assert!(
        denied.trusted_signers.len() == 1,
        "signature was valid: {denied:?}"
    );
}

#[test]
fn v07b_ota_apply_across_engines() {
    let dir = TempDir::new("ota_engines");
    let good = bnr_bytes(&dir.path, "blink", &blink_on(5));
    let rogue = bnr_bytes(&dir.path, "blink9", &blink_on(9));
    let updater = compile_src(UPDATER_SRC);
    let img = compile_to_bytecode(&updater);
    let args = |b: &[u8]| vec![HostArg::Cap(ResourceId::Ota), HostArg::Bytes(b.to_vec())];
    let triple = |ok: bool, code: i64| {
        vec![
            HostResult::Cap(ResourceId::Ota),
            HostResult::Bool(ok),
            HostResult::I64(code),
        ]
    };

    // Default-deny: a host with no device policy accepts nothing.
    let mut bare = RecordingHost::default();
    let r = exec_with_resolver(&updater, args(&good), &mut bare, &EmptyResolver, 1_000).unwrap();
    assert_eq!(r, triple(false, OTA_ERR_NO_POLICY));

    for engine in ["interp", "birc"] {
        let mut h = RecordingHost {
            ota_policy: Some(policy(EffectMask::HW, &["ota"], &[5])),
            ..RecordingHost::default()
        };
        let run = |b: &[u8], h: &mut RecordingHost| match engine {
            "interp" => exec_with_resolver(&updater, args(b), h, &EmptyResolver, 1_000).unwrap(),
            _ => vm_exec(&img, args(b), h, &EmptyResolver, 1_000).unwrap(),
        };
        assert_eq!(run(&good, &mut h), triple(true, 0), "{engine}");
        assert_eq!(
            run(&rogue, &mut h),
            triple(false, OTA_ERR_CAP_DENIED),
            "{engine}"
        );
        assert_eq!(
            run(b"junk", &mut h),
            triple(false, OTA_ERR_MALFORMED),
            "{engine}"
        );
        assert_eq!(
            h.ota_staged,
            vec![good.clone()],
            "{engine}: only the good update is staged"
        );
        assert_eq!(h.ota_reports.len(), 3, "{engine}");
    }

    // #![no_std] VM: the firmware host decides; this one accepts only its known-good payload.
    struct FwHost<'a> {
        good: &'a [u8],
    }
    impl EmbedHost for FwHost<'_> {
        fn stdout_write(&mut self, _msg: &str) {}
        fn kv_get(&mut self, _key: &str) -> i64 {
            0
        }
        fn kv_put(&mut self, _key: &str, _val: i64) {}
        fn clock_now_ms(&mut self) -> i64 {
            0
        }
        fn ota_apply(&mut self, payload: &[u8]) -> (bool, i64) {
            if payload == self.good {
                (true, 0)
            } else {
                (false, OTA_ERR_CAP_DENIED)
            }
        }
    }
    let exec_b = img.to_exec_bytes();
    let xip = XipImage::validate(&exec_b, ALL_EMBED_EFFECTS).unwrap();
    for (payload, want) in [
        (&good, triple(true, 0)),
        (&rogue, triple(false, OTA_ERR_CAP_DENIED)),
    ] {
        let mut scratch: VmScratch<64, 4096> = VmScratch::new();
        let mut h = FwHost { good: &good };
        let outs = embed_vm_exec(
            &xip,
            &[
                EmbedHostArg::Cap(EmbedResourceId::Ota),
                EmbedHostArg::Bytes(payload),
            ],
            &mut h,
            &SliceResolver(&[]),
            &mut scratch,
            1_000,
        )
        .unwrap();
        assert_eq!(embed_outputs_to_host(&xip, &outs).unwrap(), want);
    }
}

#[test]
fn v07b_embed_ota_slot_manager_enforces_pins() {
    let blink5 = compile_to_bytecode(&compile_src(&blink_on(5))).to_exec_bytes();

    // Default-deny: HW allowed but no pins granted.
    let mut none: OtaSlotManager<2048> = OtaSlotManager::new(EFFECT_HW);
    assert_eq!(
        none.install_initial(&blink5).unwrap_err(),
        EmbedError::PinDenied(5)
    );
    assert_eq!(none.rejected_count, 1);

    let mut wrong: OtaSlotManager<2048> =
        OtaSlotManager::new(EFFECT_HW).with_pins(PinSet::NONE.with(4));
    assert_eq!(
        wrong.install_initial(&blink5).unwrap_err(),
        EmbedError::PinDenied(5)
    );

    let mut ok: OtaSlotManager<2048> =
        OtaSlotManager::new(EFFECT_HW).with_pins(PinSet::NONE.with(4).with(5));
    assert!(ok.install_initial(&blink5).is_ok());

    // No HW at all: refused on the effect tier before pins are even considered.
    let mut fridge: OtaSlotManager<2048> = OtaSlotManager::new(0).with_pins(PinSet::NONE.with(5));
    assert!(matches!(
        fridge.install_initial(&blink5),
        Err(EmbedError::EffectPolicyDenied { .. })
    ));

    assert!(PinSet::NONE.with(255).contains(255));
    assert!(!PinSet::NONE.with(255).contains(254));
}

#[test]
fn v07b_cli_device_check_and_run_with_policy() {
    let dir = TempDir::new("cli");
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("devices/boards/esp32s3-devkitc-1.board.json"),
        dir.path.join("board.json"),
    )
    .unwrap();
    let policy_path = dir.path.join("fridge.policy.json");
    write_json(
        &policy_path,
        serde_json::json!({
            "format": "binaric-device-policy/1",
            "device": "fridge",
            "board": "board.json",
            "allow_effects": ["hw"],
            "caps": ["ota"],
            "pins": [5],
        }),
    );
    let blink5 = dir.path.join("blink5.bnr");
    let blink9 = dir.path.join("blink9.bnr");
    let updater = dir.path.join("updater.bnr");
    std::fs::write(&blink5, bnr_bytes(&dir.path, "blink", &blink_on(5))).unwrap();
    std::fs::write(&blink9, bnr_bytes(&dir.path, "blink9", &blink_on(9))).unwrap();
    std::fs::write(&updater, bnr_bytes(&dir.path, "updater", UPDATER_SRC)).unwrap();
    let p = policy_path.to_str().unwrap();

    // device check: ACCEPT exits 0, REJECT exits non-zero with the violation in the report.
    let ok = Command::new(bin())
        .args(["device", "check", blink5.to_str().unwrap(), "--policy", p])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("\"ACCEPT\""));
    let bad = Command::new(bin())
        .args(["device", "check", blink9.to_str().unwrap(), "--policy", p])
        .output()
        .unwrap();
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stdout).contains("pin_denied"));

    // run --policy grants the policy's pins (no --allow-pin needed) ...
    let run = Command::new(bin())
        .args(["run", blink5.to_str().unwrap(), "--policy", p])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(String::from_utf8_lossy(&run.stderr).contains("[gpio sim] pin 5 <- high"));
    // ... and refuses an app the device policy rejects, before it runs.
    let run9 = Command::new(bin())
        .args([
            "run",
            blink9.to_str().unwrap(),
            "--policy",
            p,
            "--allow-pin",
            "9",
        ])
        .output()
        .unwrap();
    assert!(!run9.status.success());
    assert!(!String::from_utf8_lossy(&run9.stderr).contains("[gpio sim]"));

    // The updater app OTA-applies a payload; only an accepted one is staged.
    let hex = |b: &[u8]| {
        format!(
            "#x\"{}\"",
            b.iter().map(|x| format!("{x:02x}")).collect::<String>()
        )
    };
    let stage = dir.path.join("next.bnr");
    let apply = |payload: &Path| {
        let _ = std::fs::remove_file(&stage);
        Command::new(bin())
            .args([
                "run",
                updater.to_str().unwrap(),
                "--policy",
                p,
                "--ota-stage",
                stage.to_str().unwrap(),
                &hex(&std::fs::read(payload).unwrap()),
            ])
            .output()
            .unwrap()
    };
    let a = apply(&blink5);
    assert!(a.status.success(), "{}", String::from_utf8_lossy(&a.stderr));
    assert_eq!(
        std::fs::read(&stage).unwrap(),
        std::fs::read(&blink5).unwrap()
    );
    let r = apply(&blink9);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    assert!(!stage.exists(), "a rejected update must not be staged");
    assert!(String::from_utf8_lossy(&r.stderr).contains("REJECT"));
}
