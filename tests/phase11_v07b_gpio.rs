//! v0.7b hardware tier, first slice: `Cap<Pin(n)>`, `gpio_set` / `gpio_get`, the `HW` effect,
//! and default-deny pin grants. See BEDROCK_CONTRACTS.md §3 "Tier 3: hardware".

use binaric::bundle::Bundle;
use binaric::bytecode::{compile_to_bytecode, vm_exec};
use binaric::check::{check_commit, CheckError};
use binaric::embed_demo::embed_outputs_to_host;
use binaric::hash::{
    canonicalize_and_hash, decode_and_verify_canonical, CommittedProgram, HASH_FORMAT_VERSION,
};
use binaric::interp::{exec_with_resolver, EmptyResolver, HostArg, HostResult, RecordingHost};
use binaric::ir::{EffectMask, ResourceId};
use binaric::llvm::{emit_llvm_module, LlvmError};
use binaric::sexpr::{parse_program, print_program};
use binaric::store::Store;
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedError, EmbedHost, HostArg as EmbedHostArg,
    ResourceId as EmbedResourceId, SliceResolver, VmScratch, XipImage, EFFECT_HW,
};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

/// Every effect bit a device could allow, HW included.
const ALL_EMBED_EFFECTS: u64 = 0x3FF;

const BLINK_SRC: &str = r#"(program [hw] ((%p (cap pin:5))) -> ((cap pin:5) bool bool)
  (%hi (const bool true))
  (%lo (const bool false))
  (%p1 (periph gpio_set 5 %p %hi))
  ((%p2 %r1) (periph gpio_get 5 %p1))
  (%p3 (periph gpio_set 5 %p2 %lo))
  ((%p4 %r2) (periph gpio_get 5 %p3))
  (results %p4 %r1 %r2))"#;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("binaric_p11_{label}_{}_{id}", std::process::id()));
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

/// Simulated GPIO bank for the `#![no_std]` VM.
#[derive(Default)]
struct GpioEmbedHost {
    levels: BTreeMap<u16, bool>,
    writes: Vec<(u16, bool)>,
}

impl EmbedHost for GpioEmbedHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
    fn gpio_set(&mut self, pin: u16, level: bool) {
        self.levels.insert(pin, level);
        self.writes.push((pin, level));
    }
    fn gpio_get(&mut self, pin: u16) -> bool {
        self.levels.get(&pin).copied().unwrap_or(false)
    }
}

#[test]
fn v07b_pin_cap_canonical_roundtrip_and_hw_effect() {
    let committed = compile_src(BLINK_SRC);
    assert!(committed.program.declared_effects.contains(EffectMask::HW));
    assert!(!committed.program.declared_effects.contains(EffectMask::RAW));

    // Canonical bytes decode to the same hash.
    let decoded =
        decode_and_verify_canonical(HASH_FORMAT_VERSION, &committed.canonical_bytes).unwrap();
    assert_eq!(decoded.hash_hex(), committed.hash_hex());

    // S-expr print/reparse is a fixed point.
    let printed = print_program(&committed.program);
    assert!(printed.contains("(cap pin:5)"), "{printed}");
    assert!(printed.contains("(periph gpio_set 5 "), "{printed}");
    assert!(printed.contains("[hw]"), "{printed}");
    assert_eq!(compile_src(&printed).hash_hex(), committed.hash_hex());

    // The pin number is part of the identity: pin 6 is a different program.
    let pin6 = compile_src(&BLINK_SRC.replace("pin:5", "pin:6").replace(" 5 %", " 6 %"));
    assert_ne!(pin6.hash_hex(), committed.hash_hex());

    // `pin:<n>` names roundtrip.
    assert_eq!(ResourceId::from_name("pin:17"), Some(ResourceId::Pin(17)));
    assert_eq!(ResourceId::Pin(17).name(), "pin:17");
}

#[test]
fn v07b_gpio_three_way_equivalence() {
    let committed = compile_src(BLINK_SRC);
    let args = vec![HostArg::Cap(ResourceId::Pin(5))];
    let expected = vec![
        HostResult::Cap(ResourceId::Pin(5)),
        HostResult::Bool(true),
        HostResult::Bool(false),
    ];

    // 1. RVSDG interpreter.
    let mut h_interp = RecordingHost::default();
    let r_interp = exec_with_resolver(
        &committed,
        args.clone(),
        &mut h_interp,
        &EmptyResolver,
        10_000,
    )
    .unwrap();
    assert_eq!(r_interp, expected);
    assert_eq!(h_interp.gpio_writes, vec![(5, true), (5, false)]);

    // 2. std BIRC VM.
    let img = compile_to_bytecode(&committed);
    let mut h_birc = RecordingHost::default();
    let r_birc = vm_exec(&img, args, &mut h_birc, &EmptyResolver, 10_000).unwrap();
    assert_eq!(r_birc, expected);
    assert_eq!(h_birc.gpio_writes, vec![(5, true), (5, false)]);

    // 3. #![no_std] XIP VM (the one that runs on the MCU).
    let exec_b = img.to_exec_bytes();
    let xip = XipImage::validate(&exec_b, ALL_EMBED_EFFECTS).unwrap();
    let mut h_embed = GpioEmbedHost::default();
    let mut scratch: VmScratch<64, 256> = VmScratch::new();
    let outs = embed_vm_exec(
        &xip,
        &[EmbedHostArg::Cap(EmbedResourceId::Pin(5))],
        &mut h_embed,
        &SliceResolver(&[]),
        &mut scratch,
        10_000,
    )
    .unwrap();
    assert_eq!(embed_outputs_to_host(&xip, &outs).unwrap(), expected);
    assert_eq!(h_embed.writes, vec![(5, true), (5, false)]);
}

#[test]
fn v07b_checker_rejects_pin_misuse() {
    // Wrong pin: a Cap<Pin(5)> cannot drive pin 6 (rejected while typing the node).
    let wrong_pin = r#"(program [hw] ((%p (cap pin:5))) -> ((cap pin:5))
  (%hi (const bool true))
  (%p1 (periph gpio_set 6 %p %hi))
  (results %p1))"#;
    assert!(parse_program(wrong_pin).is_err());

    // Missing [hw]: hardware access must be declared.
    let no_hw = r#"(program [] ((%p (cap pin:5))) -> ((cap pin:5))
  (%hi (const bool true))
  (%p1 (periph gpio_set 5 %p %hi))
  (results %p1))"#;
    assert!(matches!(
        check_commit(&parse_program(no_hw).unwrap()),
        Err(CheckError::EffectViolation { .. })
    ));

    // Dropping the pin cap breaks linearity.
    let dropped = r#"(program [hw] ((%p (cap pin:5))) -> (bool)
  ((%p1 %v) (periph gpio_get 5 %p))
  (results %v))"#;
    assert!(parse_program(dropped)
        .map_err(|e| e.to_string())
        .and_then(|p| check_commit(&p).map_err(|e| e.to_string()))
        .is_err());

    // Using the same pin cap twice (two owners of pin 5) breaks linearity.
    let aliased = r#"(program [hw] ((%p (cap pin:5))) -> ((cap pin:5) (cap pin:5))
  (%hi (const bool true))
  (%a (periph gpio_set 5 %p %hi))
  (%b (periph gpio_set 5 %p %hi))
  (results %a %b))"#;
    assert!(parse_program(aliased)
        .map_err(|e| e.to_string())
        .and_then(|p| check_commit(&p).map_err(|e| e.to_string()))
        .is_err());
}

#[test]
fn v07b_device_without_hw_rejects_image_before_running() {
    let committed = compile_src(BLINK_SRC);
    let exec_b = compile_to_bytecode(&committed).to_exec_bytes();
    // A device whose policy allows everything except HW refuses the image at load time.
    let err = XipImage::validate(&exec_b, ALL_EMBED_EFFECTS & !EFFECT_HW).unwrap_err();
    assert!(
        matches!(err, EmbedError::EffectPolicyDenied { .. }),
        "got {err:?}"
    );
}

#[test]
fn v07b_llvm_refuses_hardware_caps() {
    let committed = compile_src(BLINK_SRC);
    let err = emit_llvm_module(&committed, &EmptyResolver).unwrap_err();
    assert!(matches!(err, LlvmError::Unsupported(_)), "got {err:?}");
}

#[test]
fn v07b_cli_pin_grants_are_default_deny() {
    let bin = env!("CARGO_BIN_EXE_binaric");
    let dir = TempDir::new("cli_gpio");
    let store = Store::open(dir.path.join("store")).unwrap();
    let h = store.put(&compile_src(BLINK_SRC)).unwrap();
    store.bind_name("blink", h).unwrap();
    let (bytes, _) = Bundle::export_from_store(&store, &["blink".to_string()], true, None).unwrap();
    let bnr = dir.path.join("blink.bnr");
    std::fs::write(&bnr, bytes).unwrap();

    // IMPORTS advertises the hardware contract, the exact pin, and the HW effect.
    let inspect = Command::new(bin)
        .args(["bundle", "inspect", bnr.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(inspect.status.success());
    let inspect_out = String::from_utf8_lossy(&inspect.stdout);
    assert!(
        inspect_out.contains("binaric.hw.gpio_set/1"),
        "{inspect_out}"
    );
    assert!(inspect_out.contains("pin:5"), "{inspect_out}");

    let run = |extra: &[&str]| {
        let mut cmd = Command::new(bin);
        cmd.args(["run", bnr.to_str().unwrap()]);
        cmd.args(extra);
        cmd.output().unwrap()
    };

    // No grant: refused before execution.
    let denied = run(&[]);
    assert!(!denied.status.success());
    let denied_err = String::from_utf8_lossy(&denied.stderr);
    assert!(denied_err.contains("pin:5"), "{denied_err}");
    assert!(denied_err.contains("--allow-pin"), "{denied_err}");
    assert!(!denied_err.contains("[gpio sim]"), "{denied_err}");

    // The wrong pin is still refused.
    let wrong = run(&["--allow-pin", "6"]);
    assert!(!wrong.status.success());

    // The right pin runs, against the simulated GPIO bank.
    let ok = run(&["--allow-pin", "5"]);
    let ok_err = String::from_utf8_lossy(&ok.stderr);
    assert!(ok.status.success(), "{ok_err}");
    assert!(ok_err.contains("[gpio sim] pin 5 <- high"), "{ok_err}");
    assert!(ok_err.contains("[gpio sim] pin 5 <- low"), "{ok_err}");
}

#[test]
fn v07b_embed_rejects_pins_beyond_u8() {
    // The host IR allows any u16 pin, but the MCU VM stores pins as u8 to keep its stack small;
    // an image naming pin 300 is refused at load instead of silently truncated.
    let src = BLINK_SRC
        .replace("pin:5", "pin:300")
        .replace(" 5 %", " 300 %");
    let committed = compile_src(&src);
    let exec_b = compile_to_bytecode(&committed).to_exec_bytes();
    assert!(XipImage::validate(&exec_b, ALL_EMBED_EFFECTS).is_err());
}
