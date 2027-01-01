//! v0.21c capability-safe clipboard (wire ops `197..=198`, UI_BEDROCK_v0.21.md section 10):
//! `(cap clipboard)` is separate from `(cap window)`.

use binaric::bytecode::{compile_to_bytecode, vm_exec, BedrockExtOp};
use binaric::hash::{canonicalize_and_hash, CommittedProgram, HASH_FORMAT_VERSION};
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult, RecordingHost,
};
use binaric::ir::{BedrockId, CapLaw, CapWire, EffectMask, ResourceId, Type, V021C_BEDROCKS};
use binaric::llvm::emit_llvm_module;
use binaric::os_host::OsHost;
use binaric::sexpr::parse_program;
use binaric::ui::{ClipboardHost, MAX_CLIPBOARD_BYTES};
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EmbedHostArg, ResourceId as EmbedRes,
    SliceResolver, VmScratch, XipImage,
};
use std::sync::{Arc, Mutex};

const FUEL: u64 = 2_000_000;
const ENOENT: i64 = 2;
const EFBIG: i64 = 27;
const ENOSYS: i64 = 38;

fn commit(src: &str) -> CommittedProgram {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}\n{src}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("check failed: {e}\n{src}"))
}

fn rejection(src: &str) -> String {
    match parse_program(src) {
        Err(e) => e.to_string(),
        Ok(p) => match canonicalize_and_hash(&p) {
            Err(e) => format!("{e:?}"),
            Ok(_) => panic!("accepted:\n{src}"),
        },
    }
}

fn clip() -> HostArg {
    HostArg::Cap(ResourceId::Clipboard)
}

fn interp<H: HostEnv>(p: &CommittedProgram, args: &[HostArg], host: &mut H) -> Vec<HostResult> {
    exec_with_resolver(p, args.to_vec(), host, &EmptyResolver, FUEL).expect("interp")
}

fn birc<H: HostEnv>(p: &CommittedProgram, args: &[HostArg], host: &mut H) -> Vec<HostResult> {
    let image = compile_to_bytecode(p);
    vm_exec(&image, args.to_vec(), host, &EmptyResolver, FUEL).expect("BIRC")
}

fn both(
    p: &CommittedProgram,
    args: &[HostArg],
    host: &RecordingHost,
) -> (Vec<HostResult>, RecordingHost) {
    let (mut a, mut b) = (host.clone(), host.clone());
    let ra = interp(p, args, &mut a);
    let rb = birc(p, args, &mut b);
    assert_eq!(ra, rb, "interp != BIRC");
    assert_eq!(a.clipboard, b.clipboard, "interp != BIRC clipboard");
    (ra, a)
}

fn i(r: &HostResult) -> i64 {
    match r {
        HostResult::I64(v) => *v,
        other => panic!("not i64: {other:?}"),
    }
}

fn b(r: &HostResult) -> bool {
    match r {
        HostResult::Bool(v) => *v,
        other => panic!("not bool: {other:?}"),
    }
}

fn s(r: &HostResult) -> &str {
    match r {
        HostResult::Str(v) => v,
        other => panic!("not str: {other:?}"),
    }
}

const ROUNDTRIP: &str = r#"(program [clipboard] ((%c (cap clipboard))) -> ((cap clipboard) bool str i64 bool i64)
  ((%c1 %sok %serr) (bedrock clipboard_set %c "hello"))
  ((%c2 %gok %text %gerr) (bedrock clipboard_get %c1))
  (results %c2 %gok %text %gerr %sok %serr))"#;

const GET: &str = r#"(program [clipboard] ((%c (cap clipboard))) -> ((cap clipboard) bool str i64)
  ((%c1 %ok %text %err) (bedrock clipboard_get %c))
  (results %c1 %ok %text %err))"#;

#[test]
fn contracts_are_additive_and_pinned() {
    assert_eq!(HASH_FORMAT_VERSION, 3);
    assert_eq!(ResourceId::Clipboard.wire_repr(), CapWire::Simple(30));
    assert_eq!(
        ResourceId::from_simple_wire(30),
        Some(ResourceId::Clipboard)
    );
    assert_eq!(
        ResourceId::from_name("clipboard"),
        Some(ResourceId::Clipboard)
    );
    assert!(Type::Cap(ResourceId::Clipboard).is_linear());
    assert_eq!(EffectMask::CLIPBOARD.bits(), 1 << 14);
    assert_eq!(
        EffectMask::ALL_KNOWN_BITS & EffectMask::CLIPBOARD.bits(),
        EffectMask::CLIPBOARD.bits()
    );
    let expect = [
        (
            197,
            "clipboard_get",
            "binaric.ui.clipboard_get/1",
            vec![Type::Cap(ResourceId::Clipboard)],
            vec![
                Type::Cap(ResourceId::Clipboard),
                Type::Bool,
                Type::Str,
                Type::I64,
            ],
        ),
        (
            198,
            "clipboard_set",
            "binaric.ui.clipboard_set/1",
            vec![Type::Cap(ResourceId::Clipboard), Type::Str],
            vec![Type::Cap(ResourceId::Clipboard), Type::Bool, Type::I64],
        ),
    ];
    for (id, (op, name, contract, ins, outs)) in V021C_BEDROCKS.into_iter().zip(expect) {
        assert_eq!(id.name(), name);
        assert_eq!(id.contract_id(), contract);
        assert_eq!(id.effect(), EffectMask::CLIPBOARD);
        assert_eq!(id.cap_law(), CapLaw::Preserve);
        assert_eq!(id.input_types(), ins);
        assert_eq!(id.output_types(), outs);
        assert_eq!(BedrockExtOp::from_bedrock_id(id).map(|o| o as u8), Some(op));
        assert_eq!(
            BedrockExtOp::from_u8(op).map(|o| o.to_bedrock_id()),
            Some(id)
        );
    }
    assert_eq!(BedrockExtOp::from_u8(222), None);
    assert_eq!(
        &BedrockId::ALL[BedrockId::ALL.len() - 25..BedrockId::ALL.len() - 23],
        &V021C_BEDROCKS
    );
}

#[test]
fn linearity_and_effects_are_enforced() {
    let dropped = rejection(
        r#"(program [clipboard] ((%c (cap clipboard))) -> (bool)
  ((%c1 %ok %text %err) (bedrock clipboard_get %c))
  (results %ok))"#,
    );
    assert!(
        dropped.to_lowercase().contains("linear") || dropped.contains("Unconsumed"),
        "{dropped}"
    );
    let missing = rejection(
        r#"(program [ui] ((%c (cap clipboard))) -> ((cap clipboard) bool str i64)
  ((%c1 %ok %text %err) (bedrock clipboard_get %c))
  (results %c1 %ok %text %err))"#,
    );
    assert!(
        missing.to_lowercase().contains("effect") || missing.contains("clipboard"),
        "{missing}"
    );
    let window = rejection(
        r#"(program [clipboard] ((%w (cap window))) -> ((cap window) bool str i64)
  ((%w1 %ok %text %err) (bedrock clipboard_get %w))
  (results %w1 %ok %text %err))"#,
    );
    assert!(!window.is_empty());
}

#[test]
fn recording_host_roundtrip_enoent_and_efbig() {
    let p = commit(ROUNDTRIP);
    let (r, host) = both(&p, &[clip()], &RecordingHost::default());
    assert!(b(&r[4]));
    assert_eq!(i(&r[5]), 0);
    assert!(b(&r[1]));
    assert_eq!(s(&r[2]), "hello");
    assert_eq!(i(&r[3]), 0);
    assert_eq!(host.clipboard.as_deref(), Some("hello"));

    let get = commit(GET);
    let (empty, _) = both(&get, &[clip()], &RecordingHost::default());
    assert!(!b(&empty[1]));
    assert_eq!(s(&empty[2]), "");
    assert_eq!(i(&empty[3]), ENOENT);

    let big = "x".repeat(MAX_CLIPBOARD_BYTES + 1);
    let set = commit(&format!(
        r#"(program [clipboard] ((%c (cap clipboard))) -> ((cap clipboard) bool i64)
  ((%c1 %ok %err) (bedrock clipboard_set %c "{big}"))
  (results %c1 %ok %err))"#
    ));
    let (over, host) = both(&set, &[clip()], &RecordingHost::default());
    assert!(!b(&over[1]));
    assert_eq!(i(&over[2]), EFBIG);
    assert_eq!(host.clipboard, None);

    let seeded = RecordingHost {
        clipboard: Some(big),
        ..RecordingHost::default()
    };
    let (got, _) = both(&get, &[clip()], &seeded);
    assert!(!b(&got[1]));
    assert_eq!(s(&got[2]), "");
    assert_eq!(i(&got[3]), EFBIG);
}

#[test]
fn hosts_without_a_clipboard_are_enosys_after_the_size_check() {
    let get = commit(GET);
    let r = interp(&get, &[clip()], &mut OsHost::new());
    let r2 = birc(&get, &[clip()], &mut OsHost::new());
    assert_eq!(r, r2);
    assert!(!b(&r[1]));
    assert_eq!(i(&r[3]), ENOSYS);

    let big = "y".repeat(MAX_CLIPBOARD_BYTES + 1);
    let set = commit(&format!(
        r#"(program [clipboard] ((%c (cap clipboard))) -> ((cap clipboard) bool i64)
  ((%c1 %ok %err) (bedrock clipboard_set %c "{big}"))
  (results %c1 %ok %err))"#
    ));
    let over = interp(&set, &[clip()], &mut OsHost::new());
    assert_eq!(i(&over[2]), EFBIG);
    let small = commit(
        r#"(program [clipboard] ((%c (cap clipboard))) -> ((cap clipboard) bool i64)
  ((%c1 %ok %err) (bedrock clipboard_set %c "hi"))
  (results %c1 %ok %err))"#,
    );
    let missing = interp(&small, &[clip()], &mut OsHost::new());
    assert_eq!(i(&missing[2]), ENOSYS);
}

struct MemClip(Arc<Mutex<Option<String>>>);

impl ClipboardHost for MemClip {
    fn get_text(&mut self) -> Result<String, i64> {
        match self.0.lock().unwrap().clone() {
            Some(text) if !text.is_empty() => Ok(text),
            _ => Err(ENOENT),
        }
    }
    fn set_text(&mut self, text: &str) -> Result<(), i64> {
        *self.0.lock().unwrap() = Some(text.to_string());
        Ok(())
    }
}

#[test]
fn os_host_clipboard_moves_into_par_apart_from_the_window() {
    let p = commit(
        r#"(program [ui clipboard] ((%w (cap window)) (%c (cap clipboard))) -> ((cap window) (cap clipboard) bool str i64)
  ((%c2 %gok %text %gerr %w2)
    (par
      (branch ((%c1 (cap clipboard) %c)) -> ((cap clipboard) bool str i64)
        ((%c3 %sok %serr) (bedrock clipboard_set %c1 "from-par"))
        ((%c4 %ok %text %err) (bedrock clipboard_get %c3))
        (results %c4 %ok %text %err))
      (branch ((%w1 (cap window) %w)) -> ((cap window))
        ((%w3 %ww %hh %sc) (bedrock ui_size %w1))
        (results %w3))))
  (results %w2 %c2 %gok %text %gerr))"#,
    );
    let slot = Arc::new(Mutex::new(None));
    for engine in [interp::<OsHost>, birc::<OsHost>] {
        *slot.lock().unwrap() = None;
        let mut host = OsHost::new().with_clipboard(Box::new(MemClip(Arc::clone(&slot))));
        let r = engine(&p, &[HostArg::Cap(ResourceId::Window), clip()], &mut host);
        assert!(b(&r[2]), "{r:?}");
        assert_eq!(s(&r[3]), "from-par");
        assert_eq!(i(&r[4]), 0);
        assert_eq!(slot.lock().unwrap().as_deref(), Some("from-par"));
        let again = engine(&commit(GET), &[clip()], &mut host);
        assert_eq!(s(&again[2]), "from-par");
    }
}

struct NoHost;
impl EmbedHost for NoHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
}

#[test]
fn embed_answers_enosys_and_checks_efbig_first() {
    let p = commit(GET);
    let bytes = compile_to_bytecode(&p).to_exec_bytes();
    let xip = XipImage::validate(&bytes, u64::MAX).expect("image");
    assert!(XipImage::validate(&bytes, !EffectMask::CLIPBOARD.bits()).is_err());
    let mut scratch: VmScratch<64, 4096> = VmScratch::new();
    let outs = embed_vm_exec(
        &xip,
        &[EmbedHostArg::Cap(EmbedRes::Clipboard)],
        &mut NoHost,
        &SliceResolver(&[]),
        &mut scratch,
        FUEL,
    )
    .expect("embed");
    let r = binaric::embed_demo::embed_outputs_to_host(&xip, &outs).expect("outputs");
    assert_eq!(r[0], HostResult::Cap(ResourceId::Clipboard));
    assert!(!b(&r[1]));
    assert_eq!(s(&r[2]), "");
    assert_eq!(i(&r[3]), ENOSYS);

    // Embed string lengths are `u16`, below the 1 MiB clipboard cap, so a set that fits
    // the VM still answers `ENOSYS`. The length check runs first and is what returns
    // `EFBIG` on the interpreter and BIRC.
    let set = commit(
        r#"(program [clipboard] ((%c (cap clipboard))) -> ((cap clipboard) bool i64)
  ((%c1 %ok %err) (bedrock clipboard_set %c "hi"))
  (results %c1 %ok %err))"#,
    );
    let bytes = compile_to_bytecode(&set).to_exec_bytes();
    let xip = XipImage::validate(&bytes, u64::MAX).expect("set image");
    let mut scratch: VmScratch<64, 4096> = VmScratch::new();
    let outs = embed_vm_exec(
        &xip,
        &[EmbedHostArg::Cap(EmbedRes::Clipboard)],
        &mut NoHost,
        &SliceResolver(&[]),
        &mut scratch,
        FUEL,
    )
    .expect("embed set");
    let r = binaric::embed_demo::embed_outputs_to_host(&xip, &outs).expect("outputs");
    assert!(!b(&r[1]));
    assert_eq!(i(&r[2]), ENOSYS);
}

#[test]
fn native_codegen_refuses_clipboard_programs() {
    let err = emit_llvm_module(&commit(GET), &EmptyResolver)
        .expect_err("no native clipboard")
        .to_string();
    assert!(
        err.contains("UI apps run as .bnr bundles inside binaric-ui"),
        "{err}"
    );
}
