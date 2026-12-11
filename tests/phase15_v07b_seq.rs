//! `seq`: the ordering barrier. Independent capability chains are unordered (each engine may
//! run them in any topological order); `((%x' %y') (seq %x %y))` hands back its inputs only once
//! all of them exist, so whatever consumes an output runs after whatever produced an input. These
//! tests pin that across the interpreter, BIRC and the `#![no_std]` VM, plus the IR plumbing
//! (canonical bytes, printing, linearity, the LLVM backend).

use binaric::bytecode::{compile_to_bytecode, vm_exec as birc_exec};
use binaric::hash::{canonicalize_and_hash, decode_and_verify_canonical, HASH_FORMAT_VERSION};
use binaric::interp::{exec_with_resolver, EmptyResolver, HostArg as StdArg, HostEnv};
use binaric::ir::ResourceId as StdId;
use binaric::sexpr::{parse_program, print_program};
use binaric_embed::{
    vm_exec, EmbedHost, HostArg, HwGrants, OtaSlotManager, PinSet, ResourceId, SliceResolver,
    VmScratch, EFFECT_HW,
};

/// LED then tone, with no ordering between the two chains.
const UNORDERED: &str = r#"(program [hw] ((%a (cap audio:0)) (%l (cap led:0))) -> ((cap audio:0) (cap led:0) bool bool)
  (%rgb (const bytes #x"ff0000"))
  (%f (const i64 440))
  (%d (const i64 40))
  (%v (const i64 800))
  ((%l1 %lok %le) (periph led_write 0 %l %rgb))
  ((%a1 %aok %ae) (periph tone_play 0 %a %f %d %v))
  (results %a1 %l1 %lok %aok))"#;

/// The audio cap goes through a `seq` with the LED step's result: tone after LED.
const LED_THEN_TONE: &str = r#"(program [hw] ((%a (cap audio:0)) (%l (cap led:0))) -> ((cap audio:0) (cap led:0) bool bool)
  (%rgb (const bytes #x"ff0000"))
  (%f (const i64 440))
  (%d (const i64 40))
  (%v (const i64 800))
  ((%l1 %lok %le) (periph led_write 0 %l %rgb))
  ((%l2 %a0) (seq %l1 %a))
  ((%a1 %aok %ae) (periph tone_play 0 %a0 %f %d %v))
  (results %a1 %l2 %lok %aok))"#;

/// The other way round: LED after tone.
const TONE_THEN_LED: &str = r#"(program [hw] ((%a (cap audio:0)) (%l (cap led:0))) -> ((cap audio:0) (cap led:0) bool bool)
  (%rgb (const bytes #x"ff0000"))
  (%f (const i64 440))
  (%d (const i64 40))
  (%v (const i64 800))
  ((%a1 %aok %ae) (periph tone_play 0 %a %f %d %v))
  ((%a2 %l0) (seq %a1 %l))
  ((%l1 %lok %le) (periph led_write 0 %l0 %rgb))
  (results %a2 %l1 %lok %aok))"#;

#[derive(Default)]
struct Order(Vec<&'static str>);

impl HostEnv for Order {
    fn stdout_write(&mut self, _msg: &str) {}
    fn tone_play(&mut self, _out: u16, _f: i64, _d: i64, _v: i64) -> (bool, i64) {
        self.0.push("tone");
        (true, 0)
    }
    fn led_write(&mut self, _strip: u16, _rgb: &[u8]) -> (bool, i64) {
        self.0.push("led");
        (true, 0)
    }
}

impl EmbedHost for Order {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
    fn tone_play(&mut self, _out: u16, _f: i64, _d: i64, _v: i64) -> (bool, i64) {
        self.0.push("tone");
        (true, 0)
    }
    fn led_write(&mut self, _strip: u16, _rgb: &[u8]) -> (bool, i64) {
        self.0.push("led");
        (true, 0)
    }
}

/// Runs `src` on all three engines and returns each one's event order.
fn orders(src: &str) -> [Vec<&'static str>; 3] {
    let committed = canonicalize_and_hash(&parse_program(src).unwrap()).unwrap();
    let image = compile_to_bytecode(&committed);
    let args = vec![StdArg::Cap(StdId::Audio(0)), StdArg::Cap(StdId::Led(0))];
    let mut interp = Order::default();
    exec_with_resolver(&committed, args.clone(), &mut interp, &EmptyResolver, 1_000).unwrap();
    let mut birc = Order::default();
    birc_exec(&image, args, &mut birc, &EmptyResolver, 1_000).unwrap();

    let grants = HwGrants {
        pins: PinSet::NONE,
        pwm: 0,
        i2c: 0,
        spi: 0,
        audio: 1,
        led: 1,
        touch: 0,
        display: 0,
        dir: 0,
    };
    let mut mgr: OtaSlotManager<1024> = OtaSlotManager::new(EFFECT_HW).with_hw(grants);
    mgr.install_initial(&image.to_exec_bytes()).unwrap();
    let mut embed = Order::default();
    let mut scratch: VmScratch<32, 64> = VmScratch::new();
    mgr.begin_frame().unwrap();
    let img = mgr.active_image().unwrap();
    vm_exec(
        &img,
        &[
            HostArg::Cap(ResourceId::Audio(0)),
            HostArg::Cap(ResourceId::Led(0)),
        ],
        &mut embed,
        &SliceResolver(&[]),
        &mut scratch,
        1_000,
    )
    .unwrap();
    [interp.0, birc.0, embed.0]
}

#[test]
fn seq_orders_independent_capabilities_on_every_engine() {
    for o in orders(LED_THEN_TONE) {
        assert_eq!(o, ["led", "tone"]);
    }
    for o in orders(TONE_THEN_LED) {
        assert_eq!(o, ["tone", "led"]);
    }
    // Without it both effects still happen, in whatever order the engine picks.
    for mut o in orders(UNORDERED) {
        o.sort_unstable();
        assert_eq!(o, ["led", "tone"]);
    }
}

#[test]
fn seq_is_part_of_the_program_identity() {
    let a = canonicalize_and_hash(&parse_program(LED_THEN_TONE).unwrap()).unwrap();
    let b = canonicalize_and_hash(&parse_program(TONE_THEN_LED).unwrap()).unwrap();
    let u = canonicalize_and_hash(&parse_program(UNORDERED).unwrap()).unwrap();
    assert_ne!(a.hash, u.hash);
    assert_ne!(a.hash, b.hash);
    // Canonical bytes decode back to the same program, and printing round-trips.
    let back = decode_and_verify_canonical(HASH_FORMAT_VERSION, &a.canonical_bytes).unwrap();
    assert_eq!(back.hash, a.hash);
    let printed = print_program(&a.program);
    assert!(printed.contains("(seq "), "{printed}");
    let reparsed = canonicalize_and_hash(&parse_program(&printed).unwrap()).unwrap();
    assert_eq!(reparsed.hash, a.hash);
    // Free at run time: no instructions beyond the unordered version's.
    let ia = compile_to_bytecode(&a);
    let iu = compile_to_bytecode(&u);
    assert_eq!(ia.to_exec_bytes().len(), iu.to_exec_bytes().len());
}

#[test]
fn seq_keeps_caps_linear() {
    // A cap through a seq is still single-use: using the pre-seq name again is an error.
    let reuse = LED_THEN_TONE.replace("(results %a1 %l2 %lok %aok)", "(results %a1 %l1 %lok %aok)");
    let err = parse_program(&reuse)
        .map_err(|e| e.to_string())
        .and_then(|p| {
            canonicalize_and_hash(&p)
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
        .unwrap_err();
    assert!(
        err.to_lowercase().contains("l1") || err.contains("linear"),
        "{err}"
    );
    // An empty seq does not parse.
    let empty = LED_THEN_TONE.replace("((%l2 %a0) (seq %l1 %a))", "(%z (seq))");
    assert!(parse_program(&empty).is_err());
}

#[test]
fn seq_on_plain_values_is_the_identity_and_lowers_to_llvm() {
    let src = r#"(program [] ((%x i64) (%y bool)) -> (bool i64)
  ((%x1 %y1) (seq %x %y))
  (results %y1 %x1))"#;
    let committed = canonicalize_and_hash(&parse_program(src).unwrap()).unwrap();
    let mut host = Order::default();
    let out = exec_with_resolver(
        &committed,
        vec![StdArg::I64(7), StdArg::Bool(true)],
        &mut host,
        &EmptyResolver,
        100,
    )
    .unwrap();
    assert_eq!(format!("{out:?}"), "[Bool(true), I64(7)]");
    binaric::llvm::emit_llvm_module(&committed, &EmptyResolver).unwrap();
}
