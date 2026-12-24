//! `draw_text/2` (`PeriphOp::DrawText2`, contract `binaric.hw.draw_text/2`): the smoothed,
//! real-pixel-size text op. Interp, BIRC and the `no_std` VM must agree; the `/1` op and its
//! wire code stay exactly as they were.

use binaric::bytecode::{compile_to_bytecode, vm_exec as birc_exec};
use binaric::hash::canonicalize_and_hash;
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg as StdArg, HostResult as StdRes, RecordingHost,
};
use binaric::ir::{CapLaw, EffectMask, PeriphOp, Program, ResourceId as StdId};
use binaric::sexpr::{parse_program, print_program};
use binaric_embed::{
    vm_exec, EmbedHost, FontStyle, HostArg, HostResult, HwGrants, OtaSlotManager, ResourceId,
    SliceResolver, VmScratch, EFFECT_HW,
};

/// One `draw_text/2` call on display 0 with the given style and text (`text` is a sexpr string
/// body, so it must be plain ASCII without quotes or backslashes).
fn draw_src(text: &str, font: i64, size: i64, fg: i64, bg: i64) -> String {
    format!(
        "(program [hw] ((%d (cap display:0))) -> ((cap display:0) bool i64)
  (%x (const i64 12))
  (%y (const i64 30))
  (%msg (const str \"{text}\"))
  (%font (const i64 {font}))
  (%size (const i64 {size}))
  (%fg (const i64 {fg}))
  (%bg (const i64 {bg}))
  ((%d2 %ok %err) (periph draw_text/2 0 %d %x %y %msg %font %size %fg %bg))
  (results %d2 %ok %err))"
    )
}

/// Records every `draw_text/2` the no_std VM hands its host.
#[derive(Default)]
struct TextHost {
    draws: Vec<(u16, i64, i64, String, FontStyle)>,
}

impl EmbedHost for TextHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
    fn draw_text_px(
        &mut self,
        display: u16,
        x: i64,
        y: i64,
        text: &str,
        style: FontStyle,
    ) -> (bool, i64) {
        self.draws.push((display, x, y, text.to_string(), style));
        (true, 0)
    }
}

/// Runs a one-display program on the no_std VM (display 0 granted) and returns `(ok, err)`.
fn embed_display_result(birc: &[u8], host: &mut TextHost) -> (bool, i64) {
    let mut mgr: OtaSlotManager<1024> = OtaSlotManager::new(EFFECT_HW).with_hw(HwGrants {
        display: 1,
        ..HwGrants::NONE
    });
    mgr.install_initial(birc).unwrap();
    let mut scratch: VmScratch<64, 64> = VmScratch::new();
    mgr.begin_frame().unwrap();
    let img = mgr.active_image().unwrap();
    let res = vm_exec(
        &img,
        &[HostArg::Cap(ResourceId::Display(0))],
        host,
        &SliceResolver(&[]),
        &mut scratch,
        10_000,
    )
    .unwrap();
    let out = match res.as_slice() {
        [HostResult::Cap(ResourceId::Display(0)), HostResult::Bool(ok), HostResult::I64(err)] => {
            (*ok, *err)
        }
        other => panic!("unexpected outputs {other:?}"),
    };
    mgr.end_frame_quiescent();
    out
}

/// Compiles `src` and runs it on interp and BIRC with a display-0 cap. Returns both hosts and
/// both result vectors, asserting that they agree.
fn run_both(src: &str) -> (RecordingHost, RecordingHost, Vec<StdRes>) {
    let committed = canonicalize_and_hash(&parse_program(src).unwrap()).unwrap();
    let image = compile_to_bytecode(&committed);
    let args = || vec![StdArg::Cap(StdId::Display(0))];
    let mut h_interp = RecordingHost::default();
    let mut h_birc = RecordingHost::default();
    let a = exec_with_resolver(&committed, args(), &mut h_interp, &EmptyResolver, 10_000).unwrap();
    let b = birc_exec(&image, args(), &mut h_birc, &EmptyResolver, 10_000).unwrap();
    assert_eq!(a, b, "interp and BIRC results differ");
    assert_eq!(
        h_interp.periph.framebuffer, h_birc.periph.framebuffer,
        "interp and BIRC framebuffers differ"
    );
    (h_interp, h_birc, a)
}

#[test]
fn draw_text2_runs_the_same_on_interp_birc_and_the_vm() {
    let src = draw_src("Hi", 1, 16, 0xFFFF, 0x0001);
    let (h_interp, h_birc, out) = run_both(&src);
    assert_eq!(
        out,
        vec![
            StdRes::Cap(StdId::Display(0)),
            StdRes::Bool(true),
            StdRes::I64(0)
        ]
    );
    assert_eq!(h_interp.periph.texts, vec![(0, 12, 30, "Hi".to_string())]);
    assert_eq!(h_birc.periph.texts, h_interp.periph.texts);
    // Opaque background: the text box is painted, and the foreground shows up in it.
    assert!(!h_interp.periph.framebuffer.is_empty());
    assert!((0..240).any(|x| (0..320).any(|y| h_interp.periph.pixel(x, y) == 0xFFFF)));

    // The no_std VM gets the same call, with the style and text it was given.
    let birc = compile_to_bytecode(&canonicalize_and_hash(&parse_program(&src).unwrap()).unwrap())
        .to_exec_bytes();
    let mut host = TextHost::default();
    assert_eq!(embed_display_result(&birc, &mut host), (true, 0));
    assert_eq!(
        host.draws,
        vec![(
            0,
            12,
            30,
            "Hi".to_string(),
            FontStyle {
                font: 1,
                size_px: 16,
                fg: 0xFFFF,
                bg: 0x0001,
            }
        )]
    );
}

#[test]
fn draw_text2_bad_styles_and_long_text_are_einval_everywhere() {
    let long = "x".repeat(256);
    let cases: [(&str, String); 6] = [
        ("font 0", draw_src("Hi", 0, 16, 0xFFFF, 0)),
        ("size 7", draw_src("Hi", 1, 7, 0xFFFF, 0)),
        ("size 65", draw_src("Hi", 1, 65, 0xFFFF, 0)),
        ("fg 0x10000", draw_src("Hi", 1, 16, 0x1_0000, 0)),
        ("bg -2", draw_src("Hi", 1, 16, 0xFFFF, -2)),
        ("256-byte text", draw_src(&long, 1, 16, 0xFFFF, 0)),
    ];
    for (what, src) in cases {
        let (h_interp, _, out) = run_both(&src);
        assert_eq!(
            out[1..],
            [StdRes::Bool(false), StdRes::I64(22)],
            "{what}: interp"
        );
        assert!(
            h_interp.periph.texts.is_empty(),
            "{what}: interp recorded a draw"
        );
        assert!(
            h_interp.periph.framebuffer.is_empty(),
            "{what}: interp painted"
        );

        let birc =
            compile_to_bytecode(&canonicalize_and_hash(&parse_program(&src).unwrap()).unwrap())
                .to_exec_bytes();
        let mut host = TextHost::default();
        assert_eq!(
            embed_display_result(&birc, &mut host),
            (false, 22),
            "{what}: vm"
        );
        assert!(host.draws.is_empty(), "{what}: the VM reached the host");
    }
    // The boundary values are accepted: size 8 and 64, text of exactly 255 bytes.
    let (h, _, out) = run_both(&draw_src("Hi", 1, 8, 0xFFFF, -1));
    assert_eq!(out[1..], [StdRes::Bool(true), StdRes::I64(0)]);
    assert_eq!(h.periph.texts.len(), 1);
    let (_, _, out) = run_both(&draw_src(&"x".repeat(255), 1, 64, 0, -1));
    assert_eq!(out[1..], [StdRes::Bool(true), StdRes::I64(0)]);
}

#[test]
fn draw_text2_round_trips_through_sexpr() {
    let src = draw_src("Hi", 1, 16, 0xFFFF, 0x0001);
    let prog = parse_program(&src).unwrap();
    let printed = print_program(&prog);
    assert!(
        printed.contains("(periph draw_text/2 0 "),
        "printed without the op name:\n{printed}"
    );
    let reparsed = parse_program(&printed).unwrap();
    assert_eq!(
        print_program(&reparsed),
        printed,
        "print is not a fixed point"
    );
    let image =
        |p: &Program| compile_to_bytecode(&canonicalize_and_hash(p).unwrap()).to_exec_bytes();
    assert_eq!(
        image(&prog),
        image(&reparsed),
        "round trip changed the program"
    );
}

#[test]
fn draw_text_v1_and_v2_contracts_are_pinned() {
    // /1 is untouched: same name, contract, wire code and shape as before.
    assert_eq!(PeriphOp::DrawText.name(), "draw_text");
    assert_eq!(PeriphOp::DrawText.contract_id(), "binaric.hw.draw_text/1");
    assert_eq!(PeriphOp::DrawText.wire_code(), 11);
    assert_eq!(PeriphOp::from_wire_code(11), Some(PeriphOp::DrawText));
    assert_eq!(PeriphOp::from_name("draw_text"), Some(PeriphOp::DrawText));
    assert_eq!(PeriphOp::DrawText.input_types(0).len(), 7);
    assert_eq!(PeriphOp::DrawText.output_types(0).len(), 3);

    // /2 is appended last, at wire code 12.
    let v2 = PeriphOp::DrawText2;
    assert_eq!(PeriphOp::ALL.last(), Some(&v2));
    assert_eq!(v2.name(), "draw_text/2");
    assert_eq!(v2.contract_id(), "binaric.hw.draw_text/2");
    assert_eq!(v2.wire_code(), 12);
    assert_eq!(PeriphOp::from_wire_code(12), Some(v2));
    assert_eq!(PeriphOp::from_name("draw_text/2"), Some(v2));
    assert_eq!(
        PeriphOp::from_contract_id("binaric.hw.draw_text/2"),
        Some(v2)
    );
    assert_eq!(v2.cap(3), binaric::ir::ResourceId::Display(3));
    assert_eq!(v2.effect(), EffectMask::HW);
    assert_eq!(v2.cap_law(), CapLaw::Preserve);
    assert_eq!(v2.input_types(0).len(), 8);
    assert_eq!(v2.output_types(0).len(), 3);
    assert_eq!(binaric_embed::PERIPH_DRAW_TEXT2, 12);
    assert_eq!(binaric_embed::PERIPH_DRAW_TEXT, 11);
}

#[test]
fn draw_text2_background_minus_one_keeps_the_rectangle() {
    // A blue panel, then transparent text on it: the glyphs take the foreground or a blend,
    // and everything outside the text keeps the rectangle's colour.
    let src = "(program [hw] ((%d (cap display:0))) -> ((cap display:0) bool i64)
  (%z (const i64 0))
  (%w (const i64 100))
  (%h (const i64 60))
  (%rect (const i64 31))
  (%x (const i64 4))
  (%y (const i64 4))
  (%msg (const str \"Hi\"))
  (%font (const i64 1))
  (%size (const i64 16))
  (%fg (const i64 65535))
  (%bg (const i64 -1))
  ((%d1 %ok1 %e1) (periph fill_rect 0 %d %z %z %w %h %rect))
  ((%d2 %ok2 %e2) (periph draw_text/2 0 %d1 %x %y %msg %font %size %fg %bg))
  (results %d2 %ok2 %e2))";
    let (h, _, out) = run_both(src);
    assert_eq!(out[1..], [StdRes::Bool(true), StdRes::I64(0)]);
    let px = &h.periph;
    let rect = 31;
    // Outside the text (left of x=4, above y=4, and past the glyphs), the rectangle shows.
    assert_eq!(px.pixel(0, 0), rect);
    assert_eq!(px.pixel(99, 59), rect);
    for y in 0..60 {
        for x in 40..100 {
            assert_eq!(px.pixel(x, y), rect, "pixel ({x}, {y}) lost the rectangle");
        }
    }
    for x in 0..100 {
        for y in 30..60 {
            assert_eq!(px.pixel(x, y), rect, "pixel ({x}, {y}) lost the rectangle");
        }
    }
    // The glyphs themselves are painted: some pixels are the foreground.
    let inked = (4..40)
        .flat_map(|x| (4..30).map(move |y| (x, y)))
        .filter(|&(x, y)| px.pixel(x, y) == 0xFFFF)
        .count();
    assert!(inked > 0, "no foreground pixels drawn");
}

#[test]
fn periph_sim_refuses_a_bad_style_without_recording_it() {
    let mut sim = binaric::interp::PeriphSim::default();
    let style = FontStyle {
        font: 1,
        size_px: 16,
        fg: 0xFFFF,
        bg: -1,
    };
    assert_eq!(sim.draw_text_px(0, 0, 0, "ok", style), (true, 0));
    assert_eq!(
        sim.draw_text_px(
            0,
            0,
            0,
            "ok",
            FontStyle {
                size_px: 7,
                ..style
            }
        ),
        (false, 22)
    );
    assert_eq!(sim.texts.len(), 1);
}
