//! v0.21a showcase: `tools/samples/ui_demo.sexpr` driven by a scripted window on the
//! interpreter and the BIRC VM. Layout numbers mirror the demo's header comment.

use binaric::bui::{decode, Cmd, MAX_FRAME_BYTES};
use binaric::bytecode::{compile_to_bytecode, vm_exec};
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::interp::{exec_with_resolver, EmptyResolver, HostArg, HostResult, RecordingHost};
use binaric::ir::{EffectMask, ResourceId};
use binaric::sexpr::parse_program;
use binaric::ui::{Key, UiEvent};

const SOURCE: &str = include_str!("../tools/samples/ui_demo.sexpr");
const FUEL: u64 = 1_000;

const CARD_W: i32 = 480;
const CARD_H: i32 = 360;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Button {
    Dec = 0,
    Inc = 1,
    Reset = 2,
}

fn card_origin(w: i64, h: i64) -> (i32, i32) {
    let side = |len: i64, card: i32| ((len as i32 - card) / 2).max(0);
    (side(w, CARD_W), side(h, CARD_H))
}

fn button_origin(w: i64, h: i64, button: Button) -> (i32, i32) {
    let (x, y) = card_origin(w, h);
    (x + 24 + 152 * button as i32, y + 236)
}

fn click(w: i64, h: i64, button: Button) -> UiEvent {
    let (x, y) = button_origin(w, h, button);
    UiEvent::PointerDown {
        x: i64::from(x + 64),
        y: i64::from(y + 26),
        button: 1,
    }
}

fn hover(x: i32, y: i32) -> UiEvent {
    UiEvent::PointerMove {
        x: i64::from(x),
        y: i64::from(y),
        buttons: 0,
    }
}

fn key(key: Key) -> UiEvent {
    UiEvent::KeyDown {
        key,
        modifiers: 0,
        repeat: false,
    }
}

fn program() -> CommittedProgram {
    let parsed = parse_program(SOURCE).expect("demo parses");
    canonicalize_and_hash(&parsed).expect("demo checks")
}

fn host(events: &[UiEvent]) -> RecordingHost {
    let mut host = RecordingHost::default();
    host.ui.size = (960, 640, 1000);
    host.ui.events = events.iter().cloned().collect();
    host
}

/// Runs the demo on both engines, asserts they agree byte for byte, and returns the decoded
/// frames. Every frame must decode and stay under the size limit.
fn run(events: &[UiEvent]) -> (RecordingHost, Vec<Vec<Cmd>>) {
    let p = program();
    let args = vec![HostArg::Cap(ResourceId::Window)];
    let (mut a, mut b) = (host(events), host(events));
    let ra = exec_with_resolver(&p, args.clone(), &mut a, &EmptyResolver, FUEL).expect("interp");
    let image = compile_to_bytecode(&p);
    let rb = vm_exec(&image, args, &mut b, &EmptyResolver, FUEL).expect("BIRC");
    assert_eq!(ra, [HostResult::Cap(ResourceId::Window)]);
    assert_eq!(ra, rb);
    assert_eq!(a.ui, b.ui, "interp != BIRC window log");
    let frames =
        a.ui.frames
            .iter()
            .map(|f| {
                assert!(f.len() < MAX_FRAME_BYTES);
                decode(f).expect("frame decodes")
            })
            .collect();
    (a, frames)
}

/// The counter is the only 72 px text.
fn counter(frame: &[Cmd]) -> &str {
    let mut found = frame.iter().filter_map(|c| match c {
        Cmd::DrawText {
            size_px: 72, text, ..
        } => Some(text.as_str()),
        _ => None,
    });
    let text = found.next().expect("counter text");
    assert!(found.next().is_none());
    text
}

fn counters(frames: &[Vec<Cmd>]) -> Vec<&str> {
    frames.iter().map(|f| counter(f)).collect()
}

/// `(x, y, fill)` of the three 128 x 52 button rects, left to right.
fn buttons(frame: &[Cmd]) -> Vec<(i32, i32, u32)> {
    frame
        .iter()
        .filter_map(|c| match *c {
            Cmd::FillRect {
                x,
                y,
                w: 128,
                h: 52,
                rgba,
                ..
            } => Some((x, y, rgba)),
            _ => None,
        })
        .collect()
}

fn fills(frame: &[Cmd]) -> Vec<u32> {
    buttons(frame).iter().map(|b| b.2).collect()
}

#[test]
fn declares_only_the_ui_effect() {
    let p = program();
    assert_eq!(p.program.declared_effects, EffectMask::UI);
}

#[test]
fn clicks_and_reset_drive_the_counter() {
    let (w, h) = (960, 640);
    let (host, frames) = run(&[
        UiEvent::RedrawRequested { w, h },
        click(w, h, Button::Inc),
        click(w, h, Button::Inc),
        click(w, h, Button::Dec),
        key(Key::Char('r')),
        UiEvent::CloseRequested,
    ]);
    // One frame per poll; the first two show the untouched counter.
    assert_eq!(counters(&frames), ["0", "0", "1", "2", "1", "0"]);
    assert_eq!(host.ui.titles, ["Binaric UI demo"]);
    assert_eq!(host.ui.polls, [-1; 6]);
    assert!(frames[0].iter().any(|c| matches!(c,
        Cmd::DrawText { text, .. } if text == "Binaric UI — 0 Ambient Authority")));
    for (i, button) in [Button::Dec, Button::Inc, Button::Reset]
        .into_iter()
        .enumerate()
    {
        let (x, y, _) = buttons(&frames[0])[i];
        assert_eq!((x, y), button_origin(w, h, button));
    }
    let bytes: Vec<usize> = host.ui.frames.iter().map(Vec::len).collect();
    println!(
        "frame bytes: {bytes:?}; commands per frame: {}",
        frames[0].len()
    );
}

#[test]
fn hit_testing_is_exact_and_left_button_only() {
    let (w, h) = (960, 640);
    let (x, y) = button_origin(w, h, Button::Inc);
    let down = |x: i32, y: i32, button| UiEvent::PointerDown {
        x: i64::from(x),
        y: i64::from(y),
        button,
    };
    let (_, frames) = run(&[
        down(x, y, 1),
        down(x + 127, y + 51, 1),
        down(x - 1, y, 1),
        down(x + 128, y, 1),
        down(x, y - 1, 1),
        down(x, y + 52, 1),
        down(x, y, 2),
        UiEvent::PointerUp {
            x: i64::from(x),
            y: i64::from(y),
            button: 1,
        },
    ]);
    assert_eq!(
        counters(&frames),
        ["0", "1", "2", "2", "2", "2", "2", "2", "2"]
    );
}

#[test]
fn hover_highlights_only_the_button_under_the_pointer() {
    let (w, h) = (960, 640);
    for (i, button) in [Button::Dec, Button::Inc, Button::Reset]
        .into_iter()
        .enumerate()
    {
        let (x, y) = button_origin(w, h, button);
        let (_, frames) = run(&[hover(x + 5, y + 5), hover(0, 0)]);
        let (idle, hot, after) = (fills(&frames[0]), fills(&frames[1]), fills(&frames[2]));
        for j in 0..3 {
            assert_eq!(hot[j] != idle[j], i == j, "button {j} hovering {i}");
        }
        assert_eq!(after, idle);
    }
}

#[test]
fn keyboard_counts_and_escape_exits() {
    let (host, frames) = run(&[
        key(Key::Char('+')),
        key(Key::Char('=')),
        key(Key::Char('-')),
        key(Key::Char('-')),
        key(Key::Char('-')),
        key(Key::Char('x')),
        UiEvent::KeyUp {
            key: Key::Char('+'),
            modifiers: 0,
        },
        UiEvent::TextInput {
            text: "+".to_string(),
            modifiers: 0,
        },
        key(Key::Escape),
        key(Key::Char('+')),
    ]);
    assert_eq!(
        counters(&frames),
        ["0", "1", "2", "1", "0", "-1", "-1", "-1", "-1"]
    );
    assert_eq!(host.ui.events.len(), 1, "nothing is read after Escape");
}

#[test]
fn resize_recentres_and_moves_the_hit_boxes() {
    let (w, h) = (1280, 800);
    let (_, frames) = run(&[
        UiEvent::Resized {
            w,
            h,
            scale_x1000: 2000,
        },
        click(w, h, Button::Inc),
        // Smaller than the card: it pins to the top-left corner.
        UiEvent::Resized {
            w: 100,
            h: 100,
            scale_x1000: 1000,
        },
        click(100, 100, Button::Inc),
    ]);
    let card = |frame: &[Cmd]| {
        frame
            .iter()
            .find_map(|c| match *c {
                Cmd::StrokeRect {
                    x,
                    y,
                    w: 480,
                    h: 360,
                    ..
                } => Some((x, y)),
                _ => None,
            })
            .expect("card border")
    };
    assert_eq!(card(&frames[0]), card_origin(960, 640));
    assert_eq!(card(&frames[1]), (400, 220));
    assert_eq!(card(&frames[3]), (0, 0));
    assert_eq!(counters(&frames), ["0", "0", "1", "1", "2"]);
}

/// The only fuel spent is one unit per loop iteration, that is per frame and event.
#[test]
fn costs_one_fuel_per_frame() {
    let p = program();
    let image = compile_to_bytecode(&p);
    let events = vec![hover(1, 1); 99];
    for fuel in [100, 99] {
        let args = vec![HostArg::Cap(ResourceId::Window)];
        let interp = exec_with_resolver(&p, args.clone(), &mut host(&events), &EmptyResolver, fuel);
        let birc = vm_exec(&image, args, &mut host(&events), &EmptyResolver, fuel);
        assert_eq!(interp.is_ok(), fuel == 100, "interp at {fuel}: {interp:?}");
        assert_eq!(birc.is_ok(), fuel == 100, "BIRC at {fuel}: {birc:?}");
    }
}
