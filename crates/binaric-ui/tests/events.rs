//! The events script, the live event queue and the winit translations.

use binaric::ui::{Key, UiEvent, MOD_CTRL, MOD_SHIFT};
use binaric_ui::events::parse_events;
use binaric_ui::live::{map_key, modifier_bits, scroll_delta, window_title, EventQueue};
use winit::dpi::PhysicalPosition;
use winit::event::MouseScrollDelta;
use winit::keyboard::{Key as WinitKey, ModifiersState, NamedKey};

#[test]
fn every_kind_parses() {
    let events = parse_events(
        r#"[
          {"kind":"none"},
          {"kind":"close_requested"},
          {"kind":"resized","w":300,"h":200},
          {"kind":"pointer_move","x":1,"y":2,"buttons":5},
          {"kind":"pointer_down","x":10,"y":20,"button":2},
          {"kind":"pointer_up","x":10,"y":20},
          {"kind":"scroll","dy_x10":400},
          {"kind":"key_down","key":"r","modifiers":2,"repeat":true},
          {"kind":"key_up","key":"Enter"},
          {"kind":"text_input","text":"hi"},
          {"kind":"redraw_requested"}
        ]"#,
    )
    .unwrap();
    assert_eq!(
        events,
        [
            UiEvent::NoEvent,
            UiEvent::CloseRequested,
            UiEvent::Resized {
                w: 300,
                h: 200,
                scale_x1000: 1000
            },
            UiEvent::PointerMove {
                x: 1,
                y: 2,
                buttons: 5
            },
            UiEvent::PointerDown {
                x: 10,
                y: 20,
                button: 2
            },
            UiEvent::PointerUp {
                x: 10,
                y: 20,
                button: 1
            },
            UiEvent::Scroll {
                dx_x10: 0,
                dy_x10: 400,
                modifiers: 0
            },
            UiEvent::KeyDown {
                key: Key::Char('r'),
                modifiers: 2,
                repeat: true
            },
            UiEvent::KeyUp {
                key: Key::Enter,
                modifiers: 0
            },
            UiEvent::TextInput {
                text: "hi".to_string(),
                modifiers: 0
            },
            UiEvent::RedrawRequested { w: 0, h: 0 },
        ]
    );
}

#[test]
fn bad_scripts_are_refused() {
    for bad in [
        "{}",
        "[1]",
        "[{}]",
        r#"[{"kind":"pointer_down","x":1}]"#,
        r#"[{"kind":"pointer_down","x":1,"y":"2"}]"#,
        r#"[{"kind":"pointer_down","x":1,"y":2,"buton":1}]"#,
        r#"[{"kind":"key_down","key":"F1"}]"#,
        "not json",
    ] {
        assert!(parse_events(bad).is_err(), "{bad}");
    }
}

#[test]
fn queue_orders_merges_times_out_and_closes() {
    let q = EventQueue::default();
    assert_eq!(q.pop(0), UiEvent::NoEvent);
    assert_eq!(q.pop(5), UiEvent::NoEvent);
    let at = |x, buttons| UiEvent::PointerMove { x, y: 0, buttons };
    q.push(at(1, 0));
    q.push(at(2, 0));
    q.push(at(3, 1));
    assert_eq!((q.pop(-1), q.pop(0)), (at(2, 0), at(3, 1)));
    std::thread::scope(|s| {
        let waiter = s.spawn(|| q.pop(-1));
        q.push(UiEvent::CloseRequested);
        assert_eq!(waiter.join().unwrap(), UiEvent::CloseRequested);
    });
    q.push(at(4, 0));
    q.close();
    assert!(q.is_closed());
    assert_eq!(q.pop(-1), at(4, 0));
    for timeout in [-1, -1, 0, 1000] {
        assert_eq!(q.pop(timeout), UiEvent::CloseRequested);
    }
}

#[test]
fn winit_translations() {
    assert_eq!(
        map_key(&WinitKey::Character("A".into())),
        Some(Key::Char('A'))
    );
    assert_eq!(
        map_key(&WinitKey::Named(NamedKey::Space)),
        Some(Key::Char(' '))
    );
    assert_eq!(
        map_key(&WinitKey::Named(NamedKey::ArrowLeft)),
        Some(Key::ArrowLeft)
    );
    assert_eq!(map_key(&WinitKey::Named(NamedKey::F1)), None);
    assert_eq!(map_key(&WinitKey::Named(NamedKey::Shift)), None);
    assert_eq!(
        modifier_bits(ModifiersState::SHIFT | ModifiersState::CONTROL),
        MOD_SHIFT | MOD_CTRL
    );
    // A wheel turned towards the user (winit negative y) scrolls down.
    assert_eq!(
        scroll_delta(MouseScrollDelta::LineDelta(0.0, -1.0), 2.0),
        (0, 400)
    );
    assert_eq!(
        scroll_delta(
            MouseScrollDelta::PixelDelta(PhysicalPosition::new(-3.0, 8.0)),
            2.0
        ),
        (15, -40)
    );
    assert_eq!(window_title("a\nb"), "[binaric-ui caps=window] ab");
    assert_eq!(
        binaric_ui::live::window_title_for("ab", false, true, false),
        "[binaric-ui caps=window clipboard] ab"
    );
}
