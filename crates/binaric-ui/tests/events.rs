//! The events script, the live event queue and the winit translations.

use binaric::ui::{Key, UiEvent, EACCES, MOD_CTRL, MOD_SHIFT};
use binaric_ui::app::Grants;
use binaric_ui::events::parse_events;
use binaric_ui::live::{
    is_fullscreen_exit, map_key, modifier_bits, scroll_delta, window_title, window_title_for,
    EventQueue, FullscreenGate,
};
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
        r#"[{"kind":"key_down","key":"F13"}]"#,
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
    assert_eq!(map_key(&WinitKey::Named(NamedKey::F13)), None);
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
        binaric_ui::live::window_title_for(
            "ab",
            Grants {
                clipboard: true,
                ..Grants::default()
            }
        ),
        "[binaric-ui caps=window clipboard] ab"
    );
}

#[test]
fn extended_keys_translate_and_script() {
    let keys = [
        (NamedKey::PageUp, Key::PageUp, 0x11_0004),
        (NamedKey::PageDown, Key::PageDown, 0x11_0005),
        (NamedKey::Home, Key::Home, 0x11_0006),
        (NamedKey::End, Key::End, 0x11_0007),
        (NamedKey::Insert, Key::Insert, 0x11_0008),
        (NamedKey::Delete, Key::Delete, 0x11_0009),
        (NamedKey::F1, Key::F1, 0x11_000a),
        (NamedKey::F2, Key::F2, 0x11_000b),
        (NamedKey::F3, Key::F3, 0x11_000c),
        (NamedKey::F4, Key::F4, 0x11_000d),
        (NamedKey::F5, Key::F5, 0x11_000e),
        (NamedKey::F6, Key::F6, 0x11_000f),
        (NamedKey::F7, Key::F7, 0x11_0010),
        (NamedKey::F8, Key::F8, 0x11_0011),
        (NamedKey::F9, Key::F9, 0x11_0012),
        (NamedKey::F10, Key::F10, 0x11_0013),
        (NamedKey::F11, Key::F11, 0x11_0014),
        (NamedKey::F12, Key::F12, 0x11_0015),
    ];
    for (named, key, code) in keys {
        assert_eq!(map_key(&WinitKey::Named(named)), Some(key));
        let name = format!("{named:?}");
        let script = format!(r#"[{{"kind":"key_down","key":"{name}"}}]"#);
        let events = parse_events(&script).unwrap();
        let want = UiEvent::KeyDown {
            key,
            modifiers: 0,
            repeat: false,
        };
        assert_eq!(events, std::slice::from_ref(&want));
        let abi = want.to_abi();
        assert_eq!((abi.1, abi.4.as_str()), (code, name.as_str()));
    }
}

#[test]
fn only_the_exit_chords_leave_fullscreen() {
    let f11 = WinitKey::Named(NamedKey::F11);
    let escape = WinitKey::Named(NamedKey::Escape);
    let (alt, meta) = (ModifiersState::ALT, ModifiersState::SUPER);
    assert!(is_fullscreen_exit(&f11, alt));
    assert!(is_fullscreen_exit(&f11, alt | ModifiersState::SHIFT));
    assert!(is_fullscreen_exit(&escape, meta));
    // These stay the app's.
    for (key, modifiers) in [
        (&f11, ModifiersState::empty()),
        (&f11, meta),
        (&escape, ModifiersState::empty()),
        (&escape, alt),
        (&WinitKey::Character("f".into()), alt | meta),
    ] {
        assert!(!is_fullscreen_exit(key, modifiers), "{key:?} {modifiers:?}");
    }
}

#[test]
fn the_user_outranks_the_app_on_fullscreen() {
    let mut denied = FullscreenGate::new(false);
    assert_eq!(denied.request(true), Err(EACCES));
    assert_eq!(denied.take(), None);
    assert_eq!(denied.request(false), Ok(()));

    let mut gate = FullscreenGate::new(true);
    assert_eq!(gate.request(true), Ok(()));
    assert_eq!((gate.take(), gate.take()), (Some(true), None));
    // The chord drops a switch in flight and refuses new ones until the user acts again.
    assert_eq!(gate.request(true), Ok(()));
    gate.force_exit();
    assert_eq!(gate.take(), None);
    assert_eq!(gate.request(true), Err(EACCES));
    assert_eq!(gate.request(false), Ok(()));
    gate.user_input();
    assert_eq!(gate.request(true), Ok(()));
    assert_eq!(gate.take(), Some(true));

    let granted = Grants {
        fullscreen: true,
        ..Grants::default()
    };
    assert_eq!(
        window_title_for("ab", granted),
        "[binaric-ui caps=window fullscreen] ab"
    );
}
