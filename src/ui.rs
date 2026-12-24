//! The window UI host interface (v0.21a, UI_BEDROCK_v0.21.md): events, key codes, the
//! [`UiHost`] backend trait, and the rules every backend shares.
//!
//! The engines validate before they call a host: `ui_present` frames are decoded with
//! [`crate::bui::decode`], `ui_measure_text` font and size are range-checked, and
//! `ui_poll_event` timeouts are clamped with [`clamp_timeout_ms`]. A backend sees only valid
//! requests.

use crate::bui::{Cmd, Font, MAX_FONT_SIZE_PX};

/// Longest wait `ui_poll_event` accepts; longer positive timeouts are cut to this.
pub const MAX_POLL_TIMEOUT_MS: i64 = 60_000;
/// Longest text `ui_measure_text` measures (the BUI1 `DrawText` length limit).
pub const MAX_MEASURE_BYTES: usize = u16::MAX as usize;

pub const EVENT_NONE: i64 = 0;
pub const EVENT_CLOSE_REQUESTED: i64 = 1;
pub const EVENT_RESIZED: i64 = 2;
pub const EVENT_POINTER_MOVE: i64 = 3;
pub const EVENT_POINTER_DOWN: i64 = 4;
pub const EVENT_POINTER_UP: i64 = 5;
pub const EVENT_SCROLL: i64 = 6;
pub const EVENT_KEY_DOWN: i64 = 7;
pub const EVENT_KEY_UP: i64 = 8;
pub const EVENT_TEXT_INPUT: i64 = 9;
pub const EVENT_REDRAW_REQUESTED: i64 = 10;

/// Modifier bits of the key, text and scroll events.
pub const MOD_SHIFT: i64 = 1;
pub const MOD_CTRL: i64 = 2;
pub const MOD_ALT: i64 = 4;
pub const MOD_SUPER: i64 = 8;

/// `PointerDown` / `PointerUp` button numbers.
pub const BUTTON_LEFT: i64 = 1;
pub const BUTTON_RIGHT: i64 = 2;
pub const BUTTON_MIDDLE: i64 = 3;

/// `PointerMove` held-button mask bits.
pub const BUTTONS_LEFT: i64 = 1;
pub const BUTTONS_RIGHT: i64 = 2;
pub const BUTTONS_MIDDLE: i64 = 4;

pub const KEY_BACKSPACE: i64 = 8;
pub const KEY_TAB: i64 = 9;
pub const KEY_ENTER: i64 = 13;
pub const KEY_ESCAPE: i64 = 27;
/// Arrow codes sit just past the last Unicode scalar, so they never collide with a character.
pub const KEY_ARROW_UP: i64 = 0x11_0000;
pub const KEY_ARROW_DOWN: i64 = 0x11_0001;
pub const KEY_ARROW_LEFT: i64 = 0x11_0002;
pub const KEY_ARROW_RIGHT: i64 = 0x11_0003;

/// A key an event can name. Keys outside this set are not delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    /// A printable character, as typed (Shift applied). Space is `Char(' ')`.
    Char(char),
    Enter,
    Escape,
    Backspace,
    Tab,
    ArrowUp,
    ArrowDown,
    ArrowLeft,
    ArrowRight,
}

impl Key {
    /// The `key_code` output: the Unicode scalar for a character, else a `KEY_*` code.
    pub fn code(self) -> i64 {
        match self {
            Key::Char(c) => i64::from(u32::from(c)),
            Key::Enter => KEY_ENTER,
            Key::Escape => KEY_ESCAPE,
            Key::Backspace => KEY_BACKSPACE,
            Key::Tab => KEY_TAB,
            Key::ArrowUp => KEY_ARROW_UP,
            Key::ArrowDown => KEY_ARROW_DOWN,
            Key::ArrowLeft => KEY_ARROW_LEFT,
            Key::ArrowRight => KEY_ARROW_RIGHT,
        }
    }

    /// The `text` output: the canonical key name, or the character itself.
    pub fn text(self) -> String {
        match self {
            Key::Char(c) => c.to_string(),
            Key::Enter => "Enter".to_string(),
            Key::Escape => "Escape".to_string(),
            Key::Backspace => "Backspace".to_string(),
            Key::Tab => "Tab".to_string(),
            Key::ArrowUp => "ArrowUp".to_string(),
            Key::ArrowDown => "ArrowDown".to_string(),
            Key::ArrowLeft => "ArrowLeft".to_string(),
            Key::ArrowRight => "ArrowRight".to_string(),
        }
    }
}

/// One window event. Coordinates and sizes are logical pixels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiEvent {
    /// Nothing arrived within the timeout.
    NoEvent,
    CloseRequested,
    Resized {
        w: i64,
        h: i64,
        scale_x1000: i64,
    },
    PointerMove {
        x: i64,
        y: i64,
        /// `BUTTONS_*` mask of the held buttons.
        buttons: i64,
    },
    PointerDown {
        x: i64,
        y: i64,
        /// `BUTTON_*`.
        button: i64,
    },
    PointerUp {
        x: i64,
        y: i64,
        button: i64,
    },
    /// Tenths of a logical pixel; positive `dy` scrolls down, positive `dx` right.
    Scroll {
        dx_x10: i64,
        dy_x10: i64,
        modifiers: i64,
    },
    KeyDown {
        key: Key,
        modifiers: i64,
        repeat: bool,
    },
    KeyUp {
        key: Key,
        modifiers: i64,
    },
    TextInput {
        text: String,
        modifiers: i64,
    },
    RedrawRequested {
        w: i64,
        h: i64,
    },
}

impl UiEvent {
    /// The `(kind, a, b, c, text)` outputs of `ui_poll_event`.
    pub fn to_abi(self) -> (i64, i64, i64, i64, String) {
        let none = String::new;
        match self {
            UiEvent::NoEvent => (EVENT_NONE, 0, 0, 0, none()),
            UiEvent::CloseRequested => (EVENT_CLOSE_REQUESTED, 0, 0, 0, none()),
            UiEvent::Resized { w, h, scale_x1000 } => (EVENT_RESIZED, w, h, scale_x1000, none()),
            UiEvent::PointerMove { x, y, buttons } => (EVENT_POINTER_MOVE, x, y, buttons, none()),
            UiEvent::PointerDown { x, y, button } => (EVENT_POINTER_DOWN, x, y, button, none()),
            UiEvent::PointerUp { x, y, button } => (EVENT_POINTER_UP, x, y, button, none()),
            UiEvent::Scroll {
                dx_x10,
                dy_x10,
                modifiers,
            } => (EVENT_SCROLL, dx_x10, dy_x10, modifiers, none()),
            UiEvent::KeyDown {
                key,
                modifiers,
                repeat,
            } => (
                EVENT_KEY_DOWN,
                key.code(),
                modifiers,
                i64::from(repeat),
                key.text(),
            ),
            UiEvent::KeyUp { key, modifiers } => {
                (EVENT_KEY_UP, key.code(), modifiers, 0, key.text())
            }
            UiEvent::TextInput { text, modifiers } => (EVENT_TEXT_INPUT, 0, modifiers, 0, text),
            UiEvent::RedrawRequested { w, h } => (EVENT_REDRAW_REQUESTED, w, h, 0, none()),
        }
    }
}

/// A window backend, plugged into [`crate::os_host::OsHost::with_ui`].
///
/// The VM calls it from whichever thread runs the program, so `poll_event` may block that
/// thread (a shell runs the VM on a worker and talks to its event loop over channels).
pub trait UiHost {
    /// `(logical width, logical height, scale factor x 1000)`.
    fn size(&mut self) -> (i64, i64, i64);
    /// `Err(errno)` if the title could not be set.
    fn set_title(&mut self, title: &str) -> Result<(), i64>;
    /// The `(width, height)` in logical pixels of `text`; `max_w_px: None` does not wrap.
    /// `size_px` is in `1..=MAX_FONT_SIZE_PX`.
    fn measure_text(
        &mut self,
        font: Font,
        size_px: u16,
        max_w_px: Option<u32>,
        text: &str,
    ) -> (i64, i64);
    /// Draws one whole validated frame; `Err(errno)` if it was not shown.
    fn present(&mut self, frame: Vec<Cmd>) -> Result<(), i64>;
    /// The next event. `timeout_ms` is `-1` (block), `0` (do not block) or
    /// `1..=MAX_POLL_TIMEOUT_MS`. A backend whose window is gone returns
    /// [`UiEvent::CloseRequested`] on every call.
    fn poll_event(&mut self, timeout_ms: i64) -> UiEvent;
}

/// Any negative timeout blocks (`-1`); positive ones are capped at [`MAX_POLL_TIMEOUT_MS`].
pub const fn clamp_timeout_ms(timeout_ms: i64) -> i64 {
    if timeout_ms < 0 {
        -1
    } else if timeout_ms > MAX_POLL_TIMEOUT_MS {
        MAX_POLL_TIMEOUT_MS
    } else {
        timeout_ms
    }
}

/// The checked arguments of a `ui_measure_text` request, or `None` for one that measures
/// `(0, 0)`: unknown font, size outside `1..=MAX_FONT_SIZE_PX`, or text over
/// [`MAX_MEASURE_BYTES`].
pub fn measure_request(
    font_id: i64,
    size_px: i64,
    max_w_px: i64,
    text: &str,
) -> Option<(Font, u16, Option<u32>)> {
    let font = Font::from_id(font_id)?;
    let size = u16::try_from(size_px)
        .ok()
        .filter(|s| (1..=MAX_FONT_SIZE_PX).contains(s))?;
    if text.len() > MAX_MEASURE_BYTES {
        return None;
    }
    let max_w = (max_w_px > 0).then(|| u32::try_from(max_w_px).unwrap_or(u32::MAX));
    Some((font, size, max_w))
}

/// The deterministic text metrics of `RecordingHost` (every font alike). A line of `n`
/// characters is `n * size_px * 6 / 10` wide and `size_px * 12 / 10` tall. Lines break at
/// `\n`, and when wrapping also after `max(1, max_w * 10 / (size_px * 6))` characters. The
/// width is that of the longest line, the height `lines * size_px * 12 / 10`.
pub fn recording_measure(size_px: u16, max_w_px: Option<u32>, text: &str) -> (i64, i64) {
    let size = i64::from(size_px.max(1));
    let per_line = max_w_px.map(|w| (i64::from(w) * 10 / (size * 6)).max(1));
    let (mut lines, mut longest) = (0i64, 0i64);
    for segment in text.split('\n') {
        let n = segment.chars().count() as i64;
        match per_line {
            Some(cap) if n > cap => {
                lines += (n + cap - 1) / cap;
                longest = longest.max(cap);
            }
            _ => {
                lines += 1;
                longest = longest.max(n);
            }
        }
    }
    (longest * size * 6 / 10, lines * size * 12 / 10)
}
