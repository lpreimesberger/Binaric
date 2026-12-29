//! The window UI host interface (v0.21a, UI_BEDROCK_v0.21.md): events, key codes, the
//! [`UiHost`] backend trait, and the rules every backend shares.
//!
//! The engines validate before they call a host: `ui_present` frames are decoded with
//! [`crate::bui::decode`], `ui_measure_text` font and size are range-checked, font requests go
//! through `font_*_request`, and
//! `ui_poll_event` timeouts are clamped with [`clamp_timeout_ms`]. A backend sees only valid
//! requests.

use crate::bui::{Cmd, MAX_FONT_SIZE_FX, MAX_FONT_SIZE_PX};

/// Most Unicode scalars accepted by `ui_text_advances` (4 bytes each = 256 KiB).
pub const MAX_TEXT_ADVANCES_CHARS: usize = 65_536;

/// Longest wait `ui_poll_event` accepts; longer positive timeouts are cut to this.
pub const MAX_POLL_TIMEOUT_MS: i64 = 60_000;
/// Longest text `ui_measure_text` measures (the BUI1 `DrawText` length limit).
pub const MAX_MEASURE_BYTES: usize = u16::MAX as usize;
/// Longest clipboard plain text, in UTF-8 bytes (`clipboard_get` / `clipboard_set`).
pub const MAX_CLIPBOARD_BYTES: usize = 1_048_576;

/// Host clipboard behind `Cap<Clipboard>`. Separate from [`UiHost`]: reading the clipboard
/// can expose secrets, so it is its own capability.
pub trait ClipboardHost: Send {
    /// Current plain text. `Err` is an errno: `2` when the clipboard is empty or not text,
    /// `5` on a backend failure.
    fn get_text(&mut self) -> Result<String, i64>;
    /// Replace the clipboard plain text. `Err` is an errno.
    fn set_text(&mut self, text: &str) -> Result<(), i64>;
}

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
/// The window entered or left fullscreen, by the app's request, the shell's exit chord or the
/// window system: `a` is `1` when it is now fullscreen, else `0`.
pub const EVENT_FULLSCREEN_CHANGED: i64 = 11;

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
/// Arrow and later codes sit just past the last Unicode scalar, so they never collide with a
/// character.
pub const KEY_ARROW_UP: i64 = 0x11_0000;
pub const KEY_ARROW_DOWN: i64 = 0x11_0001;
pub const KEY_ARROW_LEFT: i64 = 0x11_0002;
pub const KEY_ARROW_RIGHT: i64 = 0x11_0003;
pub const KEY_PAGE_UP: i64 = 0x11_0004;
pub const KEY_PAGE_DOWN: i64 = 0x11_0005;
pub const KEY_HOME: i64 = 0x11_0006;
pub const KEY_END: i64 = 0x11_0007;
pub const KEY_INSERT: i64 = 0x11_0008;
pub const KEY_DELETE: i64 = 0x11_0009;
pub const KEY_F1: i64 = 0x11_000A;
pub const KEY_F2: i64 = 0x11_000B;
pub const KEY_F3: i64 = 0x11_000C;
pub const KEY_F4: i64 = 0x11_000D;
pub const KEY_F5: i64 = 0x11_000E;
pub const KEY_F6: i64 = 0x11_000F;
pub const KEY_F7: i64 = 0x11_0010;
pub const KEY_F8: i64 = 0x11_0011;
pub const KEY_F9: i64 = 0x11_0012;
pub const KEY_F10: i64 = 0x11_0013;
pub const KEY_F11: i64 = 0x11_0014;
pub const KEY_F12: i64 = 0x11_0015;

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
    PageUp,
    PageDown,
    Home,
    End,
    Insert,
    Delete,
    F1,
    F2,
    F3,
    F4,
    F5,
    F6,
    F7,
    F8,
    F9,
    F10,
    F11,
    F12,
}

impl Key {
    /// Every key with a name, that is all but `Char`.
    pub const NAMED: [Key; 26] = [
        Key::Enter,
        Key::Escape,
        Key::Backspace,
        Key::Tab,
        Key::ArrowUp,
        Key::ArrowDown,
        Key::ArrowLeft,
        Key::ArrowRight,
        Key::PageUp,
        Key::PageDown,
        Key::Home,
        Key::End,
        Key::Insert,
        Key::Delete,
        Key::F1,
        Key::F2,
        Key::F3,
        Key::F4,
        Key::F5,
        Key::F6,
        Key::F7,
        Key::F8,
        Key::F9,
        Key::F10,
        Key::F11,
        Key::F12,
    ];

    /// The named key whose [`Key::text`] is `name`.
    pub fn from_name(name: &str) -> Option<Key> {
        Self::NAMED.into_iter().find(|key| key.text() == name)
    }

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
            Key::PageUp => KEY_PAGE_UP,
            Key::PageDown => KEY_PAGE_DOWN,
            Key::Home => KEY_HOME,
            Key::End => KEY_END,
            Key::Insert => KEY_INSERT,
            Key::Delete => KEY_DELETE,
            Key::F1 => KEY_F1,
            Key::F2 => KEY_F2,
            Key::F3 => KEY_F3,
            Key::F4 => KEY_F4,
            Key::F5 => KEY_F5,
            Key::F6 => KEY_F6,
            Key::F7 => KEY_F7,
            Key::F8 => KEY_F8,
            Key::F9 => KEY_F9,
            Key::F10 => KEY_F10,
            Key::F11 => KEY_F11,
            Key::F12 => KEY_F12,
        }
    }

    /// The `text` output: the canonical key name (the variant's own), or the character itself.
    pub fn text(self) -> String {
        match self {
            Key::Char(c) => c.to_string(),
            named => format!("{named:?}"),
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
    /// The window is now fullscreen (`true`) or windowed (`false`).
    FullscreenChanged {
        fullscreen: bool,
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
            UiEvent::FullscreenChanged { fullscreen } => (
                EVENT_FULLSCREEN_CHANGED,
                i64::from(fullscreen),
                0,
                0,
                none(),
            ),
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
    /// `size_px` is in `1..=MAX_FONT_SIZE_PX`. A `font_id` that is not live measures `(0, 0)`.
    fn measure_text(
        &mut self,
        font_id: u16,
        size_px: u16,
        max_w_px: Option<u32>,
        text: &str,
    ) -> (i64, i64);
    /// Draws one whole decoded frame; `Err(errno)` if it was not shown. The backend first checks
    /// that every font and image the frame names is live ([`ENOENT`], nothing drawn).
    fn present(&mut self, frame: Vec<Cmd>) -> Result<(), i64>;
    /// Header probe. Default: no window.
    fn image_stat(&mut self, _data: &[u8]) -> ImageStat {
        stat_fail(ENOSYS)
    }
    fn image_load(&mut self, _data: &[u8], _max_w: i64, _max_h: i64) -> ImageLoad {
        (0, 0, 0, ENOSYS)
    }
    fn image_create(&mut self, _w: i64, _h: i64, _rgba: i64) -> ImageCreate {
        (0, ENOSYS)
    }
    fn image_encode_png(&mut self, _img_id: i64) -> ImageEncode {
        (false, Vec::new(), ENOSYS)
    }
    fn image_free(&mut self, _img_id: i64) -> (bool, i64) {
        (false, ENOSYS)
    }
    /// `frame` is the original bytes; `cmds` is their decoding.
    fn image_render(&mut self, _img_id: i64, _frame: &[u8], _cmds: Vec<Cmd>) -> Result<(), i64> {
        Err(ENOSYS)
    }
    fn image_live(&mut self, _img_id: u32) -> bool {
        false
    }
    /// Retains face `face_index` of a font file and returns its id. The size and the sign of
    /// the index are already checked ([`font_load_request`]). Default: no fonts.
    fn font_load(&mut self, _data: &[u8], _face_index: u32) -> Result<u16, i64> {
        Err(ENOSYS)
    }
    /// Drops a loaded font. `font_id` is not a built-in one ([`font_free_request`]).
    fn font_free(&mut self, _font_id: i64) -> Result<(), i64> {
        Err(ENOSYS)
    }
    /// `size_px` is in `1..=MAX_FONT_SIZE_PX`.
    fn font_metrics(&mut self, _font_id: i64, _size_px: u16) -> Result<FontMetrics, i64> {
        Err(ENOSYS)
    }
    /// `ui_measure_text_fx`: `(width_x1000, height_x1000)` in thousandths of a logical pixel.
    fn measure_text_fx(
        &mut self,
        _font_id: u16,
        _size_64: u16,
        _max_w_px: Option<f32>,
        _text: &str,
    ) -> (i64, i64) {
        (0, 0)
    }
    /// `ui_text_advances`: packed LE `i32` advances in thousandths of a logical pixel, one per
    /// Unicode scalar.
    fn text_advances(&mut self, _font_id: i64, _size_64: u16, _text: &str) -> Result<Vec<u8>, i64> {
        Err(ENOSYS)
    }
    /// `ui_font_line_metrics`: the face's own OpenType line metrics in thousandths of a logical pixel.
    fn font_line_metrics(&mut self, _font_id: i64, _size_64: u16) -> Result<FontLineMetrics, i64> {
        Err(ENOSYS)
    }
    /// Enters or leaves fullscreen. [`EACCES`] to enter it without a grant; leaving always works.
    fn set_fullscreen(&mut self, _enabled: bool) -> Result<(), i64> {
        Err(ENOSYS)
    }
    /// The next event. `timeout_ms` is `-1` (block), `0` (do not block) or
    /// `1..=MAX_POLL_TIMEOUT_MS`. A backend whose window is gone returns
    /// [`UiEvent::CloseRequested`] on every call.
    fn poll_event(&mut self, timeout_ms: i64) -> UiEvent;
    /// A replacement for the host's monotonic clock (`mono_now_ns` on `(cap mono)`), for a
    /// scripted window whose runs must be repeatable. `None` (the default) keeps the real clock.
    fn mono_now_ns(&mut self) -> Option<i64> {
        None
    }
}

/// Hex BLAKE3 of `bytes`, e.g. to identify a presented frame's pixels in a trace.
pub fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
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
/// `(0, 0)`: a font id that is not a `u16`, size outside `1..=MAX_FONT_SIZE_PX`, or text over
/// [`MAX_MEASURE_BYTES`]. Whether the font is live is the host's check.
pub fn measure_request(
    font_id: i64,
    size_px: i64,
    max_w_px: i64,
    text: &str,
) -> Option<(u16, u16, Option<u32>)> {
    let font = u16::try_from(font_id).ok()?;
    let size = font_metrics_request(size_px).ok()?;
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

// ---- v0.21b retained images -------------------------------------------------

pub const EACCES: i64 = 13;
pub const EINVAL: i64 = 22;
pub const EFBIG: i64 = 27;
pub const ENOENT: i64 = 2;
pub const ENOMEM: i64 = 12;
pub const ENOBUFS: i64 = 105;
pub const ENOSYS: i64 = 38;

/// Largest encoded image `ui_image_stat` and `ui_image_load` accept.
pub const MAX_IMAGE_INPUT: usize = 32 * 1024 * 1024;
/// Largest decoded source, before any downscale.
pub const MAX_SOURCE_PIXELS: u64 = 64_000_000;
pub const MAX_SOURCE_DIM: u32 = 16_384;
/// Largest retained image side.
pub const MAX_STORE_DIM: u32 = 4096;
pub const MAX_IMAGES: usize = 128;
pub const MAX_IMAGE_BYTES: usize = 64 * 1024 * 1024;

pub const FORMAT_PNG: i64 = 1;
pub const FORMAT_JPEG: i64 = 2;
pub const FORMAT_WEBP: i64 = 3;

pub const COLOR_GRAY8: i64 = 1;
pub const COLOR_GRAY_ALPHA8: i64 = 2;
pub const COLOR_RGB8: i64 = 3;
pub const COLOR_RGBA8: i64 = 4;
pub const COLOR_INDEXED: i64 = 5;
pub const COLOR_HIGH_BIT: i64 = 6;

/// Header probe. Does not decode pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageInfo {
    pub w: i64,
    pub h: i64,
    pub format: i64,
    pub color_kind: i64,
}

/// `(ok, w, h, format, color_kind, err)`.
pub type ImageStat = (bool, i64, i64, i64, i64, i64);
/// `(img_id, w, h, err)`.
pub type ImageLoad = (i64, i64, i64, i64);
/// `(img_id, err)`.
pub type ImageCreate = (i64, i64);
/// `(ok, png, err)`.
pub type ImageEncode = (bool, Vec<u8>, i64);

pub fn stat_fail(err: i64) -> ImageStat {
    (false, 0, 0, 0, 0, err)
}

/// Probe PNG, JPEG or WebP headers. Oversized input is `EFBIG`; anything else unknown is `EINVAL`.
pub fn probe_image(data: &[u8]) -> Result<ImageInfo, i64> {
    if data.len() > MAX_IMAGE_INPUT {
        return Err(EFBIG);
    }
    probe_png(data)
        .or_else(|| probe_jpeg(data))
        .or_else(|| probe_webp(data))
        .ok_or(EINVAL)
}

fn probe_png(data: &[u8]) -> Option<ImageInfo> {
    if data.len() < 24 || &data[..8] != b"\x89PNG\r\n\x1a\n" || &data[12..16] != b"IHDR" {
        return None;
    }
    let w = u32::from_be_bytes(data[16..20].try_into().ok()?);
    let h = u32::from_be_bytes(data[20..24].try_into().ok()?);
    if w == 0 || h == 0 {
        return None;
    }
    let depth = *data.get(24)?;
    let color = *data.get(25)?;
    let color_kind = if depth > 8 {
        COLOR_HIGH_BIT
    } else {
        match color {
            0 => COLOR_GRAY8,
            2 => COLOR_RGB8,
            3 => COLOR_INDEXED,
            4 => COLOR_GRAY_ALPHA8,
            6 => COLOR_RGBA8,
            _ => return None,
        }
    };
    Some(ImageInfo {
        w: i64::from(w),
        h: i64::from(h),
        format: FORMAT_PNG,
        color_kind,
    })
}

fn probe_jpeg(data: &[u8]) -> Option<ImageInfo> {
    if data.len() < 4 || data[0] != 0xff || data[1] != 0xd8 {
        return None;
    }
    let mut i = 2;
    while i + 3 < data.len() {
        if data[i] != 0xff {
            return None;
        }
        while i < data.len() && data[i] == 0xff {
            i += 1;
        }
        let marker = *data.get(i)?;
        i += 1;
        if marker == 0xd8 || marker == 0xd9 || (0xd0..=0xd7).contains(&marker) {
            continue;
        }
        if i + 2 > data.len() {
            return None;
        }
        let len = usize::from(u16::from_be_bytes([data[i], data[i + 1]]));
        if len < 2 || i + len > data.len() {
            return None;
        }
        // SOF0..SOF3, SOF5..SOF7, SOF9..SOF11, SOF13..SOF15.
        if matches!(marker, 0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf) {
            if len < 8 {
                return None;
            }
            let precision = data[i + 2];
            let h = u16::from_be_bytes([data[i + 3], data[i + 4]]);
            let w = u16::from_be_bytes([data[i + 5], data[i + 6]]);
            let comps = data[i + 7];
            if w == 0 || h == 0 {
                return None;
            }
            let color_kind = if precision > 8 {
                COLOR_HIGH_BIT
            } else if comps == 1 {
                COLOR_GRAY8
            } else {
                COLOR_RGB8
            };
            return Some(ImageInfo {
                w: i64::from(w),
                h: i64::from(h),
                format: FORMAT_JPEG,
                color_kind,
            });
        }
        i += len;
    }
    None
}

fn probe_webp(data: &[u8]) -> Option<ImageInfo> {
    if data.len() < 16 || &data[..4] != b"RIFF" || &data[8..12] != b"WEBP" {
        return None;
    }
    let tag = &data[12..16];
    if tag == b"VP8X" && data.len() >= 30 {
        let w = 1 + u32::from_le_bytes([data[24], data[25], data[26], 0]);
        let h = 1 + u32::from_le_bytes([data[27], data[28], data[29], 0]);
        let alpha = data[20] & 0x10 != 0;
        return Some(ImageInfo {
            w: i64::from(w),
            h: i64::from(h),
            format: FORMAT_WEBP,
            color_kind: if alpha { COLOR_RGBA8 } else { COLOR_RGB8 },
        });
    }
    if tag == b"VP8L" && data.len() >= 25 && data[20] == 0x2f {
        let bits = u32::from_le_bytes(data[21..25].try_into().ok()?);
        let w = (bits & 0x3fff) + 1;
        let h = ((bits >> 14) & 0x3fff) + 1;
        return Some(ImageInfo {
            w: i64::from(w),
            h: i64::from(h),
            format: FORMAT_WEBP,
            color_kind: COLOR_RGBA8,
        });
    }
    if tag == b"VP8 " && data.len() >= 30 && data[23..26] == [0x9d, 0x01, 0x2a] {
        let w = u16::from_le_bytes([data[26], data[27]]) & 0x3fff;
        let h = u16::from_le_bytes([data[28], data[29]]) & 0x3fff;
        if w == 0 || h == 0 {
            return None;
        }
        return Some(ImageInfo {
            w: i64::from(w),
            h: i64::from(h),
            format: FORMAT_WEBP,
            color_kind: COLOR_RGB8,
        });
    }
    None
}

/// Destination size for `ui_image_load`. Never upscales. A non-positive bound is ignored.
/// The result is also fitted inside [`MAX_STORE_DIM`].
pub fn fit_size(sw: u32, sh: u32, max_w: i64, max_h: i64) -> Option<(u32, u32)> {
    if sw == 0 || sh == 0 {
        return None;
    }
    let mut scale = 1.0f64;
    if max_w > 0 {
        scale = scale.min(max_w as f64 / f64::from(sw));
    }
    if max_h > 0 {
        scale = scale.min(max_h as f64 / f64::from(sh));
    }
    scale = scale.min(f64::from(MAX_STORE_DIM) / f64::from(sw));
    scale = scale.min(f64::from(MAX_STORE_DIM) / f64::from(sh));
    if scale > 1.0 {
        scale = 1.0;
    }
    let dw = ((f64::from(sw) * scale).round() as u32).max(1);
    let dh = ((f64::from(sh) * scale).round() as u32).max(1);
    Some((dw.min(MAX_STORE_DIM), dh.min(MAX_STORE_DIM)))
}

pub fn source_within_decode_caps(w: u32, h: u32) -> bool {
    w > 0
        && h > 0
        && w <= MAX_SOURCE_DIM
        && h <= MAX_SOURCE_DIM
        && u64::from(w) * u64::from(h) <= MAX_SOURCE_PIXELS
}

/// One retained image on `RecordingHost`: straight RGBA8.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordingImage {
    pub w: u32,
    pub h: u32,
    pub rgba: Vec<u8>,
}

/// In-memory image table for `RecordingHost`. Decodes only 8-bit non-interlaced PNG.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordingImages {
    next: u32,
    bytes: usize,
    live: std::collections::BTreeMap<u32, RecordingImage>,
    /// Frames accepted by `ui_image_render`, in order: `(img_id, bui1)`.
    pub renders: Vec<(u32, Vec<u8>)>,
}

impl Default for RecordingImages {
    fn default() -> Self {
        Self {
            next: 1,
            bytes: 0,
            live: std::collections::BTreeMap::new(),
            renders: Vec::new(),
        }
    }
}

impl RecordingImages {
    pub fn contains(&self, id: u32) -> bool {
        self.live.contains_key(&id)
    }

    pub fn stat(&self, data: &[u8]) -> ImageStat {
        match probe_image(data) {
            Ok(info) => (true, info.w, info.h, info.format, info.color_kind, 0),
            Err(err) => stat_fail(err),
        }
    }

    pub fn load(&mut self, data: &[u8], max_w: i64, max_h: i64) -> ImageLoad {
        if data.len() > MAX_IMAGE_INPUT {
            return (0, 0, 0, EFBIG);
        }
        let info = match probe_image(data) {
            Ok(info) => info,
            Err(err) => return (0, 0, 0, err),
        };
        let (sw, sh) = (info.w as u32, info.h as u32);
        if !source_within_decode_caps(sw, sh) {
            return (0, 0, 0, EFBIG);
        }
        let Some(rgba) = decode_png_rgba(data) else {
            return (0, 0, 0, EINVAL);
        };
        let Some((dw, dh)) = fit_size(sw, sh, max_w, max_h) else {
            return (0, 0, 0, EINVAL);
        };
        let rgba = if (dw, dh) == (sw, sh) {
            rgba
        } else {
            downscale_rgba(&rgba, sw, sh, dw, dh)
        };
        self.insert(dw, dh, rgba)
    }

    pub fn create(&mut self, w: i64, h: i64, rgba: i64) -> ImageCreate {
        let (Ok(w), Ok(h)) = (u32::try_from(w), u32::try_from(h)) else {
            return (0, EINVAL);
        };
        if w == 0 || h == 0 || w > MAX_STORE_DIM || h > MAX_STORE_DIM {
            return (0, EINVAL);
        }
        let c = (rgba as u32).to_be_bytes();
        let mut pixels = vec![0u8; (w as usize) * (h as usize) * 4];
        for px in pixels.as_chunks_mut::<4>().0 {
            px.copy_from_slice(&c);
        }
        let (id, _, _, err) = self.insert(w, h, pixels);
        (id, err)
    }

    fn insert(&mut self, w: u32, h: u32, rgba: Vec<u8>) -> ImageLoad {
        let need = rgba.len();
        if self.live.len() >= MAX_IMAGES {
            return (0, 0, 0, ENOMEM);
        }
        if self.bytes.saturating_add(need) > MAX_IMAGE_BYTES {
            return (0, 0, 0, ENOBUFS);
        }
        let id = self.next;
        self.next = self.next.saturating_add(1);
        if id == 0 {
            return (0, 0, 0, ENOMEM);
        }
        self.bytes += need;
        self.live.insert(id, RecordingImage { w, h, rgba });
        (i64::from(id), i64::from(w), i64::from(h), 0)
    }

    pub fn free(&mut self, id: i64) -> (bool, i64) {
        let Some(id) = u32::try_from(id).ok().filter(|id| *id != 0) else {
            return (false, ENOENT);
        };
        match self.live.remove(&id) {
            Some(img) => {
                self.bytes -= img.rgba.len();
                (true, 0)
            }
            None => (false, ENOENT),
        }
    }

    pub fn encode_png(&self, id: i64) -> ImageEncode {
        let Some(img) = u32::try_from(id).ok().and_then(|id| self.live.get(&id)) else {
            return (false, Vec::new(), ENOENT);
        };
        (true, encode_png_rgba(img.w, img.h, &img.rgba), 0)
    }

    pub fn render(&mut self, id: i64, frame: &[u8], cmds: &[crate::bui::Cmd]) -> (bool, i64) {
        let Some(id) = u32::try_from(id).ok().filter(|id| *id != 0) else {
            return (false, ENOENT);
        };
        if !self.live.contains_key(&id) {
            return (false, ENOENT);
        }
        if let Err(err) = self.check_draws(cmds, Some(id)) {
            return (false, err);
        }
        self.renders.push((id, frame.to_vec()));
        (true, 0)
    }

    /// `EINVAL` if a draw names `forbid` (the image being rendered into), else `ENOENT`
    /// if any drawn id is not live.
    pub fn check_draws(&self, cmds: &[crate::bui::Cmd], forbid: Option<u32>) -> Result<(), i64> {
        for id in crate::bui::draw_image_ids(cmds) {
            if forbid == Some(id) {
                return Err(EINVAL);
            }
            if !self.live.contains_key(&id) {
                return Err(ENOENT);
            }
        }
        Ok(())
    }
}

fn downscale_rgba(src: &[u8], sw: u32, sh: u32, dw: u32, dh: u32) -> Vec<u8> {
    let mut out = vec![0u8; dw as usize * dh as usize * 4];
    for y in 0..dh {
        let sy = (u64::from(y) * u64::from(sh) / u64::from(dh)) as u32;
        for x in 0..dw {
            let sx = (u64::from(x) * u64::from(sw) / u64::from(dw)) as u32;
            let si = ((sy * sw + sx) * 4) as usize;
            let di = ((y * dw + x) * 4) as usize;
            out[di..di + 4].copy_from_slice(&src[si..si + 4]);
        }
    }
    out
}

/// 8-bit, non-interlaced PNG to straight RGBA. `None` if the bytes are not that.
pub fn decode_png_rgba(data: &[u8]) -> Option<Vec<u8>> {
    let info = probe_png(data)?;
    if info.color_kind == COLOR_HIGH_BIT {
        return None;
    }
    let w = info.w as usize;
    let h = info.h as usize;
    let depth = *data.get(24)?;
    let color = *data.get(25)?;
    if depth != 8 || data.get(28).copied()? != 0 {
        return None;
    }
    let mut idat = Vec::new();
    let mut palette = Vec::new();
    let mut trns = Vec::new();
    let mut i = 8;
    while i + 12 <= data.len() {
        let len = u32::from_be_bytes(data[i..i + 4].try_into().ok()?) as usize;
        let kind = data.get(i + 4..i + 8)?;
        let body = data.get(i + 8..i + 8 + len)?;
        match kind {
            b"PLTE" => palette = body.to_vec(),
            b"tRNS" => trns = body.to_vec(),
            b"IDAT" => idat.extend_from_slice(body),
            b"IEND" => break,
            _ => {}
        }
        i += 12 + len;
    }
    let raw = inflate_zlib(&idat)?;
    let bpp = match color {
        0 => 1,
        2 => 3,
        3 => 1,
        4 => 2,
        6 => 4,
        _ => return None,
    };
    let stride = w * bpp;
    if raw.len() != (stride + 1) * h {
        return None;
    }
    let mut prev = vec![0u8; stride];
    let mut rgba = vec![0u8; w * h * 4];
    for y in 0..h {
        let row = &raw[y * (stride + 1)..];
        let filter = row[0];
        let mut cur = row[1..1 + stride].to_vec();
        unfilter(filter, &mut cur, &prev, bpp)?;
        for x in 0..w {
            let o = (y * w + x) * 4;
            match color {
                0 => {
                    let g = cur[x];
                    rgba[o..o + 4].copy_from_slice(&[g, g, g, 255]);
                }
                2 => rgba[o..o + 3].copy_from_slice(&cur[x * 3..x * 3 + 3]),
                3 => {
                    let idx = cur[x] as usize;
                    let p = palette.get(idx * 3..idx * 3 + 3)?;
                    rgba[o..o + 3].copy_from_slice(p);
                    rgba[o + 3] = trns.get(idx).copied().unwrap_or(255);
                    continue;
                }
                4 => {
                    let g = cur[x * 2];
                    rgba[o..o + 4].copy_from_slice(&[g, g, g, cur[x * 2 + 1]]);
                }
                6 => rgba[o..o + 4].copy_from_slice(&cur[x * 4..x * 4 + 4]),
                _ => return None,
            }
            if color != 4 && color != 6 {
                rgba[o + 3] = 255;
            }
        }
        prev = cur;
    }
    Some(rgba)
}

fn unfilter(filter: u8, cur: &mut [u8], prev: &[u8], bpp: usize) -> Option<()> {
    for i in 0..cur.len() {
        let a = if i >= bpp { cur[i - bpp] } else { 0 };
        let b = prev[i];
        let c = if i >= bpp { prev[i - bpp] } else { 0 };
        cur[i] = match filter {
            0 => cur[i],
            1 => cur[i].wrapping_add(a),
            2 => cur[i].wrapping_add(b),
            3 => cur[i].wrapping_add(((u16::from(a) + u16::from(b)) / 2) as u8),
            4 => cur[i].wrapping_add(paeth(a, b, c)),
            _ => return None,
        };
    }
    Some(())
}

fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let p = i16::from(a) + i16::from(b) - i16::from(c);
    let (pa, pb, pc) = (
        (p - i16::from(a)).unsigned_abs(),
        (p - i16::from(b)).unsigned_abs(),
        (p - i16::from(c)).unsigned_abs(),
    );
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

/// zlib wrapper around stored or fixed/dynamic Huffman. Enough for the PNG crate and for
/// [`encode_png_rgba`].
fn inflate_zlib(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 6 {
        return None;
    }
    let mut bits = BitReader {
        data: &data[2..data.len() - 4],
        bit: 0,
    };
    let mut out = Vec::new();
    loop {
        let last = bits.take(1)?;
        let kind = bits.take(2)?;
        match kind {
            0 => {
                bits.align();
                let len = bits.take(16)? as usize;
                let nlen = bits.take(16)? as usize;
                if len ^ 0xffff != nlen {
                    return None;
                }
                for _ in 0..len {
                    out.push(bits.take(8)? as u8);
                }
            }
            1 | 2 => inflate_huffman(&mut bits, kind == 2, &mut out)?,
            _ => return None,
        }
        if last == 1 {
            break;
        }
        if out.len() > MAX_SOURCE_PIXELS as usize * 4 + MAX_SOURCE_DIM as usize {
            return None;
        }
    }
    Some(out)
}

struct BitReader<'a> {
    data: &'a [u8],
    bit: usize,
}

impl BitReader<'_> {
    fn take(&mut self, n: u32) -> Option<u32> {
        let mut v = 0;
        for i in 0..n {
            let byte = *self.data.get(self.bit / 8)?;
            v |= u32::from((byte >> (self.bit % 8)) & 1) << i;
            self.bit += 1;
        }
        Some(v)
    }
    fn align(&mut self) {
        self.bit = (self.bit + 7) & !7;
    }
}

fn inflate_huffman(bits: &mut BitReader<'_>, dynamic: bool, out: &mut Vec<u8>) -> Option<()> {
    let (lit, dist) = if dynamic {
        dynamic_tables(bits)?
    } else {
        (fixed_lit(), fixed_dist())
    };
    loop {
        let sym = decode_sym(bits, &lit)?;
        match sym {
            0..=255 => out.push(sym as u8),
            256 => return Some(()),
            257..=285 => {
                let (base, extra) = LEN_BASE[(sym - 257) as usize];
                let len = base + bits.take(extra)? as usize;
                let dsym = decode_sym(bits, &dist)? as usize;
                let (dbase, dextra) = *DIST_BASE.get(dsym)?;
                let dist = dbase + bits.take(dextra)? as usize;
                if dist == 0 || dist > out.len() {
                    return None;
                }
                for _ in 0..len {
                    let b = out[out.len() - dist];
                    out.push(b);
                }
            }
            _ => return None,
        }
    }
}

fn decode_sym(bits: &mut BitReader<'_>, table: &[(u16, u8)]) -> Option<u16> {
    let mut code = 0u16;
    for len in 1..=15 {
        code = (code << 1) | bits.take(1)? as u16;
        if let Some(sym) = canonical_lookup(table, code, len) {
            return Some(sym);
        }
    }
    None
}

fn canonical_lookup(table: &[(u16, u8)], code: u16, len: u8) -> Option<u16> {
    let mut ordered: Vec<(u8, u16)> = table
        .iter()
        .filter(|(_, l)| *l != 0)
        .map(|&(s, l)| (l, s))
        .collect();
    ordered.sort_unstable();
    let mut next = 0u16;
    let mut prev_len = 0u8;
    for (l, sym) in ordered {
        next <<= l - prev_len;
        if l == len && next == code {
            return Some(sym);
        }
        next += 1;
        prev_len = l;
    }
    None
}

fn fixed_lit() -> Vec<(u16, u8)> {
    let mut t = Vec::new();
    for s in 0..144 {
        t.push((s, 8));
    }
    for s in 144..256 {
        t.push((s, 9));
    }
    for s in 256..280 {
        t.push((s, 7));
    }
    for s in 280..288 {
        t.push((s, 8));
    }
    t
}

fn fixed_dist() -> Vec<(u16, u8)> {
    (0..32).map(|s| (s, 5)).collect()
}

type HuffTable = Vec<(u16, u8)>;

fn dynamic_tables(bits: &mut BitReader<'_>) -> Option<(HuffTable, HuffTable)> {
    let hlit = bits.take(5)? as usize + 257;
    let hdist = bits.take(5)? as usize + 1;
    let hclen = bits.take(4)? as usize + 4;
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let mut clen = [0u8; 19];
    for i in 0..hclen {
        clen[ORDER[i]] = bits.take(3)? as u8;
    }
    let cl = clen
        .iter()
        .enumerate()
        .map(|(s, &l)| (s as u16, l))
        .collect::<Vec<_>>();
    let mut lens = Vec::with_capacity(hlit + hdist);
    while lens.len() < hlit + hdist {
        match decode_sym(bits, &cl)? {
            s @ 0..=15 => lens.push(s as u8),
            16 => {
                let prev = *lens.last()?;
                for _ in 0..bits.take(2)? + 3 {
                    lens.push(prev);
                }
            }
            17 => {
                let n = bits.take(3)? as usize + 3;
                lens.resize(lens.len() + n, 0);
            }
            18 => {
                let n = bits.take(7)? as usize + 11;
                lens.resize(lens.len() + n, 0);
            }
            _ => return None,
        }
    }
    if lens.len() != hlit + hdist {
        return None;
    }
    let lit = lens[..hlit]
        .iter()
        .enumerate()
        .map(|(s, &l)| (s as u16, l))
        .collect();
    let dist = lens[hlit..]
        .iter()
        .enumerate()
        .map(|(s, &l)| (s as u16, l))
        .collect();
    Some((lit, dist))
}

const LEN_BASE: [(usize, u32); 29] = [
    (3, 0),
    (4, 0),
    (5, 0),
    (6, 0),
    (7, 0),
    (8, 0),
    (9, 0),
    (10, 0),
    (11, 1),
    (13, 1),
    (15, 1),
    (17, 1),
    (19, 2),
    (23, 2),
    (27, 2),
    (31, 2),
    (35, 3),
    (43, 3),
    (51, 3),
    (59, 3),
    (67, 4),
    (83, 4),
    (99, 4),
    (115, 4),
    (131, 5),
    (163, 5),
    (195, 5),
    (227, 5),
    (258, 0),
];

const DIST_BASE: [(usize, u32); 30] = [
    (1, 0),
    (2, 0),
    (3, 0),
    (4, 0),
    (5, 1),
    (7, 1),
    (9, 2),
    (13, 2),
    (17, 3),
    (25, 3),
    (33, 4),
    (49, 4),
    (65, 5),
    (97, 5),
    (129, 6),
    (193, 6),
    (257, 7),
    (385, 7),
    (513, 8),
    (769, 8),
    (1025, 9),
    (1537, 9),
    (2049, 10),
    (3073, 10),
    (4097, 11),
    (6145, 11),
    (8193, 12),
    (12289, 12),
    (16385, 13),
    (24577, 13),
];

/// Deterministic RGBA8 PNG using stored deflate blocks.
pub fn encode_png_rgba(w: u32, h: u32, rgba: &[u8]) -> Vec<u8> {
    let mut raw = Vec::with_capacity((w as usize * 4 + 1) * h as usize);
    for y in 0..h as usize {
        raw.push(0);
        let start = y * w as usize * 4;
        raw.extend_from_slice(&rgba[start..start + w as usize * 4]);
    }
    let mut z = vec![0x78, 0x01];
    let mut rest = raw.as_slice();
    while !rest.is_empty() {
        let n = rest.len().min(65535);
        let last = n == rest.len();
        z.push(u8::from(last));
        z.extend_from_slice(&(n as u16).to_le_bytes());
        z.extend_from_slice(&(!(n as u16)).to_le_bytes());
        z.extend_from_slice(&rest[..n]);
        rest = &rest[n..];
    }
    z.extend_from_slice(&adler32(&raw).to_be_bytes());
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    push_chunk(&mut png, b"IHDR", &ihdr);
    push_chunk(&mut png, b"IDAT", &z);
    push_chunk(&mut png, b"IEND", &[]);
    png
}

fn push_chunk(png: &mut Vec<u8>, kind: &[u8; 4], body: &[u8]) {
    png.extend_from_slice(&(body.len() as u32).to_be_bytes());
    png.extend_from_slice(kind);
    png.extend_from_slice(body);
    let mut crc = 0xffff_ffffu32;
    for &b in kind.iter().chain(body) {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                0xedb8_8320 ^ (crc >> 1)
            } else {
                crc >> 1
            };
        }
    }
    png.extend_from_slice(&(!crc).to_be_bytes());
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &x in data {
        a = (a + u32::from(x)) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

// ---- v0.24 loaded fonts -----------------------------------------------------

/// Largest font file `ui_font_load` accepts.
pub const MAX_FONT_INPUT: usize = 8 * 1024 * 1024;
/// Most live loaded fonts in one window.
pub const MAX_FONTS: usize = 64;
/// Most bytes of live loaded font files in one window.
pub const MAX_FONT_BYTES: usize = 32 * 1024 * 1024;
/// The first id `ui_font_load` hands out; lower ids are the built-in fonts.
pub const FIRST_LOADED_FONT_ID: u16 = 3;

/// Vertical text metrics in thousandths of a logical pixel, all positive. `ascent` and
/// `underline_y` are measured down from the `DrawText` `y`; `underline_y` is the top edge of the
/// underline. `ascent + descent == line_height`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FontMetrics {
    pub ascent_x1000: i64,
    pub descent_x1000: i64,
    pub line_height_x1000: i64,
    pub underline_y_x1000: i64,
    pub underline_px_x1000: i64,
}

impl FontMetrics {
    /// The five metric outputs of `ui_font_metrics`, in order.
    pub const fn to_abi(self) -> [i64; 5] {
        [
            self.ascent_x1000,
            self.descent_x1000,
            self.line_height_x1000,
            self.underline_y_x1000,
            self.underline_px_x1000,
        ]
    }
}

/// The `DrawText` line height in logical pixels: `ceil(size_px * 1.2)`.
pub const fn text_line_height(size_px: u16) -> i64 {
    (size_px as i64 * 12 + 9) / 10
}

/// The `DrawTextFx` line height in logical pixels: whole-pixel sizes keep [`text_line_height`];
/// fractional sizes use `size_px * 1.2`.
pub fn text_line_height_fx(size_64: u16) -> f32 {
    if size_64.is_multiple_of(64) {
        text_line_height(size_64 / 64) as f32
    } else {
        f32::from(size_64) / 64.0 * 1.2
    }
}

/// A face's natural OpenType line metrics, scaled to thousandths of a logical pixel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FontLineMetrics {
    pub ascent_x1000: i64,
    pub descent_x1000: i64,
    pub line_gap_x1000: i64,
    pub units_per_em: i64,
}

impl FontLineMetrics {
    /// The four metric outputs of `ui_font_line_metrics`, in order.
    pub const fn to_abi(self) -> [i64; 4] {
        [
            self.ascent_x1000,
            self.descent_x1000,
            self.line_gap_x1000,
            self.units_per_em,
        ]
    }
}

/// Checks a `ui_measure_text_fx` request, or `None` for one that measures `(0, 0)`.
pub fn measure_fx_request(
    font_id: i64,
    size_64: i64,
    max_w_64: i64,
    text: &str,
) -> Option<(u16, u16, Option<f32>)> {
    let font = u16::try_from(font_id).ok()?;
    let size = font_size_fx_request(size_64).ok()?;
    if text.len() > MAX_MEASURE_BYTES {
        return None;
    }
    let max_w = (max_w_64 > 0).then(|| max_w_64.min(i64::from(u32::MAX)) as f32 / 64.0);
    Some((font, size, max_w))
}

/// Checks a 1/64 px font size (`1..=MAX_FONT_SIZE_FX`).
pub fn font_size_fx_request(size_64: i64) -> Result<u16, i64> {
    u16::try_from(size_64)
        .ok()
        .filter(|s| (1..=MAX_FONT_SIZE_FX).contains(s))
        .ok_or(EINVAL)
}

/// Checks a `ui_text_advances` request (`size_64` in range and char count within cap).
pub fn text_advances_request(size_64: i64, text: &str) -> Result<u16, i64> {
    let size = font_size_fx_request(size_64)?;
    if text.chars().count() > MAX_TEXT_ADVANCES_CHARS {
        return Err(EFBIG);
    }
    Ok(size)
}

/// Checks a `ui_font_load` request that needs no window: the face index, or an errno.
pub fn font_load_request(len: usize, face_index: i64) -> Result<u32, i64> {
    if len > MAX_FONT_INPUT {
        return Err(EFBIG);
    }
    u32::try_from(face_index).map_err(|_| EINVAL)
}

/// Checks a `ui_font_free` request that needs no window: built-in fonts cannot be freed.
pub fn font_free_request(font_id: i64) -> Result<i64, i64> {
    if (0..i64::from(FIRST_LOADED_FONT_ID)).contains(&font_id) {
        Err(EINVAL)
    } else {
        Ok(font_id)
    }
}

/// The checked `size_px` of a `ui_font_metrics` request.
pub fn font_metrics_request(size_px: i64) -> Result<u16, i64> {
    u16::try_from(size_px)
        .ok()
        .filter(|s| (1..=MAX_FONT_SIZE_PX).contains(s))
        .ok_or(EINVAL)
}

/// The offset of face `face_index` in a TrueType, OpenType or collection file, or `EINVAL`.
/// Checks the header and that the face's table directory lies inside the file; the tables
/// themselves are not looked at.
pub fn probe_font(data: &[u8], face_index: u32) -> Result<usize, i64> {
    let u32_at = |at: usize| -> Option<u32> {
        let bytes = data.get(at..at.checked_add(4)?)?;
        Some(u32::from_be_bytes(bytes.try_into().ok()?))
    };
    let face = || -> Option<usize> {
        let at = if data.starts_with(b"ttcf") {
            if face_index >= u32_at(8)? {
                return None;
            }
            let entry = usize::try_from(face_index).ok()?.checked_mul(4)?;
            usize::try_from(u32_at(entry.checked_add(12)?)?).ok()?
        } else if face_index == 0 {
            0
        } else {
            return None;
        };
        // TrueType 1.0, OpenType CFF, and Apple's TrueType tag.
        if ![0x0001_0000, 0x4f54_544f, 0x7472_7565].contains(&u32_at(at)?) {
            return None;
        }
        let tables = usize::from(u16::from_be_bytes([*data.get(at + 4)?, *data.get(at + 5)?]));
        let end = at.checked_add(12 + tables * 16)?;
        (tables > 0 && end <= data.len()).then_some(at)
    };
    face().ok_or(EINVAL)
}

/// The live loaded fonts of one window: ids, limits and the byte budget. `T` is whatever the
/// host keeps per font. Ids rise from [`FIRST_LOADED_FONT_ID`] and are never reused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FontTable<T> {
    next: u32,
    bytes: usize,
    live: std::collections::BTreeMap<u16, (usize, T)>,
}

impl<T> Default for FontTable<T> {
    fn default() -> Self {
        Self {
            next: u32::from(FIRST_LOADED_FONT_ID),
            bytes: 0,
            live: std::collections::BTreeMap::new(),
        }
    }
}

impl<T> FontTable<T> {
    /// Whether text may use `font_id`: built in, or loaded and not freed.
    pub fn contains(&self, font_id: u16) -> bool {
        font_id < FIRST_LOADED_FONT_ID || self.live.contains_key(&font_id)
    }

    /// As [`FontTable::contains`] for an id straight from a program.
    pub fn live_id(&self, font_id: i64) -> Option<u16> {
        u16::try_from(font_id).ok().filter(|id| self.contains(*id))
    }

    /// The loaded fonts by id.
    pub fn iter(&self) -> impl Iterator<Item = (u16, &T)> {
        self.live.iter().map(|(id, (_, font))| (*id, font))
    }

    /// Retains a font of `len` bytes: `ENOMEM` past [`MAX_FONTS`] or the last id, `ENOBUFS`
    /// past [`MAX_FONT_BYTES`].
    pub fn insert(&mut self, len: usize, font: T) -> Result<u16, i64> {
        let id = u16::try_from(self.next).map_err(|_| ENOMEM)?;
        if self.live.len() >= MAX_FONTS {
            return Err(ENOMEM);
        }
        if self.bytes.saturating_add(len) > MAX_FONT_BYTES {
            return Err(ENOBUFS);
        }
        self.next += 1;
        self.bytes += len;
        self.live.insert(id, (len, font));
        Ok(id)
    }

    /// Drops a loaded font and its bytes. `EINVAL` for a built-in font, `ENOENT` if not live.
    pub fn remove(&mut self, font_id: i64) -> Result<(), i64> {
        let id = u16::try_from(font_free_request(font_id)?).map_err(|_| ENOENT)?;
        let (len, _) = self.live.remove(&id).ok_or(ENOENT)?;
        self.bytes -= len;
        Ok(())
    }

    /// `ENOENT` if any `DrawText` names a font that is not live.
    pub fn check_draws(&self, cmds: &[Cmd]) -> Result<(), i64> {
        if crate::bui::draw_text_font_ids(cmds).all(|id| self.contains(id)) {
            Ok(())
        } else {
            Err(ENOENT)
        }
    }
}

/// The loaded fonts of `RecordingHost`. Only the file header is checked; every font measures
/// alike.
pub type RecordingFonts = FontTable<()>;

impl RecordingFonts {
    pub fn load(&mut self, data: &[u8], face_index: u32) -> (i64, i64) {
        let got = font_load_request(data.len(), face_index.into())
            .and_then(|index| probe_font(data, index))
            .and_then(|_| self.insert(data.len(), ()));
        match got {
            Ok(id) => (i64::from(id), 0),
            Err(err) => (0, err),
        }
    }

    pub fn free(&mut self, font_id: i64) -> (bool, i64) {
        match self.remove(font_id) {
            Ok(()) => (true, 0),
            Err(err) => (false, err),
        }
    }

    pub fn metrics(&self, font_id: i64, size_px: u16) -> Result<FontMetrics, i64> {
        self.live_id(font_id).ok_or(ENOENT)?;
        Ok(recording_metrics(size_px))
    }

    pub fn line_metrics(&self, font_id: i64, size_64: u16) -> Result<FontLineMetrics, i64> {
        self.live_id(font_id).ok_or(ENOENT)?;
        Ok(recording_line_metrics(size_64))
    }

    pub fn text_advances(&self, font_id: i64, size_64: u16, text: &str) -> Result<Vec<u8>, i64> {
        self.live_id(font_id).ok_or(ENOENT)?;
        Ok(recording_text_advances(size_64, text))
    }
}

/// Deterministic fractional measurement for `RecordingHost` (0.6 em per char, 1.2 em per line).
pub fn recording_measure_fx(size_64: u16, max_w_px: Option<f32>, text: &str) -> (i64, i64) {
    let size = f64::from(size_64) / 64.0;
    let char_w = size * 0.6;
    let line_h = f64::from(text_line_height_fx(size_64));
    let cap = max_w_px.map(|w| ((f64::from(w) / char_w).floor() as usize).max(1));
    let mut lines = 0i64;
    let mut widest = 0usize;
    for line in text.split('\n') {
        let len = line.chars().count();
        match cap {
            Some(c) if len > c => {
                lines += len.div_ceil(c) as i64;
                widest = widest.max(c);
            }
            _ => {
                lines += 1;
                widest = widest.max(len);
            }
        }
    }
    let width_x1000 = (widest as f64 * char_w * 1000.0).round() as i64;
    let height_x1000 = (lines as f64 * line_h * 1000.0).round() as i64;
    (width_x1000, height_x1000)
}

/// Deterministic per-scalar advances for `RecordingHost`, matching [`recording_measure_fx`].
pub fn recording_text_advances(size_64: u16, text: &str) -> Vec<u8> {
    let char_w = (f64::from(size_64) / 64.0) * 0.6;
    let mut out = Vec::with_capacity(text.chars().count() * 4);
    let mut running = 0.0f64;
    let mut prev = 0i64;
    for ch in text.chars() {
        if ch == '\n' || ch == '\r' {
            running = 0.0;
            prev = 0;
            out.extend_from_slice(&0i32.to_le_bytes());
        } else {
            running += char_w;
            let cur = (running * 1000.0).round() as i64;
            out.extend_from_slice(&((cur - prev) as i32).to_le_bytes());
            prev = cur;
        }
    }
    out
}

/// Deterministic natural line metrics for `RecordingHost` (upem=1000, 950/250/0).
pub fn recording_line_metrics(size_64: u16) -> FontLineMetrics {
    let size = f64::from(size_64) / 64.0;
    FontLineMetrics {
        ascent_x1000: (size * 950.0).round() as i64,
        descent_x1000: (size * 250.0).round() as i64,
        line_gap_x1000: 0,
        units_per_em: 1000,
    }
}

/// The deterministic font metrics of `RecordingHost` (every font alike): the baseline is
/// `size_px` below the top, the underline a tenth of `size_px` below it and a twentieth thick,
/// each at least one pixel.
pub fn recording_metrics(size_px: u16) -> FontMetrics {
    let size = i64::from(size_px);
    let line_height = text_line_height(size_px) * 1000;
    FontMetrics {
        ascent_x1000: size * 1000,
        descent_x1000: line_height - size * 1000,
        line_height_x1000: line_height,
        underline_y_x1000: size * 1000 + (size * 100).max(1000),
        underline_px_x1000: (size * 50).max(1000),
    }
}
