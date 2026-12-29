//! BUI1: the display-list wire format behind `binaric.ui.present/1` (UI_BEDROCK_v0.21.md).
//!
//! A frame is the magic `b"BUI1"` followed by little-endian commands. [`decode`] is pure and
//! fail-closed: a frame with any truncated or invalid command yields an error and no commands,
//! so a renderer that only draws from a decoded `Vec<Cmd>` never draws a partial frame.
//! [`BuiWriter`] builds frames for Rust tests and host tooling; it does not validate.

/// Frame magic.
pub const MAGIC: [u8; 4] = *b"BUI1";
/// Largest frame in bytes, magic included.
pub const MAX_FRAME_BYTES: usize = 256 * 1024;
/// Most commands in one frame.
pub const MAX_COMMANDS: usize = 4096;
/// Deepest clip stack.
pub const MAX_CLIP_DEPTH: usize = 16;
/// Largest `DrawText` / `ui_measure_text` font size (the smallest is 1).
pub const MAX_FONT_SIZE_PX: u16 = 512;
/// Largest `DrawTextFx` / `ui_measure_text_fx` font size in 1/64 px (`512.0 px`).
pub const MAX_FONT_SIZE_FX: u16 = MAX_FONT_SIZE_PX * 64;

pub const OP_CLEAR: u8 = 0x01;
pub const OP_FILL_RECT: u8 = 0x02;
pub const OP_STROKE_RECT: u8 = 0x03;
pub const OP_LINE: u8 = 0x04;
pub const OP_DRAW_TEXT: u8 = 0x05;
pub const OP_CLIP_PUSH: u8 = 0x06;
pub const OP_CLIP_POP: u8 = 0x07;
pub const OP_BLIT_RGBA: u8 = 0x08;
pub const OP_DRAW_IMAGE: u8 = 0x09;
pub const OP_DRAW_TEXT_FX: u8 = 0x0A;

const EINVAL: i64 = 22;
const EFBIG: i64 = 27;

/// The built-in font ids. Ids from [`crate::ui::FIRST_LOADED_FONT_ID`] up name loaded fonts.
pub const FONT_SANS: u16 = 0;
pub const FONT_MONO: u16 = 1;
pub const FONT_BOLD: u16 = 2;

/// The three fonts every window has. `DrawText` holds a plain id, which may also name a font
/// loaded with `ui_font_load`; use [`Font::id`] to build one for a built-in font.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Font {
    Sans,
    Mono,
    Bold,
}

impl Font {
    pub const fn id(self) -> u16 {
        match self {
            Font::Sans => FONT_SANS,
            Font::Mono => FONT_MONO,
            Font::Bold => FONT_BOLD,
        }
    }

    pub const fn from_id(id: i64) -> Option<Self> {
        match id {
            0 => Some(Font::Sans),
            1 => Some(Font::Mono),
            2 => Some(Font::Bold),
            _ => None,
        }
    }
}

/// One validated display-list command. Colors are `0xRRGGBBAA`; coordinates are logical pixels.
/// Coordinates are any `i32`, so a renderer must clip with saturating arithmetic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cmd {
    Clear {
        rgba: u32,
    },
    /// `w` and `h` are non-negative; `radius` may exceed `min(w, h) / 2` (clamp it).
    FillRect {
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        radius: u16,
        rgba: u32,
    },
    StrokeRect {
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        radius: u16,
        stroke_px: u16,
        rgba: u32,
    },
    Line {
        x0: i32,
        y0: i32,
        x1: i32,
        y1: i32,
        stroke_px: u16,
        rgba: u32,
    },
    /// `(x, y)` is the top-left of the text box; `max_w <= 0` does not wrap. `font_id` is any
    /// `u16`: the window that draws the frame checks that it is live ([`draw_text_font_ids`]).
    DrawText {
        x: i32,
        y: i32,
        max_w: i32,
        font_id: u16,
        size_px: u16,
        rgba: u32,
        text: String,
    },
    /// Intersect the clip with this rect until the matching `ClipPop` (or the end of the frame).
    ClipPush {
        x: i32,
        y: i32,
        w: i32,
        h: i32,
    },
    ClipPop,
    /// `pixels` is exactly `w * h * 4` bytes of row-major, non-premultiplied R, G, B, A.
    BlitRgba {
        x: i32,
        y: i32,
        w: u16,
        h: u16,
        pixels: Vec<u8>,
    },
    /// Draws retained image `image_id` into the logical rect `(x, y, w, h)`.
    /// `w` and `h` are non-negative and `image_id` is non-zero.
    DrawImage {
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        image_id: u32,
    },
    /// Like [`Cmd::DrawText`], with 1/64 logical-pixel position, wrap width, and size.
    /// `size_64` is in `1..=MAX_FONT_SIZE_FX` (`1/64 px` to `512.0 px`).
    DrawTextFx {
        x_64: i32,
        y_64: i32,
        max_w_64: i32,
        font_id: u16,
        size_64: u16,
        rgba: u32,
        text: String,
    },
}

/// Why a frame was rejected. [`BuiError::errno`] is what `ui_present` reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuiError {
    TooLarge { len: usize },
    BadMagic,
    Truncated { offset: usize },
    UnknownOpcode { opcode: u8, offset: usize },
    TooManyCommands,
    NegativeSize { offset: usize },
    BadFontSize { size_px: u16, offset: usize },
    InvalidUtf8 { offset: usize },
    ClipOverflow { offset: usize },
    ClipUnderflow { offset: usize },
    BlitLength { offset: usize },
    BadImage { offset: usize },
}

impl BuiError {
    /// `EFBIG` (27) for an oversize frame, `EINVAL` (22) for everything else.
    pub const fn errno(&self) -> i64 {
        match self {
            BuiError::TooLarge { .. } => EFBIG,
            _ => EINVAL,
        }
    }
}

impl std::fmt::Display for BuiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid BUI1 frame: {self:?}")
    }
}

impl std::error::Error for BuiError {}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
    /// Offset of the opcode of the command being read, for errors.
    cmd: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], BuiError> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&end| end <= self.bytes.len())
            .ok_or(BuiError::Truncated { offset: self.cmd })?;
        let out = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], BuiError> {
        let mut out = [0; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u16(&mut self) -> Result<u16, BuiError> {
        self.array().map(u16::from_le_bytes)
    }

    fn u32(&mut self) -> Result<u32, BuiError> {
        self.array().map(u32::from_le_bytes)
    }

    fn i32(&mut self) -> Result<i32, BuiError> {
        self.array().map(i32::from_le_bytes)
    }

    /// `x, y, w, h` with non-negative `w` and `h`.
    fn rect(&mut self) -> Result<(i32, i32, i32, i32), BuiError> {
        let r = (self.i32()?, self.i32()?, self.i32()?, self.i32()?);
        if r.2 < 0 || r.3 < 0 {
            return Err(BuiError::NegativeSize { offset: self.cmd });
        }
        Ok(r)
    }
}

/// Decodes and validates a whole frame.
pub fn decode(bytes: &[u8]) -> Result<Vec<Cmd>, BuiError> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(BuiError::TooLarge { len: bytes.len() });
    }
    if !bytes.starts_with(&MAGIC) {
        return Err(BuiError::BadMagic);
    }
    let mut r = Reader {
        bytes,
        pos: MAGIC.len(),
        cmd: MAGIC.len(),
    };
    let mut out = Vec::new();
    let mut depth = 0usize;
    while r.pos < bytes.len() {
        if out.len() == MAX_COMMANDS {
            return Err(BuiError::TooManyCommands);
        }
        r.cmd = r.pos;
        let offset = r.cmd;
        let [opcode] = r.array::<1>()?;
        let cmd = match opcode {
            OP_CLEAR => Cmd::Clear { rgba: r.u32()? },
            OP_FILL_RECT => {
                let (x, y, w, h) = r.rect()?;
                Cmd::FillRect {
                    x,
                    y,
                    w,
                    h,
                    radius: r.u16()?,
                    rgba: r.u32()?,
                }
            }
            OP_STROKE_RECT => {
                let (x, y, w, h) = r.rect()?;
                Cmd::StrokeRect {
                    x,
                    y,
                    w,
                    h,
                    radius: r.u16()?,
                    stroke_px: r.u16()?,
                    rgba: r.u32()?,
                }
            }
            OP_LINE => Cmd::Line {
                x0: r.i32()?,
                y0: r.i32()?,
                x1: r.i32()?,
                y1: r.i32()?,
                stroke_px: r.u16()?,
                rgba: r.u32()?,
            },
            OP_DRAW_TEXT => {
                let (x, y, max_w) = (r.i32()?, r.i32()?, r.i32()?);
                let font_id = r.u16()?;
                let size_px = r.u16()?;
                let rgba = r.u32()?;
                let len = usize::from(r.u16()?);
                let raw = r.take(len)?;
                if size_px == 0 || size_px > MAX_FONT_SIZE_PX {
                    return Err(BuiError::BadFontSize { size_px, offset });
                }
                let text = std::str::from_utf8(raw)
                    .map_err(|_| BuiError::InvalidUtf8 { offset })?
                    .to_string();
                Cmd::DrawText {
                    x,
                    y,
                    max_w,
                    font_id,
                    size_px,
                    rgba,
                    text,
                }
            }
            OP_DRAW_TEXT_FX => {
                let (x_64, y_64, max_w_64) = (r.i32()?, r.i32()?, r.i32()?);
                let font_id = r.u16()?;
                let size_64 = r.u16()?;
                let rgba = r.u32()?;
                let len = usize::from(r.u16()?);
                let raw = r.take(len)?;
                if size_64 == 0 || size_64 > MAX_FONT_SIZE_FX {
                    return Err(BuiError::BadFontSize {
                        size_px: size_64,
                        offset,
                    });
                }
                let text = std::str::from_utf8(raw)
                    .map_err(|_| BuiError::InvalidUtf8 { offset })?
                    .to_string();
                Cmd::DrawTextFx {
                    x_64,
                    y_64,
                    max_w_64,
                    font_id,
                    size_64,
                    rgba,
                    text,
                }
            }
            OP_CLIP_PUSH => {
                let (x, y, w, h) = r.rect()?;
                if depth == MAX_CLIP_DEPTH {
                    return Err(BuiError::ClipOverflow { offset });
                }
                depth += 1;
                Cmd::ClipPush { x, y, w, h }
            }
            OP_CLIP_POP => {
                depth = depth
                    .checked_sub(1)
                    .ok_or(BuiError::ClipUnderflow { offset })?;
                Cmd::ClipPop
            }
            OP_DRAW_IMAGE => {
                let (x, y, w, h) = (r.i32()?, r.i32()?, r.i32()?, r.i32()?);
                let image_id = r.u32()?;
                if w < 0 || h < 0 || image_id == 0 {
                    return Err(BuiError::BadImage { offset });
                }
                Cmd::DrawImage {
                    x,
                    y,
                    w,
                    h,
                    image_id,
                }
            }
            OP_BLIT_RGBA => {
                let (x, y) = (r.i32()?, r.i32()?);
                let (w, h) = (r.u16()?, r.u16()?);
                let len = r.u32()?;
                // 65535 * 65535 * 4 fits a u64.
                if u64::from(len) != u64::from(w) * u64::from(h) * 4 {
                    return Err(BuiError::BlitLength { offset });
                }
                let len = usize::try_from(len).map_err(|_| BuiError::BlitLength { offset })?;
                Cmd::BlitRgba {
                    x,
                    y,
                    w,
                    h,
                    pixels: r.take(len)?.to_vec(),
                }
            }
            opcode => return Err(BuiError::UnknownOpcode { opcode, offset }),
        };
        out.push(cmd);
    }
    Ok(out)
}

/// Builds a BUI1 frame. It writes what it is told; [`decode`] is what validates.
#[derive(Debug, Clone)]
pub struct BuiWriter {
    buf: Vec<u8>,
}

impl Default for BuiWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl BuiWriter {
    pub fn new() -> Self {
        Self {
            buf: MAGIC.to_vec(),
        }
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }

    fn op(&mut self, opcode: u8) -> &mut Self {
        self.buf.push(opcode);
        self
    }

    fn u16(&mut self, v: u16) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }

    fn u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }

    fn i32s(&mut self, vs: &[i32]) -> &mut Self {
        for v in vs {
            self.buf.extend_from_slice(&v.to_le_bytes());
        }
        self
    }

    /// Appends any command. A `DrawText` over 65535 bytes is cut to its `u16` length prefix.
    /// Appends `DrawImage`.
    pub fn draw_image(&mut self, x: i32, y: i32, w: i32, h: i32, image_id: u32) -> &mut Self {
        self.push(&Cmd::DrawImage {
            x,
            y,
            w,
            h,
            image_id,
        })
    }

    /// Appends `DrawTextFx` (1/64 logical-pixel coordinates and size).
    #[allow(clippy::too_many_arguments)]
    pub fn draw_text_fx(
        &mut self,
        x_64: i32,
        y_64: i32,
        max_w_64: i32,
        font_id: u16,
        size_64: u16,
        rgba: u32,
        text: &str,
    ) -> &mut Self {
        self.push(&Cmd::DrawTextFx {
            x_64,
            y_64,
            max_w_64,
            font_id,
            size_64,
            rgba,
            text: text.to_string(),
        })
    }

    pub fn push(&mut self, cmd: &Cmd) -> &mut Self {
        match *cmd {
            Cmd::Clear { rgba } => self.op(OP_CLEAR).u32(rgba),
            Cmd::FillRect {
                x,
                y,
                w,
                h,
                radius,
                rgba,
            } => self
                .op(OP_FILL_RECT)
                .i32s(&[x, y, w, h])
                .u16(radius)
                .u32(rgba),
            Cmd::StrokeRect {
                x,
                y,
                w,
                h,
                radius,
                stroke_px,
                rgba,
            } => self
                .op(OP_STROKE_RECT)
                .i32s(&[x, y, w, h])
                .u16(radius)
                .u16(stroke_px)
                .u32(rgba),
            Cmd::Line {
                x0,
                y0,
                x1,
                y1,
                stroke_px,
                rgba,
            } => self
                .op(OP_LINE)
                .i32s(&[x0, y0, x1, y1])
                .u16(stroke_px)
                .u32(rgba),
            Cmd::DrawText {
                x,
                y,
                max_w,
                font_id,
                size_px,
                rgba,
                ref text,
            } => {
                let len = text.len().min(usize::from(u16::MAX));
                self.op(OP_DRAW_TEXT)
                    .i32s(&[x, y, max_w])
                    .u16(font_id)
                    .u16(size_px)
                    .u32(rgba)
                    .u16(len as u16);
                self.buf.extend_from_slice(&text.as_bytes()[..len]);
                self
            }
            Cmd::ClipPush { x, y, w, h } => self.op(OP_CLIP_PUSH).i32s(&[x, y, w, h]),
            Cmd::ClipPop => self.op(OP_CLIP_POP),
            Cmd::BlitRgba {
                x,
                y,
                w,
                h,
                ref pixels,
            } => {
                self.op(OP_BLIT_RGBA)
                    .i32s(&[x, y])
                    .u16(w)
                    .u16(h)
                    .u32(pixels.len() as u32);
                self.buf.extend_from_slice(pixels);
                self
            }
            Cmd::DrawImage {
                x,
                y,
                w,
                h,
                image_id,
            } => {
                self.op(OP_DRAW_IMAGE).i32s(&[x, y, w, h]).u32(image_id);
                self
            }
            Cmd::DrawTextFx {
                x_64,
                y_64,
                max_w_64,
                font_id,
                size_64,
                rgba,
                ref text,
            } => {
                let len = text.len().min(usize::from(u16::MAX));
                self.op(OP_DRAW_TEXT_FX)
                    .i32s(&[x_64, y_64, max_w_64])
                    .u16(font_id)
                    .u16(size_64)
                    .u32(rgba)
                    .u16(len as u16);
                self.buf.extend_from_slice(&text.as_bytes()[..len]);
                self
            }
        }
    }
}

/// Every `DrawImage` id in `cmds`, in order.
pub fn draw_image_ids(cmds: &[Cmd]) -> impl Iterator<Item = u32> + '_ {
    cmds.iter().filter_map(|cmd| match cmd {
        Cmd::DrawImage { image_id, .. } => Some(*image_id),
        _ => None,
    })
}

/// Every `DrawText` / `DrawTextFx` font id in `cmds`, in order.
pub fn draw_text_font_ids(cmds: &[Cmd]) -> impl Iterator<Item = u16> + '_ {
    cmds.iter().filter_map(|cmd| match cmd {
        Cmd::DrawText { font_id, .. } | Cmd::DrawTextFx { font_id, .. } => Some(*font_id),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn every_opcode() -> Vec<Cmd> {
        vec![
            Cmd::Clear { rgba: 0x1122_33ff },
            Cmd::FillRect {
                x: -1,
                y: 2,
                w: 3,
                h: 4,
                radius: 5,
                rgba: 6,
            },
            Cmd::StrokeRect {
                x: i32::MIN,
                y: i32::MAX,
                w: 0,
                h: 0,
                radius: 1,
                stroke_px: 2,
                rgba: 3,
            },
            Cmd::Line {
                x0: 1,
                y0: 2,
                x1: 3,
                y1: 4,
                stroke_px: 5,
                rgba: 6,
            },
            Cmd::DrawText {
                x: 1,
                y: 2,
                max_w: -1,
                font_id: FONT_BOLD,
                size_px: 14,
                rgba: 7,
                text: "h\u{e9}llo".to_string(),
            },
            Cmd::ClipPush {
                x: 0,
                y: 0,
                w: 10,
                h: 10,
            },
            Cmd::ClipPop,
            Cmd::BlitRgba {
                x: 1,
                y: 1,
                w: 2,
                h: 1,
                pixels: vec![1, 2, 3, 4, 5, 6, 7, 8],
            },
            Cmd::DrawImage {
                x: -2,
                y: 3,
                w: 4,
                h: 5,
                image_id: 7,
            },
        ]
    }

    fn frame(cmds: &[Cmd]) -> Vec<u8> {
        let mut w = BuiWriter::new();
        for c in cmds {
            w.push(c);
        }
        w.finish()
    }

    fn errno_of(bytes: &[u8]) -> i64 {
        decode(bytes).unwrap_err().errno()
    }

    #[test]
    fn every_opcode_roundtrips() {
        let cmds = every_opcode();
        assert_eq!(decode(&frame(&cmds)).unwrap(), cmds);
        for c in &cmds {
            // A lone ClipPop underflows; every other command round-trips on its own.
            if *c != Cmd::ClipPop {
                let one = std::slice::from_ref(c);
                assert_eq!(decode(&frame(one)).unwrap(), one);
            }
        }
        assert_eq!(decode(b"BUI1").unwrap(), Vec::new());
    }

    #[test]
    fn byte_layout_is_pinned() {
        let bytes = frame(&[Cmd::FillRect {
            x: 1,
            y: 2,
            w: 3,
            h: 4,
            radius: 5,
            rgba: 0xaabb_ccdd,
        }]);
        assert_eq!(
            bytes,
            [
                b'B', b'U', b'I', b'1', 2, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5, 0,
                0xdd, 0xcc, 0xbb, 0xaa
            ]
        );
    }

    #[test]
    fn every_truncation_point_is_rejected() {
        let cmds = every_opcode();
        let full = frame(&cmds);
        let boundaries: Vec<usize> = (0..=cmds.len()).map(|n| frame(&cmds[..n]).len()).collect();
        for cut in 0..full.len() {
            let got = decode(&full[..cut]);
            match boundaries.iter().position(|&b| b == cut) {
                Some(n) => assert_eq!(got.unwrap(), cmds[..n]),
                None => assert_eq!(got.unwrap_err().errno(), 22, "cut at {cut}"),
            }
        }
    }

    #[test]
    fn invalid_commands_are_rejected() {
        assert_eq!(decode(b""), Err(BuiError::BadMagic));
        assert_eq!(decode(b"BUI2"), Err(BuiError::BadMagic));
        assert!(matches!(
            decode(b"BUI1\x0b"),
            Err(BuiError::UnknownOpcode { opcode: 11, .. })
        ));
        assert!(matches!(
            decode(b"BUI1\x00"),
            Err(BuiError::UnknownOpcode { opcode: 0, .. })
        ));
        // DrawImage layout: opcode, x, y, w, h, image_id.
        let draw = frame(&[Cmd::DrawImage {
            x: 1,
            y: 2,
            w: 3,
            h: 4,
            image_id: 5,
        }]);
        assert_eq!(
            draw,
            [
                b'B', b'U', b'I', b'1', 9, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5, 0, 0,
                0
            ]
        );
        for bad in [
            Cmd::DrawImage {
                x: 0,
                y: 0,
                w: -1,
                h: 1,
                image_id: 1,
            },
            Cmd::DrawImage {
                x: 0,
                y: 0,
                w: 1,
                h: -1,
                image_id: 1,
            },
            Cmd::DrawImage {
                x: 0,
                y: 0,
                w: 1,
                h: 1,
                image_id: 0,
            },
        ] {
            assert!(matches!(
                decode(&frame(std::slice::from_ref(&bad))),
                Err(BuiError::BadImage { .. } | BuiError::NegativeSize { .. })
            ));
            assert_eq!(errno_of(&frame(&[bad])), 22);
        }
        // A good command followed by a bad one yields no commands at all.
        let mut bytes = frame(&[Cmd::Clear { rgba: 0 }]);
        bytes.push(0xff);
        assert_eq!(errno_of(&bytes), 22);

        for (w, h) in [(-1, 1), (1, -1)] {
            for cmd in [
                Cmd::FillRect {
                    x: 0,
                    y: 0,
                    w,
                    h,
                    radius: 0,
                    rgba: 0,
                },
                Cmd::StrokeRect {
                    x: 0,
                    y: 0,
                    w,
                    h,
                    radius: 0,
                    stroke_px: 1,
                    rgba: 0,
                },
                Cmd::ClipPush { x: 0, y: 0, w, h },
            ] {
                assert!(matches!(
                    decode(&frame(&[cmd])),
                    Err(BuiError::NegativeSize { .. })
                ));
            }
        }
    }

    #[test]
    fn text_is_validated() {
        let text = |size_px| Cmd::DrawText {
            x: 0,
            y: 0,
            max_w: 0,
            font_id: FONT_SANS,
            size_px,
            rgba: 0,
            text: "a".to_string(),
        };
        assert!(decode(&frame(&[text(1), text(MAX_FONT_SIZE_PX)])).is_ok());
        for size in [0, MAX_FONT_SIZE_PX + 1] {
            assert!(matches!(
                decode(&frame(&[text(size)])),
                Err(BuiError::BadFontSize { .. })
            ));
        }
        let good = frame(&[text(12)]);
        // magic 4, opcode 1, x y max_w 12, then font_id.
        // Any id decodes; whether it is live is the window's check.
        let mut loaded = good.clone();
        loaded[17..19].copy_from_slice(&u16::MAX.to_le_bytes());
        let cmds = decode(&loaded).unwrap();
        assert_eq!(draw_text_font_ids(&cmds).collect::<Vec<_>>(), [u16::MAX]);
        let mut bad_utf8 = good;
        *bad_utf8.last_mut().unwrap() = 0xff;
        assert!(matches!(
            decode(&bad_utf8),
            Err(BuiError::InvalidUtf8 { .. })
        ));
    }

    #[test]
    fn clip_depth_limits() {
        let push = Cmd::ClipPush {
            x: 0,
            y: 0,
            w: 1,
            h: 1,
        };
        assert!(decode(&frame(&vec![push.clone(); MAX_CLIP_DEPTH])).is_ok());
        assert!(matches!(
            decode(&frame(&vec![push.clone(); MAX_CLIP_DEPTH + 1])),
            Err(BuiError::ClipOverflow { .. })
        ));
        assert!(matches!(
            decode(&frame(&[push, Cmd::ClipPop, Cmd::ClipPop])),
            Err(BuiError::ClipUnderflow { .. })
        ));
    }

    #[test]
    fn blit_length_is_checked() {
        let blit = |w, h, n| Cmd::BlitRgba {
            x: 0,
            y: 0,
            w,
            h,
            pixels: vec![0; n],
        };
        assert!(decode(&frame(&[blit(0, 0, 0)])).is_ok());
        for bad in [blit(1, 1, 3), blit(1, 1, 5), blit(u16::MAX, u16::MAX, 4)] {
            assert!(matches!(
                decode(&frame(&[bad])),
                Err(BuiError::BlitLength { .. })
            ));
        }
        // A `w * h * 4` that wraps u32 to the declared length is still refused.
        let mut wrap = frame(&[blit(0, 0, 0)]);
        let n = wrap.len();
        wrap[n - 8..n - 6].copy_from_slice(&0x8000u16.to_le_bytes());
        wrap[n - 6..n - 4].copy_from_slice(&0x8000u16.to_le_bytes());
        assert!(matches!(decode(&wrap), Err(BuiError::BlitLength { .. })));
    }

    #[test]
    fn frame_limits() {
        let clears = vec![Cmd::Clear { rgba: 0 }; MAX_COMMANDS];
        assert_eq!(decode(&frame(&clears)).unwrap().len(), MAX_COMMANDS);
        let over = vec![Cmd::Clear { rgba: 0 }; MAX_COMMANDS + 1];
        assert_eq!(decode(&frame(&over)), Err(BuiError::TooManyCommands));

        // magic 4 + blit header 17 + pixels.
        let pixels = MAX_FRAME_BYTES - 4 - 17;
        let (w, h) = ((pixels / 4) as u16, 1);
        let mut max = frame(&[Cmd::BlitRgba {
            x: 0,
            y: 0,
            w,
            h,
            pixels: vec![0; usize::from(w) * 4],
        }]);
        assert!(max.len() <= MAX_FRAME_BYTES);
        assert!(decode(&max).is_ok());
        max.resize(MAX_FRAME_BYTES + 1, 0);
        assert_eq!(errno_of(&max), 27);
    }

    #[test]
    fn draw_text_fx_roundtrips_and_validates() {
        let fx = |size_64, text: &str| Cmd::DrawTextFx {
            x_64: -65,
            y_64: 1451,
            max_w_64: 0,
            font_id: 7,
            size_64,
            rgba: 0x1122_33ff,
            text: text.to_string(),
        };
        let encoded = frame(&[fx(1, "a"), fx(1451, "22.67px"), fx(MAX_FONT_SIZE_FX, "z")]);
        let decoded = decode(&encoded).unwrap();
        assert_eq!(
            decoded,
            vec![fx(1, "a"), fx(1451, "22.67px"), fx(MAX_FONT_SIZE_FX, "z")]
        );
        assert_eq!(draw_text_font_ids(&decoded).collect::<Vec<_>>(), [7, 7, 7]);
        for bad in [0, MAX_FONT_SIZE_FX + 1] {
            assert!(matches!(
                decode(&frame(&[fx(bad, "x")])),
                Err(BuiError::BadFontSize { .. })
            ));
        }
        let mut bad_utf8 = frame(&[fx(64, "a")]);
        *bad_utf8.last_mut().unwrap() = 0xff;
        assert!(matches!(
            decode(&bad_utf8),
            Err(BuiError::InvalidUtf8 { .. })
        ));
    }
}
