//! BUI1 frame validation without allocation: the rules of `binaric::bui::decode`, so a VM with
//! no window still tells a malformed frame (`EINVAL`, `EFBIG`) from a missing one (`ENOSYS`).

const MAX_FRAME_BYTES: usize = 256 * 1024;
const MAX_COMMANDS: usize = 4096;
const MAX_CLIP_DEPTH: usize = 16;
const MAX_FONT_SIZE_PX: u16 = 512;
const MAX_FONT_SIZE_FX: u16 = MAX_FONT_SIZE_PX * 64;

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    /// `x, y, w, h` with non-negative `w` and `h`.
    fn rect(&mut self) -> Option<()> {
        self.take(8)?;
        let (w, h) = (self.u32()? as i32, self.u32()? as i32);
        (w >= 0 && h >= 0).then_some(())
    }
}

/// The errno `ui_present` and `ui_image_render` give for `frame`: 0 if it is well formed.
pub fn bui_frame_errno(frame: &[u8]) -> i64 {
    if frame.len() > MAX_FRAME_BYTES {
        27
    } else if well_formed(frame).is_some() {
        0
    } else {
        22
    }
}

fn well_formed(frame: &[u8]) -> Option<()> {
    let mut r = Reader(frame.strip_prefix(b"BUI1")?);
    let (mut commands, mut depth) = (0usize, 0usize);
    while !r.0.is_empty() {
        commands += 1;
        if commands > MAX_COMMANDS {
            return None;
        }
        match r.take(1)?[0] {
            // Clear
            0x01 => {
                r.u32()?;
            }
            // FillRect: radius, rgba
            0x02 => {
                r.rect()?;
                r.take(6)?;
            }
            // StrokeRect: radius, stroke_px, rgba
            0x03 => {
                r.rect()?;
                r.take(8)?;
            }
            // Line
            0x04 => {
                r.take(22)?;
            }
            // DrawText: x, y, max_w, font_id (any), size_px, rgba, len, text
            0x05 => {
                r.take(14)?;
                let size_px = r.u16()?;
                r.u32()?;
                let len = usize::from(r.u16()?);
                let text = r.take(len)?;
                if !(1..=MAX_FONT_SIZE_PX).contains(&size_px) || core::str::from_utf8(text).is_err()
                {
                    return None;
                }
            }
            // ClipPush
            0x06 => {
                r.rect()?;
                depth += 1;
                if depth > MAX_CLIP_DEPTH {
                    return None;
                }
            }
            // ClipPop
            0x07 => depth = depth.checked_sub(1)?,
            // BlitRgba: x, y, w, h, len, pixels
            0x08 => {
                r.take(8)?;
                let (w, h) = (r.u16()?, r.u16()?);
                let len = r.u32()?;
                if u64::from(len) != u64::from(w) * u64::from(h) * 4 {
                    return None;
                }
                r.take(usize::try_from(len).ok()?)?;
            }
            // DrawImage
            0x09 => {
                r.rect()?;
                if r.u32()? == 0 {
                    return None;
                }
            }
            // DrawTextFx: x_64, y_64, max_w_64, font_id (any), size_64, rgba, len, text
            0x0A => {
                r.take(14)?;
                let size_64 = r.u16()?;
                r.u32()?;
                let len = usize::from(r.u16()?);
                let text = r.take(len)?;
                if !(1..=MAX_FONT_SIZE_FX).contains(&size_64) || core::str::from_utf8(text).is_err()
                {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(())
}
