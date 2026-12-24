//! Smoothed text at real pixel sizes, for `draw_text/2`.

use crate::font_mono::{CHARS, DATA, FACES, GLYPHS};

/// How `draw_text/2` paints: `font` is a `ui_measure_text` id (only `1`, mono, exists here),
/// `size_px` 8..=64, RGB565 `fg`, and `bg` as RGB565 or `-1` to blend with the panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FontStyle {
    pub font: i64,
    pub size_px: i64,
    pub fg: i64,
    pub bg: i64,
}

impl FontStyle {
    pub fn is_valid(&self) -> bool {
        self.font == 1
            && (8..=64).contains(&self.size_px)
            && (0..=0xFFFF).contains(&self.fg)
            && (-1..=0xFFFF).contains(&self.bg)
    }
}

/// Where character `k` starts, from the text's left edge. The advance is DejaVu Sans Mono's
/// 0.602 em, rounded per position, so `k` characters take the width a desktop window gives them.
fn pen(k: i64, size_px: i64) -> i64 {
    k.saturating_mul(size_px)
        .saturating_mul(602)
        .saturating_add(500)
        / 1000
}

/// Rasterizes one line of `text`, its top left at `(x, y)`, into spans
/// `paint(x, y, w, alpha)` one pixel high, with `alpha` 1..=15 (15 is all foreground).
///
/// A line is `ceil(1.2 * size_px)` high. With `opaque`, spans of `alpha` 0 fill the rest of
/// each character's cell. Glyphs are stored in fixed sizes: other sizes take the next smaller
/// glyphs in cells of the size asked for. Unknown characters draw as `?`. Every engine and host
/// paints with this, so pixels agree everywhere.
pub fn text_spans(
    text: &str,
    x: i64,
    y: i64,
    size_px: i64,
    opaque: bool,
    mut paint: impl FnMut(i64, i64, i64, u8),
) {
    let first = FACES
        .iter()
        .rev()
        .find(|f| i64::from(f.0) <= size_px)
        .unwrap_or(&FACES[0])
        .1;
    let line_h = (size_px * 12 + 9) / 10;
    let baseline = (size_px * 946 + 500) / 1000;
    let index = |c: char| {
        u16::try_from(u32::from(c))
            .ok()
            .and_then(|c| CHARS.binary_search(&c).ok())
    };
    let unknown = index('?').unwrap_or(0);
    for (k, ch) in text.chars().enumerate() {
        let (left, right) = (pen(k as i64, size_px), pen(k as i64 + 1, size_px));
        let (at, dx, dy, w, h) = GLYPHS[usize::from(first) + index(ch).unwrap_or(unknown)];
        let (gx, gy) = (i64::from(dx), baseline + i64::from(dy));
        let (w, h) = (i64::from(w), i64::from(h));
        let alpha = |col: i64, row: i64| {
            let (c, r) = (col - gx, row - gy);
            if !(0..w).contains(&c) || !(0..h).contains(&r) {
                return 0;
            }
            let i = (r * w + c) as usize;
            let byte = DATA[at as usize + i / 2];
            if i.is_multiple_of(2) {
                byte >> 4
            } else {
                byte & 15
            }
        };
        // Ink may reach a pixel past its cell. An opaque cell stays inside its own, or it would
        // wipe out the edge of the character before it.
        let (c0, c1) = if opaque {
            (0, right - left)
        } else {
            (gx, gx + w)
        };
        for row in 0..line_h {
            let mut col = c0;
            while col < c1 {
                let (start, a) = (col, alpha(col, row));
                while col < c1 && alpha(col, row) == a {
                    col += 1;
                }
                if a > 0 || opaque {
                    paint(
                        x.saturating_add(left + start),
                        y.saturating_add(row),
                        col - start,
                        a,
                    );
                }
            }
        }
    }
}

/// `fg` over `bg` with `alpha` 0..=15, per RGB565 channel, rounded to nearest.
pub fn blend565(bg: u16, fg: u16, alpha: u8) -> u16 {
    let a = u32::from(alpha.min(15));
    let mix = |shift: u32, mask: u32| {
        let (b, f) = (
            (u32::from(bg) >> shift) & mask,
            (u32::from(fg) >> shift) & mask,
        );
        ((b * (15 - a) + f * a + 7) / 15) << shift
    };
    (mix(11, 31) | mix(5, 63) | mix(0, 31)) as u16
}
