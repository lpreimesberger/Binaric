//! Retained window images (v0.21b): probe, decode, downscale, PNG encode, and the bounded store.
//!
//! Decoders are pure Rust. Header probes run before any pixel buffer is allocated, so a
//! decompression bomb is refused at the source limits in `binaric::ui`.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::Arc;

use binaric::bui::{draw_image_ids, Cmd};
use binaric::ui::{
    fit_size, probe_image, source_within_decode_caps, ImageCreate, ImageEncode, ImageLoad,
    ImageStat, EFBIG, EINVAL, ENOBUFS, ENOENT, ENOMEM, MAX_IMAGES, MAX_IMAGE_BYTES,
    MAX_IMAGE_INPUT, MAX_SOURCE_DIM,
};
use tiny_skia::Pixmap;

use crate::render::Renderer;

/// One retained image. The pixmap is premultiplied RGBA8, as tiny-skia stores it.
pub struct Retained {
    pub pixmap: Pixmap,
}

/// Reduced copies of retained images, made as they are first drawn small.
#[derive(Default)]
struct Reduced {
    /// Keyed by image id, width and height.
    copies: BTreeMap<(u32, u32, u32), Arc<Pixmap>>,
    bytes: usize,
}

impl Reduced {
    fn forget(&mut self, id: u32) {
        let bytes = &mut self.bytes;
        self.copies.retain(|key, copy| {
            let keep = key.0 != id;
            if !keep {
                *bytes -= copy.data().len();
            }
            keep
        });
    }
}

/// The pixels `DrawImage` samples from.
pub(crate) enum Source<'a> {
    Full(&'a Pixmap),
    Reduced(Arc<Pixmap>),
}

impl std::ops::Deref for Source<'_> {
    type Target = Pixmap;

    fn deref(&self) -> &Pixmap {
        match self {
            Source::Full(pixmap) => pixmap,
            Source::Reduced(pixmap) => pixmap,
        }
    }
}

/// Live images of one window. Ids start at 1 and are never reused.
#[derive(Default)]
pub struct ImageStore {
    next: u32,
    bytes: usize,
    live: BTreeMap<u32, Retained>,
    /// Shares the `MAX_IMAGE_BYTES` budget with `bytes`, and gives way to it.
    reduced: RefCell<Reduced>,
}

impl ImageStore {
    pub fn contains(&self, id: u32) -> bool {
        self.live.contains_key(&id)
    }

    pub fn get(&self, id: u32) -> Option<&Pixmap> {
        self.live.get(&id).map(|img| &img.pixmap)
    }

    /// Bytes held by live images and their reduced copies.
    pub fn retained_bytes(&self) -> usize {
        self.bytes + self.reduced.borrow().bytes
    }

    /// What to draw image `id` from at `w` x `h` device pixels. Bilinear sampling skips source
    /// pixels below half size, so there the image is first area-averaged by halvings until the
    /// remaining scale is at least one half on both axes.
    pub(crate) fn source(&self, id: u32, w: f32, h: f32) -> Option<Source<'_>> {
        let full = self.get(id)?;
        let halved = |mut side: u32, target: f32| {
            while target > 0.0 && side > 1 && target < side as f32 * 0.5 {
                side = side.div_ceil(2);
            }
            side
        };
        let (rw, rh) = (halved(full.width(), w), halved(full.height(), h));
        if (rw, rh) == (full.width(), full.height()) {
            return Some(Source::Full(full));
        }
        let mut reduced = self.reduced.borrow_mut();
        if let Some(copy) = reduced.copies.get(&(id, rw, rh)) {
            return Some(Source::Reduced(copy.clone()));
        }
        let Some(copy) = area_reduce(full, rw, rh) else {
            return Some(Source::Full(full));
        };
        let copy = Arc::new(copy);
        let need = copy.data().len();
        // A copy that does not fit is used once and dropped.
        if self.bytes + reduced.bytes + need <= MAX_IMAGE_BYTES {
            reduced.bytes += need;
            reduced.copies.insert((id, rw, rh), copy.clone());
        }
        Some(Source::Reduced(copy))
    }

    pub fn stat(&self, data: &[u8]) -> ImageStat {
        match probe_image(data) {
            Ok(info) => (true, info.w, info.h, info.format, info.color_kind, 0),
            Err(err) => (false, 0, 0, 0, 0, err),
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
        let Some(rgba) = decode_rgba(data, sw, sh) else {
            return (0, 0, 0, EINVAL);
        };
        let Some((dw, dh)) = fit_size(sw, sh, max_w, max_h) else {
            return (0, 0, 0, EINVAL);
        };
        let rgba = if (dw, dh) == (sw, sh) {
            rgba
        } else {
            downscale(&rgba, sw, sh, dw, dh)
        };
        self.insert_straight(dw, dh, &rgba)
    }

    pub fn create(&mut self, w: i64, h: i64, rgba: i64) -> ImageCreate {
        let (Ok(w), Ok(h)) = (u32::try_from(w), u32::try_from(h)) else {
            return (0, EINVAL);
        };
        if !(1..=binaric::ui::MAX_STORE_DIM).contains(&w)
            || !(1..=binaric::ui::MAX_STORE_DIM).contains(&h)
        {
            return (0, EINVAL);
        }
        let Some(mut pixmap) = Pixmap::new(w, h) else {
            return (0, ENOMEM);
        };
        let c = rgba as u32;
        let color =
            tiny_skia::Color::from_rgba8((c >> 24) as u8, (c >> 16) as u8, (c >> 8) as u8, c as u8);
        pixmap.fill(color);
        let (id, _, _, err) = self.insert_pixmap(pixmap);
        (id, err)
    }

    pub fn free(&mut self, id: i64) -> (bool, i64) {
        let Some(id) = live_id(id) else {
            return (false, ENOENT);
        };
        match self.live.remove(&id) {
            Some(img) => {
                self.bytes -= img.pixmap.data().len();
                self.reduced.get_mut().forget(id);
                (true, 0)
            }
            None => (false, ENOENT),
        }
    }

    pub fn encode_png(&self, id: i64) -> ImageEncode {
        let Some(pixmap) = live_id(id).and_then(|id| self.get(id)) else {
            return (false, Vec::new(), ENOENT);
        };
        match crate::render::to_png(pixmap) {
            Ok(png) => (true, png, 0),
            Err(_) => (false, Vec::new(), EINVAL),
        }
    }

    /// Draws `cmds` onto image `id` at scale 1. Self-draws are `EINVAL`.
    pub fn render_into(
        &mut self,
        id: i64,
        cmds: &[Cmd],
        renderer: &mut Renderer,
    ) -> Result<(), i64> {
        let id = live_id(id).ok_or(ENOENT)?;
        if !self.live.contains_key(&id) {
            return Err(ENOENT);
        }
        for drawn in draw_image_ids(cmds) {
            if drawn == id {
                return Err(EINVAL);
            }
            if !self.live.contains_key(&drawn) {
                return Err(ENOENT);
            }
        }
        let mut target = self.live.remove(&id).expect("checked");
        let (w, h) = (target.pixmap.width(), target.pixmap.height());
        let drawn = renderer.draw_onto(&mut target.pixmap, cmds, w, h, 1.0, self);
        self.live.insert(id, target);
        // Its pixels changed, so its reduced copies are stale.
        self.reduced.get_mut().forget(id);
        drawn.ok_or(EINVAL)
    }

    /// `ENOENT` if any `DrawImage` names an image that is not live.
    pub fn check_draws(&self, cmds: &[Cmd]) -> Result<(), i64> {
        for id in draw_image_ids(cmds) {
            if !self.live.contains_key(&id) {
                return Err(ENOENT);
            }
        }
        Ok(())
    }

    fn insert_straight(&mut self, w: u32, h: u32, rgba: &[u8]) -> ImageLoad {
        let Some(pixmap) = pixmap_from_straight(w, h, rgba) else {
            return (0, 0, 0, EINVAL);
        };
        self.insert_pixmap(pixmap)
    }

    fn insert_pixmap(&mut self, pixmap: Pixmap) -> ImageLoad {
        let need = pixmap.data().len();
        if self.live.len() >= MAX_IMAGES {
            return (0, 0, 0, ENOMEM);
        }
        if self.bytes.saturating_add(need) > MAX_IMAGE_BYTES {
            return (0, 0, 0, ENOBUFS);
        }
        let reduced = self.reduced.get_mut();
        if self.bytes + reduced.bytes + need > MAX_IMAGE_BYTES {
            *reduced = Reduced::default();
        }
        if self.next == 0 {
            self.next = 1;
        }
        let id = self.next;
        self.next = self.next.saturating_add(1);
        let (w, h) = (pixmap.width(), pixmap.height());
        self.bytes += need;
        self.live.insert(id, Retained { pixmap });
        (i64::from(id), i64::from(w), i64::from(h), 0)
    }
}

fn live_id(id: i64) -> Option<u32> {
    u32::try_from(id).ok().filter(|id| *id != 0)
}

fn pixmap_from_straight(w: u32, h: u32, rgba: &[u8]) -> Option<Pixmap> {
    if rgba.len() != w as usize * h as usize * 4 {
        return None;
    }
    let mut pixmap = Pixmap::new(w, h)?;
    for (dst, src) in pixmap.pixels_mut().iter_mut().zip(rgba.as_chunks::<4>().0) {
        *dst = tiny_skia::ColorU8::from_rgba(src[0], src[1], src[2], src[3]).premultiply();
    }
    Some(pixmap)
}

fn decode_rgba(data: &[u8], w: u32, h: u32) -> Option<Vec<u8>> {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        decode_png(data, w, h)
    } else if data.starts_with(&[0xff, 0xd8]) {
        decode_jpeg(data, w, h)
    } else {
        decode_webp(data, w, h)
    }
}

fn decode_png(data: &[u8], expect_w: u32, expect_h: u32) -> Option<Vec<u8>> {
    let mut decoder = png::Decoder::new(Cursor::new(data));
    decoder.set_transformations(
        png::Transformations::EXPAND | png::Transformations::STRIP_16 | png::Transformations::ALPHA,
    );
    let mut reader = decoder.read_info().ok()?;
    let info = reader.info();
    if info.width != expect_w || info.height != expect_h {
        return None;
    }
    if info.width > MAX_SOURCE_DIM || info.height > MAX_SOURCE_DIM {
        return None;
    }
    let mut buf = vec![0; reader.output_buffer_size()?];
    let frame = reader.next_frame(&mut buf).ok()?;
    let pixels = &buf[..frame.buffer_size()];
    Some(expand_png(frame.color_type, pixels, expect_w, expect_h))
}

fn expand_png(color: png::ColorType, pixels: &[u8], w: u32, h: u32) -> Vec<u8> {
    let n = w as usize * h as usize;
    let mut rgba = vec![0u8; n * 4];
    match color {
        png::ColorType::Rgba => rgba.copy_from_slice(&pixels[..n * 4]),
        png::ColorType::Rgb => {
            for i in 0..n {
                rgba[i * 4..i * 4 + 3].copy_from_slice(&pixels[i * 3..i * 3 + 3]);
                rgba[i * 4 + 3] = 255;
            }
        }
        png::ColorType::Grayscale => {
            for i in 0..n {
                let g = pixels[i];
                rgba[i * 4..i * 4 + 4].copy_from_slice(&[g, g, g, 255]);
            }
        }
        png::ColorType::GrayscaleAlpha => {
            for i in 0..n {
                let g = pixels[i * 2];
                rgba[i * 4..i * 4 + 4].copy_from_slice(&[g, g, g, pixels[i * 2 + 1]]);
            }
        }
        png::ColorType::Indexed => {}
    }
    rgba
}

fn decode_jpeg(data: &[u8], expect_w: u32, expect_h: u32) -> Option<Vec<u8>> {
    let mut decoder = zune_jpeg::JpegDecoder::new(data);
    decoder.decode_headers().ok()?;
    let info = decoder.info()?;
    if u32::from(info.width) != expect_w || u32::from(info.height) != expect_h {
        return None;
    }
    let pixels = decoder.decode().ok()?;
    let n = expect_w as usize * expect_h as usize;
    match pixels.len() {
        len if len == n * 3 => {
            let mut rgba = vec![0u8; n * 4];
            for i in 0..n {
                rgba[i * 4..i * 4 + 3].copy_from_slice(&pixels[i * 3..i * 3 + 3]);
                rgba[i * 4 + 3] = 255;
            }
            Some(rgba)
        }
        len if len == n => {
            let mut rgba = vec![0u8; n * 4];
            for i in 0..n {
                let g = pixels[i];
                rgba[i * 4..i * 4 + 4].copy_from_slice(&[g, g, g, 255]);
            }
            Some(rgba)
        }
        _ => None,
    }
}

fn decode_webp(data: &[u8], expect_w: u32, expect_h: u32) -> Option<Vec<u8>> {
    let mut decoder = image_webp::WebPDecoder::new(Cursor::new(data)).ok()?;
    let (w, h) = decoder.dimensions();
    if w != expect_w || h != expect_h {
        return None;
    }
    let mut buf = vec![0u8; decoder.output_buffer_size()?];
    decoder.read_image(&mut buf).ok()?;
    if decoder.has_alpha() {
        Some(buf)
    } else {
        let n = w as usize * h as usize;
        let mut rgba = vec![0u8; n * 4];
        for i in 0..n {
            rgba[i * 4..i * 4 + 3].copy_from_slice(&buf[i * 3..i * 3 + 3]);
            rgba[i * 4 + 3] = 255;
        }
        Some(rgba)
    }
}

/// Averages the source area under each destination pixel. Channels are premultiplied, so
/// transparent pixels add no color. Exact halving is a 2x2 box.
fn area_reduce(src: &Pixmap, dw: u32, dh: u32) -> Option<Pixmap> {
    let (sw, sh) = (u64::from(src.width()), u64::from(src.height()));
    let mut out = Pixmap::new(dw, dh)?;
    let (dw, dh) = (u64::from(dw), u64::from(dh));
    let data = src.data();
    let area = sw * sh;
    for (i, px) in out.data_mut().as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let (x, y) = (i as u64 % dw, i as u64 / dw);
        let mut sum = [0u64; 4];
        for (sy, wy) in covered(y, sh, dh) {
            for (sx, wx) in covered(x, sw, dw) {
                let at = ((sy * sw + sx) * 4) as usize;
                for (total, &c) in sum.iter_mut().zip(&data[at..at + 4]) {
                    *total += u64::from(c) * wx * wy;
                }
            }
        }
        for (out, total) in px.iter_mut().zip(sum) {
            *out = ((total + area / 2) / area) as u8;
        }
    }
    Some(out)
}

/// The source pixels under destination pixel `d` along one axis, with their overlap in units
/// of `1 / d_len` of a source pixel: destination `d` covers `[d * s_len, (d + 1) * s_len)` and
/// source `i` covers `[i * d_len, (i + 1) * d_len)`.
fn covered(d: u64, s_len: u64, d_len: u64) -> impl Iterator<Item = (u64, u64)> {
    let (lo, hi) = (d * s_len, (d + 1) * s_len);
    (lo / d_len..hi.div_ceil(d_len)).map(move |i| (i, hi.min((i + 1) * d_len) - lo.max(i * d_len)))
}

/// Shrinks straight-alpha RGBA for `ui_image_load`. Below half size on either axis every
/// source pixel counts (area averaging, colors weighted by alpha so transparent pixels add
/// none), so fine detail averages instead of aliasing; at half size and above it is the
/// triangle filter it always was.
fn downscale(src: &[u8], sw: u32, sh: u32, dw: u32, dh: u32) -> Vec<u8> {
    if dw * 2 < sw || dh * 2 < sh {
        area_downscale(src, sw, sh, dw, dh)
    } else {
        triangle_downscale(src, sw, sh, dw, dh)
    }
}

fn area_downscale(src: &[u8], sw: u32, sh: u32, dw: u32, dh: u32) -> Vec<u8> {
    let (sw, sh, dw, dh) = (u64::from(sw), u64::from(sh), u64::from(dw), u64::from(dh));
    let area = sw * sh;
    let mut out = vec![0u8; (dw * dh * 4) as usize];
    for (i, px) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let (x, y) = (i as u64 % dw, i as u64 / dw);
        let (mut rgb, mut alpha) = ([0u64; 3], 0u64);
        for (sy, wy) in covered(y, sh, dh) {
            for (sx, wx) in covered(x, sw, dw) {
                let at = ((sy * sw + sx) * 4) as usize;
                let weight = wx * wy * u64::from(src[at + 3]);
                for (total, &c) in rgb.iter_mut().zip(&src[at..at + 3]) {
                    *total += u64::from(c) * weight;
                }
                alpha += weight;
            }
        }
        for (out, total) in px.iter_mut().zip(rgb) {
            // Fully transparent: the color stays 0.
            *out = (total + alpha / 2).checked_div(alpha).unwrap_or(0) as u8;
        }
        // `alpha` sums alpha * overlap; the overlaps of one destination pixel sum to `area`.
        px[3] = ((alpha + area / 2) / area) as u8;
    }
    out
}

/// Triangle filter, matching a bilinear downscale closely enough for thumbnails.
fn triangle_downscale(src: &[u8], sw: u32, sh: u32, dw: u32, dh: u32) -> Vec<u8> {
    let mut out = vec![0u8; dw as usize * dh as usize * 4];
    for y in 0..dh {
        let fy = (f64::from(y) + 0.5) * f64::from(sh) / f64::from(dh) - 0.5;
        let y0 = fy.floor().max(0.0) as u32;
        let y1 = (y0 + 1).min(sh - 1);
        let wy = (fy - f64::from(y0)).clamp(0.0, 1.0);
        for x in 0..dw {
            let fx = (f64::from(x) + 0.5) * f64::from(sw) / f64::from(dw) - 0.5;
            let x0 = fx.floor().max(0.0) as u32;
            let x1 = (x0 + 1).min(sw - 1);
            let wx = (fx - f64::from(x0)).clamp(0.0, 1.0);
            let sample = |sx: u32, sy: u32, c: usize| src[((sy * sw + sx) * 4) as usize + c] as f64;
            let di = ((y * dw + x) * 4) as usize;
            for c in 0..4 {
                let top = sample(x0, y0, c) * (1.0 - wx) + sample(x1, y0, c) * wx;
                let bot = sample(x0, y1, c) * (1.0 - wx) + sample(x1, y1, c) * wx;
                out[di + c] = (top * (1.0 - wy) + bot * wy).round() as u8;
            }
        }
    }
    out
}
