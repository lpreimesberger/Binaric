//! BUI1 rendering with tiny-skia and cosmic-text.
//!
//! The output is a tiny-skia [`Pixmap`]: RGBA8, **premultiplied**, row-major. Every rendered
//! frame is composited over opaque black and returned fully opaque (alpha 255), so here the
//! premultiplied and straight readings are the same bytes.
//!
//! Commands are in logical pixels and `scale` maps them to device pixels. Text is shaped and
//! laid out in logical pixels, by the same code `measure_text` uses, and only the glyphs are
//! rasterized at the device size, so a measurement matches the drawing at every scale.
//!
//! Where BUI1 leaves a choice open: `StrokeRect` strokes inside its rect; `Line` coordinates
//! name pixel centers for odd stroke widths (a 1 px line is crisp) and caps are butt.

use std::sync::Arc;

use binaric::bui::{Cmd, Font, MAX_FONT_SIZE_PX};
use cosmic_text::{
    fontdb, Attrs, Buffer, Family, FontSystem, Metrics, Shaping, SwashCache, SwashContent, Weight,
    Wrap,
};
pub use tiny_skia::Pixmap;
use tiny_skia::{
    BlendMode, FillRule, FilterQuality, IntSize, Mask, Paint, Path, PathBuilder, PixmapPaint,
    PixmapRef, Rect, Stroke, Transform,
};

/// Largest canvas side in device pixels.
pub const MAX_CANVAS: u32 = 8192;

/// Family names of the embedded fonts, renamed so an installed DejaVu cannot shadow them.
const SANS: &str = "Binaric UI Sans";
const MONO: &str = "Binaric UI Mono";

const BUILTIN_FONTS: [&[u8]; 3] = [
    include_bytes!("../fonts/sans.ttf"),
    include_bytes!("../fonts/sans-bold.ttf"),
    include_bytes!("../fonts/mono.ttf"),
];

/// Rasterized glyphs kept before the cache is dropped, and the largest device size that is
/// cached at all: together they bound the cache's memory.
const MAX_CACHED_GLYPHS: usize = 4096;
const MAX_CACHED_SIZE_PX: f32 = 64.0;

/// Which fonts are loaded. `sans`, `mono` and `bold` are always the embedded faces; system
/// fonts only supply glyphs those lack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FontMode {
    System,
    BuiltinOnly,
}

/// The font database for `mode`. Loading system fonts scans the disk, so clone the result
/// rather than building it twice.
pub fn font_database(mode: FontMode) -> fontdb::Database {
    let mut db = fontdb::Database::new();
    for data in BUILTIN_FONTS {
        db.load_font_source(fontdb::Source::Binary(Arc::new(data)));
    }
    if mode == FontMode::System {
        db.load_system_fonts();
    }
    db.set_sans_serif_family(SANS);
    db.set_monospace_family(MONO);
    db
}

/// A half-open rectangle of device pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Clip {
    x0: i64,
    y0: i64,
    x1: i64,
    y1: i64,
}

impl Clip {
    fn intersect(self, o: Clip) -> Clip {
        Clip {
            x0: self.x0.max(o.x0),
            y0: self.y0.max(o.y0),
            x1: self.x1.min(o.x1),
            y1: self.y1.min(o.y1),
        }
    }

    fn is_empty(self) -> bool {
        self.x0 >= self.x1 || self.y0 >= self.y1
    }

    fn contains(self, x: i64, y: i64) -> bool {
        x >= self.x0 && x < self.x1 && y >= self.y0 && y < self.y1
    }
}

/// One mask reused for every clip rectangle of a frame.
#[derive(Default)]
struct ClipMask {
    mask: Option<Mask>,
    set: Option<Clip>,
}

impl ClipMask {
    /// The mask for `clip`; `None` when `clip` is the whole canvas.
    fn get(&mut self, clip: Clip, width: u32, height: u32) -> Option<&Mask> {
        if clip
            == (Clip {
                x0: 0,
                y0: 0,
                x1: width.into(),
                y1: height.into(),
            })
        {
            return None;
        }
        if self.mask.is_none() {
            self.mask = Mask::new(width, height);
        }
        let mask = self.mask.as_mut()?;
        if self.set != Some(clip) {
            let mut fill = |r: Clip, value: u8| {
                let stride = width as usize;
                for y in r.y0..r.y1 {
                    let row = y as usize * stride;
                    mask.data_mut()[row + r.x0 as usize..row + r.x1 as usize].fill(value);
                }
            };
            if let Some(old) = self.set {
                fill(old, 0);
            }
            fill(clip, 255);
            self.set = Some(clip);
        }
        self.mask.as_ref()
    }
}

/// Owns the fonts and glyph cache.
pub struct Renderer {
    fonts: FontSystem,
    glyphs: SwashCache,
}

impl Renderer {
    pub fn new(mode: FontMode) -> Self {
        Self::with_database(font_database(mode))
    }

    pub fn with_database(db: fontdb::Database) -> Self {
        Renderer {
            fonts: FontSystem::new_with_locale_and_db("en-US".to_string(), db),
            glyphs: SwashCache::new(),
        }
    }

    /// Lays `text` out in logical pixels.
    fn layout(&mut self, font: Font, size_px: u16, max_w: Option<u32>, text: &str) -> Buffer {
        let size = f32::from(size_px.clamp(1, MAX_FONT_SIZE_PX));
        let metrics = Metrics::new(size, (size * 1.2).ceil());
        let attrs = match font {
            Font::Sans => Attrs::new().family(Family::Name(SANS)),
            Font::Mono => Attrs::new().family(Family::Name(MONO)),
            Font::Bold => Attrs::new().family(Family::Name(SANS)).weight(Weight::BOLD),
        };
        let mut buffer = Buffer::new_empty(metrics);
        buffer.set_wrap(Wrap::WordOrGlyph);
        buffer.set_size(max_w.map(|w| w as f32), None);
        buffer.set_text(text, &attrs, Shaping::Advanced, None);
        buffer.shape_until_scroll(&mut self.fonts, false);
        buffer
    }

    /// The `(width, height)` in logical pixels of `text` as `DrawText` would lay it out.
    pub fn measure_text(
        &mut self,
        font: Font,
        size_px: u16,
        max_w_px: Option<u32>,
        text: &str,
    ) -> (i64, i64) {
        let buffer = self.layout(font, size_px, max_w_px, text);
        let (mut width, mut height) = (0f32, 0f32);
        for run in buffer.layout_runs() {
            width = width.max(run.line_w);
            height += run.line_height;
        }
        (width.ceil() as i64, height.ceil() as i64)
    }

    /// Renders a frame of a `width` x `height` logical window at `scale`.
    /// `None` if either device side is zero or above [`MAX_CANVAS`].
    pub fn render(&mut self, cmds: &[Cmd], width: u32, height: u32, scale: f32) -> Option<Pixmap> {
        let device = |v: u32| (v as f32 * scale).round() as u32;
        self.render_device(cmds, device(width), device(height), scale)
    }

    /// As [`Renderer::render`], with retained images available to `DrawImage`.
    pub fn render_with(
        &mut self,
        cmds: &[Cmd],
        width: u32,
        height: u32,
        scale: f32,
        images: &crate::images::ImageStore,
    ) -> Option<Pixmap> {
        let device = |v: u32| (v as f32 * scale).round() as u32;
        self.render_device_with(cmds, device(width), device(height), scale, Some(images))
    }

    /// As [`Renderer::render`], with the canvas size already in device pixels.
    pub fn render_device(
        &mut self,
        cmds: &[Cmd],
        width: u32,
        height: u32,
        scale: f32,
    ) -> Option<Pixmap> {
        self.render_device_with(cmds, width, height, scale, None)
    }

    /// Window render: opaque black underneath, alpha forced to 255.
    pub fn render_device_with(
        &mut self,
        cmds: &[Cmd],
        width: u32,
        height: u32,
        scale: f32,
        images: Option<&crate::images::ImageStore>,
    ) -> Option<Pixmap> {
        if width > MAX_CANVAS || height > MAX_CANVAS || !(scale.is_finite() && scale > 0.0) {
            return None;
        }
        let mut pixmap = Pixmap::new(width, height)?;
        pixmap.fill(tiny_skia::Color::BLACK);
        self.paint(&mut pixmap, cmds, width, height, scale, images)?;
        for px in pixmap.data_mut().as_chunks_mut::<4>().0 {
            px[3] = 255;
        }
        Some(pixmap)
    }

    /// Draws `cmds` onto an existing pixmap. Alpha is left as painted. Scale is 1 for
    /// `ui_image_render`.
    pub fn draw_onto(
        &mut self,
        pixmap: &mut Pixmap,
        cmds: &[Cmd],
        width: u32,
        height: u32,
        scale: f32,
        images: &crate::images::ImageStore,
    ) -> Option<()> {
        self.paint(pixmap, cmds, width, height, scale, Some(images))
    }

    fn paint(
        &mut self,
        pixmap: &mut Pixmap,
        cmds: &[Cmd],
        width: u32,
        height: u32,
        scale: f32,
        images: Option<&crate::images::ImageStore>,
    ) -> Option<()> {
        let full = Clip {
            x0: 0,
            y0: 0,
            x1: width.into(),
            y1: height.into(),
        };
        let mut clips = vec![full];
        let mut mask = ClipMask::default();
        for cmd in cmds {
            let clip = *clips.last().unwrap_or(&full);
            match cmd {
                Cmd::ClipPush { x, y, w, h } => {
                    let edge = |v: i64| (v as f64 * f64::from(scale)).round() as i64;
                    let (x, y, w, h) = (i64::from(*x), i64::from(*y), i64::from(*w), i64::from(*h));
                    clips.push(clip.intersect(Clip {
                        x0: edge(x),
                        y0: edge(y),
                        x1: edge(x + w),
                        y1: edge(y + h),
                    }));
                    continue;
                }
                Cmd::ClipPop => {
                    if clips.len() > 1 {
                        clips.pop();
                    }
                    continue;
                }
                _ if clip.is_empty() => continue,
                _ => {}
            }
            match cmd {
                Cmd::Clear { rgba } => {
                    let mut paint = paint(*rgba);
                    paint.blend_mode = BlendMode::Source;
                    paint.anti_alias = false;
                    if let Some(rect) = Rect::from_ltrb(
                        clip.x0 as f32,
                        clip.y0 as f32,
                        clip.x1 as f32,
                        clip.y1 as f32,
                    ) {
                        pixmap.fill_rect(rect, &paint, Transform::identity(), None);
                    }
                }
                Cmd::FillRect {
                    x,
                    y,
                    w,
                    h,
                    radius,
                    rgba,
                } => {
                    let shape = RectShape::new([*x, *y, *w, *h], *radius, 0, scale, width, height);
                    if let Some(path) = shape.and_then(|s| s.path(0.0)) {
                        pixmap.fill_path(
                            &path,
                            &paint(*rgba),
                            FillRule::Winding,
                            Transform::identity(),
                            mask.get(clip, width, height),
                        );
                    }
                }
                Cmd::StrokeRect {
                    x,
                    y,
                    w,
                    h,
                    radius,
                    stroke_px,
                    rgba,
                } => {
                    let Some(shape) =
                        RectShape::new([*x, *y, *w, *h], *radius, *stroke_px, scale, width, height)
                    else {
                        continue;
                    };
                    let stroke = shape.stroke;
                    if stroke <= 0.0 {
                        continue;
                    }
                    let mask = mask.get(clip, width, height);
                    // A stroke as wide as the rect leaves no hole.
                    if stroke * 2.0 >= (shape.x1 - shape.x0).min(shape.y1 - shape.y0) {
                        if let Some(path) = shape.path(0.0) {
                            pixmap.fill_path(
                                &path,
                                &paint(*rgba),
                                FillRule::Winding,
                                Transform::identity(),
                                mask,
                            );
                        }
                    } else if let Some(path) = shape.path(stroke / 2.0) {
                        let stroke = Stroke {
                            width: stroke,
                            ..Stroke::default()
                        };
                        pixmap.stroke_path(
                            &path,
                            &paint(*rgba),
                            &stroke,
                            Transform::identity(),
                            mask,
                        );
                    }
                }
                Cmd::Line {
                    x0,
                    y0,
                    x1,
                    y1,
                    stroke_px,
                    rgba,
                } => {
                    let stroke_w = (f32::from(*stroke_px) * scale).min(MAX_CANVAS as f32 * 2.0);
                    let center = if stroke_px % 2 == 1 { 0.5 } else { 0.0 };
                    let device = |v: i32| (f64::from(v) + center) * f64::from(scale);
                    let margin = f64::from(stroke_w) + 2.0;
                    let Some((a, b)) = clip_segment(
                        (device(*x0), device(*y0)),
                        (device(*x1), device(*y1)),
                        (-margin, -margin),
                        (f64::from(width) + margin, f64::from(height) + margin),
                    ) else {
                        continue;
                    };
                    if stroke_w <= 0.0 {
                        continue;
                    }
                    let mut pb = PathBuilder::new();
                    pb.move_to(a.0 as f32, a.1 as f32);
                    pb.line_to(b.0 as f32, b.1 as f32);
                    if let Some(path) = pb.finish() {
                        let stroke = Stroke {
                            width: stroke_w,
                            ..Stroke::default()
                        };
                        pixmap.stroke_path(
                            &path,
                            &paint(*rgba),
                            &stroke,
                            Transform::identity(),
                            mask.get(clip, width, height),
                        );
                    }
                }
                Cmd::DrawText {
                    x,
                    y,
                    max_w,
                    font,
                    size_px,
                    rgba,
                    text,
                } => {
                    let max_w = u32::try_from(*max_w).ok().filter(|w| *w > 0);
                    self.draw_text(
                        pixmap,
                        clip,
                        (*x, *y),
                        (*font, *size_px, max_w, text),
                        *rgba,
                        scale,
                    );
                }
                Cmd::BlitRgba { x, y, w, h, pixels } => {
                    let Some(source) = premultiplied(*w, *h, pixels) else {
                        continue;
                    };
                    let Some(source) = PixmapRef::from_bytes(&source, (*w).into(), (*h).into())
                    else {
                        continue;
                    };
                    let paint = PixmapPaint {
                        quality: FilterQuality::Nearest,
                        ..PixmapPaint::default()
                    };
                    let (tx, ty) = (*x as f32 * scale, *y as f32 * scale);
                    let off_canvas = tx >= width as f32
                        || ty >= height as f32
                        || tx + f32::from(*w) * scale <= 0.0
                        || ty + f32::from(*h) * scale <= 0.0;
                    if !off_canvas {
                        pixmap.draw_pixmap(
                            0,
                            0,
                            source,
                            &paint,
                            Transform::from_row(scale, 0.0, 0.0, scale, tx, ty),
                            mask.get(clip, width, height),
                        );
                    }
                }
                Cmd::DrawImage {
                    x,
                    y,
                    w,
                    h,
                    image_id,
                } => {
                    if *w == 0 || *h == 0 {
                        continue;
                    }
                    let Some(source) = images.and_then(|store| store.get(*image_id)) else {
                        continue;
                    };
                    let paint = PixmapPaint {
                        quality: FilterQuality::Bilinear,
                        ..PixmapPaint::default()
                    };
                    let sx = (*w as f32 * scale) / source.width() as f32;
                    let sy = (*h as f32 * scale) / source.height() as f32;
                    let (tx, ty) = (*x as f32 * scale, *y as f32 * scale);
                    pixmap.draw_pixmap(
                        0,
                        0,
                        source.as_ref(),
                        &paint,
                        Transform::from_row(sx, 0.0, 0.0, sy, tx, ty),
                        mask.get(clip, width, height),
                    );
                }
                Cmd::ClipPush { .. } | Cmd::ClipPop => {}
            }
        }
        Some(())
    }

    fn draw_text(
        &mut self,
        pixmap: &mut Pixmap,
        clip: Clip,
        (x, y): (i32, i32),
        (font, size_px, max_w, text): (Font, u16, Option<u32>, &str),
        rgba: u32,
        scale: f32,
    ) {
        let origin = (x as f32 * scale, y as f32 * scale);
        // A box starting past the canvas, or absurdly far before it, shows nothing.
        const FAR: f32 = -1.0e6;
        if origin.0 >= clip.x1 as f32 || origin.1 >= clip.y1 as f32 {
            return;
        }
        if origin.0 < FAR || origin.1 < FAR {
            return;
        }
        let buffer = self.layout(font, size_px, max_w, text);
        let width = i64::from(pixmap.width());
        let color = rgba.to_be_bytes();
        // Glyphs further than this from the clip cannot touch it.
        let device_size = f32::from(size_px) * scale;
        let reach = i64::from((device_size * 8.0) as u32) + 2;
        let near = Clip {
            x0: clip.x0 - reach,
            y0: clip.y0 - reach,
            x1: clip.x1 + reach,
            y1: clip.y1 + reach,
        };
        for run in buffer.layout_runs() {
            let offset = (origin.0, origin.1 + (run.line_y * scale).round());
            if !(near.y0..near.y1).contains(&(offset.1 as i64)) {
                continue;
            }
            for glyph in run.glyphs {
                let at = glyph.physical(offset, scale);
                if !near.contains(at.x.into(), at.y.into()) {
                    continue;
                }
                let large;
                let image = if device_size > MAX_CACHED_SIZE_PX {
                    large = self
                        .glyphs
                        .get_image_uncached(&mut self.fonts, at.cache_key);
                    &large
                } else {
                    if self.glyphs.image_cache.len() >= MAX_CACHED_GLYPHS {
                        self.glyphs.image_cache.clear();
                    }
                    self.glyphs.get_image(&mut self.fonts, at.cache_key)
                };
                let Some(image) = image else { continue };
                let left = i64::from(at.x) + i64::from(image.placement.left);
                let top = i64::from(at.y) - i64::from(image.placement.top);
                let columns = i64::from(image.placement.width);
                let data = pixmap.data_mut();
                for gy in 0..i64::from(image.placement.height) {
                    for gx in 0..columns {
                        let (px, py) = (left + gx, top + gy);
                        if !clip.contains(px, py) {
                            continue;
                        }
                        let i = (gy * columns + gx) as usize;
                        let src = match image.content {
                            SwashContent::Mask => image
                                .data
                                .get(i)
                                .map(|&cover| [color[0], color[1], color[2], mul(cover, color[3])]),
                            // Color glyphs (emoji) keep their own colors.
                            SwashContent::Color => image
                                .data
                                .get(i * 4..i * 4 + 4)
                                .map(|p| [p[0], p[1], p[2], mul(p[3], color[3])]),
                            SwashContent::SubpixelMask => None,
                        };
                        let Some([r, g, b, a]) = src else { continue };
                        let d = ((py * width + px) * 4) as usize;
                        let keep = 255 - a;
                        data[d] = mul(r, a).saturating_add(mul(data[d], keep));
                        data[d + 1] = mul(g, a).saturating_add(mul(data[d + 1], keep));
                        data[d + 2] = mul(b, a).saturating_add(mul(data[d + 2], keep));
                        data[d + 3] = a.saturating_add(mul(data[d + 3], keep));
                    }
                }
            }
        }
    }
}

/// `a * b / 255`, rounded.
fn mul(a: u8, b: u8) -> u8 {
    ((u32::from(a) * u32::from(b) + 127) / 255) as u8
}

fn paint(rgba: u32) -> Paint<'static> {
    let [r, g, b, a] = rgba.to_be_bytes();
    let mut paint = Paint::default();
    paint.set_color_rgba8(r, g, b, a);
    paint.anti_alias = true;
    paint
}

/// Premultiplies `BlitRgba` pixels; `None` for an empty image.
fn premultiplied(w: u16, h: u16, pixels: &[u8]) -> Option<Vec<u8>> {
    IntSize::from_wh(w.into(), h.into())?;
    let mut out = pixels.to_vec();
    for px in out.as_chunks_mut::<4>().0 {
        let a = px[3];
        for c in &mut px[..3] {
            *c = mul(*c, a);
        }
    }
    Some(out)
}

/// A rect in device pixels, with edges pulled to just outside the canvas: coordinates are any
/// `i32`, far past what the rasterizer's fixed point holds.
struct RectShape {
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
    radius: f32,
    stroke: f32,
}

impl RectShape {
    fn new(
        [x, y, w, h]: [i32; 4],
        radius: u16,
        stroke_px: u16,
        scale: f32,
        width: u32,
        height: u32,
    ) -> Option<Self> {
        if w <= 0 || h <= 0 {
            return None;
        }
        let s = f64::from(scale);
        let limit = f64::from(MAX_CANVAS);
        let radius = (f64::from(radius).min(f64::from(w.min(h)) / 2.0) * s).min(limit);
        let stroke = (f64::from(stroke_px) * s).min(limit);
        let margin = radius + stroke + 2.0;
        let pull =
            |v: i64, size: u32| (v as f64 * s).clamp(-margin, f64::from(size) + margin) as f32;
        Some(RectShape {
            x0: pull(x.into(), width),
            y0: pull(y.into(), height),
            x1: pull(i64::from(x) + i64::from(w), width),
            y1: pull(i64::from(y) + i64::from(h), height),
            radius: radius as f32,
            stroke: stroke as f32,
        })
    }

    /// The outline moved `inset` pixels inwards; `None` if nothing is left.
    fn path(&self, inset: f32) -> Option<Path> {
        let rect = Rect::from_ltrb(
            self.x0 + inset,
            self.y0 + inset,
            self.x1 - inset,
            self.y1 - inset,
        )?;
        let r = (self.radius - inset)
            .min(rect.width() / 2.0)
            .min(rect.height() / 2.0)
            .max(0.0);
        if r <= 0.0 {
            return Some(PathBuilder::from_rect(rect));
        }
        // Cubic approximation of a quarter circle.
        let k = r * (1.0 - 0.552_284_8);
        let (l, t, rt, b) = (rect.left(), rect.top(), rect.right(), rect.bottom());
        let mut pb = PathBuilder::new();
        pb.move_to(l + r, t);
        pb.line_to(rt - r, t);
        pb.cubic_to(rt - k, t, rt, t + k, rt, t + r);
        pb.line_to(rt, b - r);
        pb.cubic_to(rt, b - k, rt - k, b, rt - r, b);
        pb.line_to(l + r, b);
        pb.cubic_to(l + k, b, l, b - k, l, b - r);
        pb.line_to(l, t + r);
        pb.cubic_to(l, t + k, l + k, t, l + r, t);
        pb.close();
        pb.finish()
    }
}

/// Liang-Barsky: the part of the segment `a`-`b` inside the box `lo`-`hi`.
#[allow(clippy::type_complexity)]
fn clip_segment(
    a: (f64, f64),
    b: (f64, f64),
    lo: (f64, f64),
    hi: (f64, f64),
) -> Option<((f64, f64), (f64, f64))> {
    let (dx, dy) = (b.0 - a.0, b.1 - a.1);
    let (mut t0, mut t1) = (0.0f64, 1.0f64);
    for (p, q) in [
        (-dx, a.0 - lo.0),
        (dx, hi.0 - a.0),
        (-dy, a.1 - lo.1),
        (dy, hi.1 - a.1),
    ] {
        if p == 0.0 {
            if q < 0.0 {
                return None;
            }
        } else if p < 0.0 {
            t0 = t0.max(q / p);
        } else {
            t1 = t1.min(q / p);
        }
    }
    (t0 < t1).then(|| {
        let at = |t: f64| (a.0 + t * dx, a.1 + t * dy);
        (at(t0), at(t1))
    })
}

/// The pixels as softbuffer's `0RGB` words.
pub fn to_softbuffer(pixmap: &Pixmap, out: &mut [u32]) {
    for (word, px) in out.iter_mut().zip(pixmap.data().as_chunks::<4>().0.iter()) {
        *word = u32::from_be_bytes([0, px[0], px[1], px[2]]);
    }
}

/// Encodes the pixmap as an 8-bit RGBA PNG (straight alpha).
pub fn to_png(pixmap: &Pixmap) -> Result<Vec<u8>, String> {
    let mut rgba = Vec::with_capacity(pixmap.data().len());
    for px in pixmap.pixels() {
        let c = px.demultiply();
        rgba.extend_from_slice(&[c.red(), c.green(), c.blue(), c.alpha()]);
    }
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, pixmap.width(), pixmap.height());
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().map_err(|e| e.to_string())?;
    writer.write_image_data(&rgba).map_err(|e| e.to_string())?;
    writer.finish().map_err(|e| e.to_string())?;
    Ok(out)
}
