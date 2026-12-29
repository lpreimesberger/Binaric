//! BUI1 rendering with tiny-skia and cosmic-text.
//!
//! The output is a tiny-skia [`Pixmap`]: RGBA8, **premultiplied**, row-major. Every rendered
//! frame is composited over opaque black and returned fully opaque (alpha 255), so here the
//! premultiplied and straight readings are the same bytes.
//!
//! Commands are in logical pixels and `scale` maps them to device pixels. Text is shaped and
//! laid out in logical pixels, by the same code `measure_text` uses, and only the glyphs are
//! rasterized at the device size, so a measurement matches the drawing at every scale. Baselines
//! are whole logical pixels, which is what lets `font_metrics` state them exactly.
//!
//! cosmic-text shapes one word at a time, which loses the kerning between a word and the space
//! (or hyphen) beside it. Each line is therefore also shaped as whole runs, and the glyphs at
//! word edges take their advances and offsets from that (see `kern_across_words`).
//!
//! Every loaded font has a font system of its own holding that face and the ordinary fonts, so
//! it can neither replace nor lend glyphs to another font.
//!
//! Where BUI1 leaves a choice open: `StrokeRect` strokes inside its rect; `Line` coordinates
//! name pixel centers for odd stroke widths (a 1 px line is crisp) and caps are butt.

use std::collections::{BTreeMap, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use binaric::bui::{Cmd, FONT_BOLD, FONT_MONO, FONT_SANS, MAX_FONT_SIZE_FX, MAX_FONT_SIZE_PX};
use binaric::ui::{
    text_line_height, text_line_height_fx, FontLineMetrics, FontMetrics, FIRST_LOADED_FONT_ID,
};
use cosmic_text::skrifa::raw::TableProvider;
use cosmic_text::skrifa::FontRef;
use cosmic_text::{
    fontdb, Attrs, AttrsList, Buffer, CacheKey, Command, Fallback, Family, FontSystem, Hinting,
    LayoutLine, LayoutRun, Metrics, PlatformFallback, ShapeGlyph, ShapeLine, ShapeWord, Shaping,
    SwashCache, SwashContent, SwashImage, Weight, Wrap,
};
pub use tiny_skia::Pixmap;
use tiny_skia::{
    BlendMode, FillRule, FilterQuality, IntSize, Mask, Paint, Path, PathBuilder, PixmapPaint,
    PixmapRef, Rect, Stroke, Transform,
};

use crate::fonts::{self, FontSet, LoadedFont};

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

/// Rasterized glyphs and their bytes kept before the caches are dropped, and the largest device
/// size that is cached at all: together they bound the caches' memory.
const MAX_CACHED_GLYPHS: usize = 4096;
const MAX_CACHED_BYTES: usize = 64 << 20;
const MAX_CACHED_SIZE_PX: f32 = 64.0;

/// A glyph reaches at most this many times its device size from its origin.
const MAX_GLYPH_REACH: f32 = 8.0;
/// Largest bitmap a loaded font's glyph may need, in device pixels.
const MAX_GLYPH_AREA: f32 = (64 << 20) as f32;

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

/// Tab stops are this many spaces apart (cosmic-text's `Buffer` default).
const TAB_WIDTH: u16 = 8;

/// One visual line of laid-out text.
struct Line {
    /// The paragraph it belongs to.
    paragraph: usize,
    text: Arc<str>,
    rtl: bool,
    layout: LayoutLine,
    top: f32,
    height: f32,
}

/// Laid-out text, in logical pixels.
struct Layout(Vec<Line>);

impl Layout {
    /// The visual lines, as cosmic-text's `Buffer::layout_runs` would present them.
    fn runs(&self) -> impl Iterator<Item = LayoutRun<'_>> {
        self.0.iter().map(|line| {
            let layout = &line.layout;
            let spare = line.height - (layout.max_ascent + layout.max_descent);
            LayoutRun {
                line_i: line.paragraph,
                text: &line.text,
                rtl: line.rtl,
                glyphs: &layout.glyphs,
                decorations: &layout.decorations,
                line_y: line.top + spare / 2.0 + layout.max_ascent,
                line_top: line.top,
                line_height: line.height,
                line_w: layout.w,
            }
        })
    }
}

/// Restores the kerning cosmic-text loses at word edges.
///
/// cosmic-text splits a line at break opportunities and shapes each word, and each space, on its
/// own, so a pair such as space + "A" is never kerned. Here each run of one direction is shaped
/// again as a whole, and the first and last cluster of every word (spaces included) takes its
/// advance and offset from that shaping, wherever it picked the same glyph. The words stay as
/// they are, so wrapping is unchanged.
///
/// What is still not as in whole-string shaping: substitutions that would cross a word edge
/// are not applied, nothing is kerned across a change of text direction or a tab, and a line
/// broken by wrapping keeps the kerning its two edge glyphs had with their old neighbors.
fn kern_across_words(fonts: &mut FontSystem, line: &str, attrs: &AttrsList, shape: &mut ShapeLine) {
    let is_tab = |glyph: &ShapeGlyph| line.get(glyph.start..glyph.end) == Some("\t");
    // The advance of a space as the font gives it, before tab stops stretched it.
    let mut tab_advances = Vec::new();
    if line.contains('\t') {
        for span in &shape.spans {
            for glyph in span.words.iter().flat_map(|word| &word.glyphs) {
                if is_tab(glyph) {
                    let range = glyph.start..glyph.end;
                    let alone = ShapeWord::new(
                        fonts,
                        line,
                        attrs,
                        range,
                        span.level,
                        true,
                        Shaping::Advanced,
                    );
                    tab_advances.push(alone.glyphs.first().map_or(0.0, |g| g.x_advance));
                }
            }
        }
    }

    for span in &mut shape.spans {
        if span.words.len() < 2 {
            continue;
        }
        let glyphs = || span.words.iter().flat_map(|word| &word.glyphs);
        let (Some(start), Some(end)) = (
            glyphs().map(|g| g.start).min(),
            glyphs().map(|g| g.end).max(),
        ) else {
            continue;
        };
        let whole = ShapeWord::new(
            fonts,
            line,
            attrs,
            start..end,
            span.level,
            false,
            Shaping::Advanced,
        );
        let mut by_cluster: BTreeMap<(usize, u16), VecDeque<&ShapeGlyph>> = BTreeMap::new();
        for glyph in &whole.glyphs {
            let key = (glyph.start, glyph.glyph_id);
            by_cluster.entry(key).or_default().push_back(glyph);
        }
        for word in &mut span.words {
            let first = word.glyphs.iter().map(|g| g.start).min();
            let last = word.glyphs.iter().map(|g| g.end).max();
            for glyph in &mut word.glyphs {
                if Some(glyph.start) != first && Some(glyph.end) != last {
                    continue;
                }
                // A tab is shaped as a space but must not be kerned as one.
                if is_tab(glyph)
                    || line[..glyph.start].ends_with('\t')
                    || line[glyph.end..].starts_with('\t')
                {
                    continue;
                }
                let same = by_cluster
                    .get_mut(&(glyph.start, glyph.glyph_id))
                    .and_then(VecDeque::pop_front)
                    .filter(|same| same.font_id == glyph.font_id);
                if let Some(same) = same {
                    glyph.x_advance = same.x_advance;
                    glyph.y_advance = same.y_advance;
                    glyph.x_offset = same.x_offset;
                    glyph.y_offset = same.y_offset;
                }
            }
        }
    }

    // Text before a tab may have changed width, so place the tab stops again.
    if !tab_advances.is_empty() {
        let mut advances = tab_advances.into_iter();
        let mut x = 0.0f32;
        for span in &mut shape.spans {
            for glyph in span.words.iter_mut().flat_map(|word| &mut word.glyphs) {
                if is_tab(glyph) {
                    let stop = f32::from(TAB_WIDTH) * advances.next().unwrap_or(0.0);
                    if stop > 0.0 {
                        glyph.x_advance = ((x / stop).floor() + 1.0) * stop - x;
                    }
                }
                x += glyph.x_advance;
            }
        }
    }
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

/// A font system and its glyph cache. Glyph cache keys only mean something within one system.
struct Face {
    fonts: FontSystem,
    glyphs: SwashCache,
    /// The loaded face, in the system of a loaded font.
    own: Option<fontdb::ID>,
}

impl Face {
    fn new(db: fontdb::Database, own: Option<fontdb::ID>) -> Self {
        Face {
            fonts: FontSystem::new_with_locale_and_db("en-US".to_string(), db),
            glyphs: SwashCache::new(),
            own,
        }
    }

    /// The system for one loaded font over the ordinary fonts in `db`.
    fn for_loaded(db: &fontdb::Database, font: &LoadedFont) -> Self {
        let mut own_db = fontdb::Database::new();
        for (i, face) in db.faces().enumerate() {
            let mut face = face.clone();
            // cosmic-text tries fallback fonts by family name, then in database order. The
            // embedded sans (first in `db`) takes the first name, ahead of installed fonts.
            if let (0, Some(first)) = (i, PlatformFallback.common_fallback().first()) {
                let language = fontdb::Language::English_UnitedStates;
                face.families.push(((*first).to_string(), language));
            }
            own_db.push_face_info(face);
        }
        own_db.set_sans_serif_family(SANS);
        own_db.set_monospace_family(MONO);
        own_db.push_face_info(font.face_info());
        let own = own_db.faces().last().map(|face| face.id);
        Self::new(own_db, own)
    }

    fn layout_sized(
        &mut self,
        attrs: &Attrs<'_>,
        size_px: f32,
        line_height: f32,
        max_w: Option<f32>,
        text: &str,
    ) -> Layout {
        let metrics = Metrics::new(size_px, line_height);
        let mut buffer = Buffer::new_empty(metrics);
        // The buffer only splits the text into paragraphs; each is shaped and laid out here.
        buffer.set_text(text, attrs, Shaping::Advanced, None);
        let mut lines = Vec::new();
        let mut top = 0.0;
        for (paragraph, source) in buffer.lines.iter().enumerate() {
            let text: Arc<str> = source.text().into();
            let attrs = source.attrs_list();
            let mut shape =
                ShapeLine::new(&mut self.fonts, &text, attrs, Shaping::Advanced, TAB_WIDTH);
            kern_across_words(&mut self.fonts, &text, attrs, &mut shape);
            let visual = shape.layout(
                metrics.font_size,
                max_w,
                Wrap::WordOrGlyph,
                None,
                None,
                Hinting::Disabled,
            );
            for layout in visual {
                let height = layout.line_height_opt.unwrap_or(metrics.line_height);
                lines.push(Line {
                    paragraph,
                    text: text.clone(),
                    rtl: shape.rtl,
                    layout,
                    top,
                    height,
                });
                top += height;
            }
        }
        Layout(lines)
    }

    /// Rasterizes one glyph. For a loaded font's own glyph the outline is measured first, so
    /// that the file cannot ask for a bitmap of any size it likes.
    fn rasterize(&mut self, key: CacheKey, device_size: f32) -> Option<SwashImage> {
        if self.own != Some(key.font_id) {
            return self.glyphs.get_image_uncached(&mut self.fonts, key);
        }
        let drawn = catch_unwind(AssertUnwindSafe(|| {
            let outline = self
                .glyphs
                .get_outline_commands_uncached(&mut self.fonts, key)?;
            if !outline_fits(&outline, device_size) {
                return None;
            }
            self.glyphs.get_image_uncached(&mut self.fonts, key)
        }));
        drawn.unwrap_or_else(|_| {
            self.glyphs = SwashCache::new();
            None
        })
    }
}

/// Whether an outline is within [`MAX_GLYPH_REACH`] and [`MAX_GLYPH_AREA`].
fn outline_fits(outline: &[Command], device_size: f32) -> bool {
    let (mut lo, mut hi) = ((f32::MAX, f32::MAX), (f32::MIN, f32::MIN));
    let reach = device_size * MAX_GLYPH_REACH;
    for command in outline {
        let (points, n) = match *command {
            Command::MoveTo(p) | Command::LineTo(p) => ([p; 3], 1),
            Command::QuadTo(a, b) => ([a, b, b], 2),
            Command::CurveTo(a, b, c) => ([a, b, c], 3),
            Command::Close => continue,
        };
        for p in &points[..n] {
            // Also false for NaN.
            if !(p.x.abs() <= reach && p.y.abs() <= reach) {
                return false;
            }
            lo = (lo.0.min(p.x), lo.1.min(p.y));
            hi = (hi.0.max(p.x), hi.1.max(p.y));
        }
    }
    hi.0 < lo.0 || (hi.0 - lo.0 + 2.0) * (hi.1 - lo.1 + 2.0) <= MAX_GLYPH_AREA
}

/// The baseline of `run` in whole logical pixels below the top of the text box, kept inside the
/// line whatever ascent the font claims. The only baseline drawing and metrics use.
fn baseline(run: &LayoutRun<'_>) -> f64 {
    let within = f64::from(run.line_y - run.line_top).round();
    // `max` first: it turns a NaN into 0.
    f64::from(run.line_top) + within.max(0.0).min(f64::from(run.line_height))
}

/// Owns the fonts and glyph caches.
pub struct Renderer {
    /// The embedded and installed fonts, copied into the system of each loaded font.
    db: fontdb::Database,
    builtin: Face,
    /// The loaded fonts, each with its system once it has been used.
    loaded: BTreeMap<u16, (Arc<LoadedFont>, Option<Face>)>,
    /// Glyphs and bytes put in the caches since they were last dropped.
    cached: (usize, usize),
}

impl Renderer {
    pub fn new(mode: FontMode) -> Self {
        Self::with_database(font_database(mode))
    }

    pub fn with_database(db: fontdb::Database) -> Self {
        Renderer {
            builtin: Face::new(db.clone(), None),
            db,
            loaded: BTreeMap::new(),
            cached: (0, 0),
        }
    }

    /// Makes `set` the loaded fonts. What is kept from the current set keeps its caches.
    pub fn set_fonts(&mut self, set: &FontSet) {
        self.loaded
            .retain(|id, (font, _)| set.get(id).is_some_and(|new| Arc::ptr_eq(new, font)));
        for (id, font) in set.iter() {
            self.loaded
                .entry(*id)
                .or_insert_with(|| (Arc::clone(font), None));
        }
    }

    /// The system that draws `font_id`; the built-in one for an id that is not loaded.
    fn face(&mut self, font_id: u16) -> &mut Face {
        match self.loaded.get_mut(&font_id) {
            Some((font, face)) => face.get_or_insert_with(|| Face::for_loaded(&self.db, font)),
            None => &mut self.builtin,
        }
    }

    /// Lays `text` out in logical pixels, and names the font whose system did it. `None` for a
    /// font that is neither built in nor loaded.
    fn layout(
        &mut self,
        font_id: u16,
        size_px: u16,
        max_w: Option<u32>,
        text: &str,
    ) -> Option<(Layout, u16)> {
        let size_px = size_px.clamp(1, MAX_FONT_SIZE_PX);
        self.layout_sized(
            font_id,
            f32::from(size_px),
            text_line_height(size_px) as f32,
            max_w.map(|w| w as f32),
            text,
        )
    }

    fn layout_sized(
        &mut self,
        font_id: u16,
        size_px: f32,
        line_height: f32,
        max_w: Option<f32>,
        text: &str,
    ) -> Option<(Layout, u16)> {
        let named = |family| Attrs::new().family(Family::Name(family));
        let attrs = match font_id {
            FONT_SANS => named(SANS),
            FONT_MONO => named(MONO),
            FONT_BOLD => named(SANS).weight(Weight::BOLD),
            id => {
                self.loaded.get(&id)?;
                let face = self.face(id);
                let laid_out = catch_unwind(AssertUnwindSafe(|| {
                    face.layout_sized(&named(fonts::FAMILY), size_px, line_height, max_w, text)
                }));
                if let Ok(layout) = laid_out {
                    return Some((layout, id));
                }
                // The shaper gave up on this font and text. Every renderer does the same with
                // the same input, so measuring and drawing still agree.
                if let Some((_, face)) = self.loaded.get_mut(&id) {
                    *face = None;
                }
                named(SANS)
            }
        };
        let layout = self
            .builtin
            .layout_sized(&attrs, size_px, line_height, max_w, text);
        Some((layout, FONT_SANS))
    }

    /// The unrounded `(width_x1000, height_x1000)` in thousandths of a logical pixel at `size_64`
    /// (`1/64 px`); `(0, 0)` for a font that is not live or out-of-range size.
    pub fn measure_text_fx(
        &mut self,
        font_id: u16,
        size_64: u16,
        max_w_px: Option<f32>,
        text: &str,
    ) -> (i64, i64) {
        if !(1..=MAX_FONT_SIZE_FX).contains(&size_64) {
            return (0, 0);
        }
        let size_px = f32::from(size_64) / 64.0;
        let line_h = text_line_height_fx(size_64);
        let Some((layout, _)) = self.layout_sized(font_id, size_px, line_h, max_w_px, text) else {
            return (0, 0);
        };
        let (mut width, mut height) = (0f32, 0f32);
        for run in layout.runs() {
            width = width.max(run.line_w);
            height += run.line_height;
        }
        (
            (f64::from(width) * 1000.0).round() as i64,
            (f64::from(height) * 1000.0).round() as i64,
        )
    }

    /// Packed little-endian `i32` advances in thousandths of a logical pixel, one per Unicode
    /// scalar in `text`, laid out single-line with `kern_across_words`. Error-diffused so the sum
    /// matches [`Renderer::measure_text_fx`] width on a single line.
    pub fn text_advances(&mut self, font_id: u16, size_64: u16, text: &str) -> Option<Vec<u8>> {
        if !(1..=MAX_FONT_SIZE_FX).contains(&size_64) {
            return None;
        }
        let size_px = f32::from(size_64) / 64.0;
        let line_h = text_line_height_fx(size_64);
        let (layout, _) = self.layout_sized(font_id, size_px, line_h, None, text)?;
        let mut char_offsets: Vec<usize> = Vec::with_capacity(text.chars().count());
        for (byte_off, _) in text.char_indices() {
            char_offsets.push(byte_off);
        }
        let mut advances = vec![0.0f64; char_offsets.len()];
        let para_starts = paragraph_byte_starts(text);
        for line in &layout.0 {
            let base = para_starts.get(line.paragraph).copied().unwrap_or(0);
            for glyph in &line.layout.glyphs {
                let byte_pos = base + glyph.start;
                if let Ok(idx) = char_offsets.binary_search(&byte_pos) {
                    advances[idx] += f64::from(glyph.w);
                }
            }
        }
        let mut out = Vec::with_capacity(advances.len() * 4);
        let mut running = 0.0f64;
        let mut prev = 0i64;
        for (idx, adv) in advances.into_iter().enumerate() {
            let byte_pos = char_offsets[idx];
            if text[byte_pos..].starts_with(['\n', '\r']) {
                running = 0.0;
                prev = 0;
                out.extend_from_slice(&0i32.to_le_bytes());
            } else {
                running += adv;
                let cur = (running * 1000.0).round() as i64;
                out.extend_from_slice(&((cur - prev) as i32).to_le_bytes());
                prev = cur;
            }
        }
        Some(out)
    }

    /// Reads the face's own OpenType line metrics scaled to `size_64` (`1/64 px`) in thousandths
    /// of a logical pixel, following OpenType precedence: `OS/2` typo when `USE_TYPO_METRICS` is
    /// set, else non-zero `hhea`, else non-zero `OS/2` typo, else `OS/2` win (with gap `0`).
    pub fn font_line_metrics(&self, font_id: u16, size_64: u16) -> Option<FontLineMetrics> {
        if !(1..=MAX_FONT_SIZE_FX).contains(&size_64) {
            return None;
        }
        let (bytes, index) = match font_id {
            FONT_SANS => (BUILTIN_FONTS[0], 0),
            FONT_MONO => (BUILTIN_FONTS[2], 0),
            FONT_BOLD => (BUILTIN_FONTS[1], 0),
            id => self.loaded.get(&id)?.0.raw_face(),
        };
        let face = FontRef::from_index(bytes, index).ok()?;
        let upem = i64::from(face.head().ok()?.units_per_em());
        if upem == 0 {
            return None;
        }
        let os2 = face.os2().ok();
        let hhea = face.hhea().ok();
        let (asc, desc, gap) = match (os2.as_ref(), hhea.as_ref()) {
            (Some(o), _) if (o.fs_selection().bits() & 0x0080) != 0 => (
                i32::from(o.s_typo_ascender()),
                -i32::from(o.s_typo_descender()),
                i32::from(o.s_typo_line_gap()),
            ),
            (_, Some(h)) if h.ascender().to_i16() != 0 || h.descender().to_i16() != 0 => (
                i32::from(h.ascender().to_i16()),
                -i32::from(h.descender().to_i16()),
                i32::from(h.line_gap().to_i16()),
            ),
            (Some(o), _) if o.s_typo_ascender() != 0 || o.s_typo_descender() != 0 => (
                i32::from(o.s_typo_ascender()),
                -i32::from(o.s_typo_descender()),
                i32::from(o.s_typo_line_gap()),
            ),
            (Some(o), _) => (
                i32::from(o.us_win_ascent()),
                i32::from(o.us_win_descent()),
                0,
            ),
            (None, Some(h)) => (
                i32::from(h.ascender().to_i16()),
                -i32::from(h.descender().to_i16()),
                i32::from(h.line_gap().to_i16()),
            ),
            (None, None) => return None,
        };
        let size = f64::from(size_64) / 64.0;
        let scale = |units: i32| (f64::from(units) * size / upem as f64 * 1000.0).round() as i64;
        Some(FontLineMetrics {
            ascent_x1000: scale(asc),
            descent_x1000: scale(desc),
            line_gap_x1000: scale(gap),
            units_per_em: upem,
        })
    }

    /// The `(width, height)` in logical pixels of `text` as `DrawText` would lay it out;
    /// `(0, 0)` for a font that is not live.
    pub fn measure_text(
        &mut self,
        font_id: u16,
        size_px: u16,
        max_w_px: Option<u32>,
        text: &str,
    ) -> (i64, i64) {
        let Some((layout, _)) = self.layout(font_id, size_px, max_w_px, text) else {
            return (0, 0);
        };
        let (mut width, mut height) = (0f32, 0f32);
        for run in layout.runs() {
            width = width.max(run.line_w);
            height += run.line_height;
        }
        (width.ceil() as i64, height.ceil() as i64)
    }

    /// The metrics of a line of `font_id`'s own glyphs. `None` for a font that is not live.
    pub fn font_metrics(&mut self, font_id: u16, size_px: u16) -> Option<FontMetrics> {
        let sample = match self.loaded.get(&font_id) {
            Some((font, _)) => font.probe,
            None if font_id < FIRST_LOADED_FONT_ID => 'x',
            None => return None,
        };
        let (layout, used) =
            self.layout(font_id, size_px, None, sample.encode_utf8(&mut [0; 4]))?;
        let run = layout.runs().next()?;
        let milli = |px: f64| (px * 1000.0).round() as i64;
        let ascent = milli(baseline(&run));
        let line_height = milli(run.line_height.into());
        let size = f64::from(size_px);
        // The font's own underline: a distance below the baseline and a thickness.
        let own = run.glyphs.first().and_then(|glyph| {
            let font = self
                .face(used)
                .fonts
                .get_font(glyph.font_id, glyph.font_weight)?;
            let metrics = font.metrics();
            let line = metrics.underline?;
            let px = |units: f32| f64::from(units) * size / f64::from(metrics.units_per_em);
            Some((px(-line.offset), px(line.thickness)))
        });
        let usable = |px: Option<f64>, fallback: f64| {
            px.filter(|px| *px > 0.0 && *px <= size).unwrap_or(fallback)
        };
        let drop = usable(own.map(|o| o.0), (size * 0.1).max(1.0));
        let thickness = usable(own.map(|o| o.1), size * 0.05).max(1.0);
        Some(FontMetrics {
            ascent_x1000: ascent,
            descent_x1000: line_height - ascent,
            line_height_x1000: line_height,
            underline_y_x1000: ascent + milli(drop).max(1),
            underline_px_x1000: milli(thickness),
        })
    }

    /// The bitmap of a glyph laid out by `font_id`'s system. `large` holds one too big to cache.
    fn glyph_image<'a>(
        &'a mut self,
        font_id: u16,
        key: CacheKey,
        device_size: f32,
        large: &'a mut Option<SwashImage>,
    ) -> Option<&'a SwashImage> {
        if device_size > MAX_CACHED_SIZE_PX {
            *large = self.face(font_id).rasterize(key, device_size);
            return large.as_ref();
        }
        if !self.face(font_id).glyphs.image_cache.contains_key(&key) {
            if self.cached.0 >= MAX_CACHED_GLYPHS || self.cached.1 >= MAX_CACHED_BYTES {
                self.cached = (0, 0);
                self.builtin.glyphs.image_cache.clear();
                for (_, face) in self.loaded.values_mut() {
                    if let Some(face) = face {
                        face.glyphs.image_cache.clear();
                    }
                }
            }
            let face = self.face(font_id);
            let image = face.rasterize(key, device_size);
            let bytes = image.as_ref().map_or(0, |image| image.data.len());
            face.glyphs.image_cache.insert(key, image);
            self.cached = (self.cached.0 + 1, self.cached.1 + bytes);
        }
        self.face(font_id).glyphs.image_cache.get(&key)?.as_ref()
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
                    font_id,
                    size_px,
                    rgba,
                    text,
                } => {
                    let max_w = u32::try_from(*max_w).ok().filter(|w| *w > 0);
                    self.draw_text(
                        pixmap,
                        clip,
                        (*x, *y),
                        (*font_id, *size_px, max_w, text),
                        *rgba,
                        scale,
                    );
                }
                Cmd::DrawTextFx {
                    x_64,
                    y_64,
                    max_w_64,
                    font_id,
                    size_64,
                    rgba,
                    text,
                } => {
                    let max_w = (*max_w_64 > 0).then_some(*max_w_64 as f32 / 64.0);
                    self.draw_text_fx(
                        pixmap,
                        clip,
                        (f64::from(*x_64) / 64.0, f64::from(*y_64) / 64.0),
                        (*font_id, *size_64, max_w, text),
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
                    let (device_w, device_h) = (*w as f32 * scale, *h as f32 * scale);
                    let Some(source) =
                        images.and_then(|store| store.source(*image_id, device_w, device_h))
                    else {
                        continue;
                    };
                    let paint = PixmapPaint {
                        quality: FilterQuality::Bilinear,
                        ..PixmapPaint::default()
                    };
                    let sx = device_w / source.width() as f32;
                    let sy = device_h / source.height() as f32;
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

    #[allow(clippy::too_many_arguments)]
    fn draw_text_fx(
        &mut self,
        pixmap: &mut Pixmap,
        clip: Clip,
        (x, y): (f64, f64),
        (font_id, size_64, max_w, text): (u16, u16, Option<f32>, &str),
        rgba: u32,
        scale: f32,
    ) {
        let origin = ((x * f64::from(scale)) as f32, (y * f64::from(scale)) as f32);
        const FAR: f32 = -1.0e6;
        if origin.0 >= clip.x1 as f32 || origin.1 >= clip.y1 as f32 {
            return;
        }
        if origin.0 < FAR || origin.1 < FAR {
            return;
        }
        let size_px = f32::from(size_64) / 64.0;
        let line_h = text_line_height_fx(size_64);
        let Some((layout, used)) = self.layout_sized(font_id, size_px, line_h, max_w, text) else {
            return;
        };
        self.paint_layout(
            pixmap,
            clip,
            origin,
            y,
            size_px * scale,
            &layout,
            used,
            rgba,
            scale,
            false,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_layout(
        &mut self,
        pixmap: &mut Pixmap,
        clip: Clip,
        origin: (f32, f32),
        y: f64,
        device_size: f32,
        layout: &Layout,
        used: u16,
        rgba: u32,
        scale: f32,
        snap_baseline: bool,
    ) {
        let width = i64::from(pixmap.width());
        let color = rgba.to_be_bytes();
        let reach = i64::from((device_size * MAX_GLYPH_REACH) as u32) + 2;
        let near = Clip {
            x0: clip.x0 - reach,
            y0: clip.y0 - reach,
            x1: clip.x1 + reach,
            y1: clip.y1 + reach,
        };
        for run in layout.runs() {
            let line = if snap_baseline {
                ((y + baseline(&run)) * f64::from(scale)).round()
            } else {
                (y + f64::from(run.line_y)) * f64::from(scale)
            };
            let offset = (origin.0, line as f32);
            if !(near.y0..near.y1).contains(&(offset.1 as i64)) {
                continue;
            }
            for glyph in run.glyphs {
                let at = glyph.physical(offset, scale);
                if !near.contains(at.x.into(), at.y.into()) {
                    continue;
                }
                let mut large = None;
                let image = self.glyph_image(used, at.cache_key, device_size, &mut large);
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

    fn draw_text(
        &mut self,
        pixmap: &mut Pixmap,
        clip: Clip,
        (x, y): (i32, i32),
        (font_id, size_px, max_w, text): (u16, u16, Option<u32>, &str),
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
        let Some((layout, used)) = self.layout(font_id, size_px, max_w, text) else {
            return;
        };
        let device_size = f32::from(size_px) * scale;
        self.paint_layout(
            pixmap,
            clip,
            origin,
            f64::from(y),
            device_size,
            &layout,
            used,
            rgba,
            scale,
            true,
        );
    }
}

/// Byte offset in `text` where each paragraph of `cosmic_text::Buffer::set_text` begins.
fn paragraph_byte_starts(text: &str) -> Vec<usize> {
    let mut starts = vec![0];
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            i += 1;
            if i < bytes.len() && bytes[i] == b'\n' {
                i += 1;
            }
            starts.push(i);
        } else if bytes[i] == b'\n' {
            i += 1;
            starts.push(i);
        } else {
            i += 1;
        }
    }
    starts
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
