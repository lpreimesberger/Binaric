//! Fonts loaded by a program: isolation, metrics, limits and hostile files.

use std::collections::BTreeMap;

use binaric::bui::{Cmd, FONT_BOLD, FONT_MONO, FONT_SANS};
use binaric::ui::{EINVAL, ENOENT, MAX_FONT_INPUT};
use binaric_ui::fonts::FontStore;
use binaric_ui::render::{FontMode, Pixmap, Renderer};

const SANS: &[u8] = include_bytes!("../fonts/sans.ttf");
const BOLD: &[u8] = include_bytes!("../fonts/sans-bold.ttf");
const MONO: &[u8] = include_bytes!("../fonts/mono.ttf");

fn text(x: i32, y: i32, font_id: u16, size_px: u16, text: &str) -> Cmd {
    Cmd::DrawText {
        x,
        y,
        max_w: 0,
        font_id,
        size_px,
        rgba: 0xffff_ffff,
        text: text.to_string(),
    }
}

/// A renderer with only the embedded fonts, and a store, with `fonts` loaded in order.
fn with_fonts(fonts: &[&[u8]]) -> (Renderer, FontStore) {
    let mut store = FontStore::default();
    for (i, data) in fonts.iter().enumerate() {
        assert_eq!(store.load(data, 0), Ok(3 + i as u16));
    }
    let mut renderer = Renderer::new(FontMode::BuiltinOnly);
    renderer.set_fonts(&store.set());
    (renderer, store)
}

fn draw(r: &mut Renderer, font_id: u16, s: &str) -> Vec<u8> {
    let p = r.render(&[text(4, 4, font_id, 24, s)], 320, 48, 1.0);
    p.unwrap().data().to_vec()
}

/// The first and last rows with ink in columns `x`.
fn ink_rows(p: &Pixmap, x: std::ops::Range<u32>) -> Option<(u32, u32)> {
    let lit = |y: &u32| {
        x.clone()
            .any(|x| p.pixel(x, *y).is_some_and(|c| c.red() > 100))
    };
    let first = (0..p.height()).find(lit)?;
    Some((first, (0..p.height()).rev().find(lit)?))
}

/// The font with its UTF-16 `from` names (same length) replaced.
fn renamed(font: &[u8], from: &str, to: &str) -> Vec<u8> {
    let utf16 = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_be_bytes).collect() };
    let (from, to) = (utf16(from), utf16(to));
    assert_eq!(from.len(), to.len());
    let mut out = font.to_vec();
    let mut hits = 0;
    for i in 0..out.len() - from.len() {
        if out[i..].starts_with(&from) {
            out[i..i + to.len()].copy_from_slice(&to);
            hits += 1;
        }
    }
    assert!(hits > 0, "no name to replace");
    out
}

/// A TrueType file of rectangles: `glyphs[i]` is the box of glyph `i + 1`, mapped from its char.
struct Boxes {
    units: u16,
    ascent: i16,
    descent: i16,
    glyphs: Vec<(char, [i16; 4])>,
    /// `(underlinePosition, underlineThickness)`; no `post` table without it.
    underline: Option<(i16, i16)>,
}

impl Boxes {
    fn build(&self) -> Vec<u8> {
        let be =
            |vs: &[i32]| -> Vec<u8> { vs.iter().flat_map(|v| (*v as u16).to_be_bytes()).collect() };
        let count = self.glyphs.len() as i32 + 1;
        let units = i32::from(self.units);
        let (mut glyf, mut loca) = (Vec::new(), vec![0u32, 0]);
        for (_, [x0, y0, x1, y1]) in &self.glyphs {
            let [x0, y0, x1, y1] = [*x0, *y0, *x1, *y1].map(i32::from);
            glyf.extend(be(&[1, x0, y0, x1, y1, 3, 0]));
            glyf.extend([1u8; 4]);
            glyf.extend(be(&[x0, 0, x1 - x0, 0, y0, y1 - y0, 0, y0 - y1]));
            loca.push(glyf.len() as u32);
        }
        // cmap format 12: one group per glyph, in character order.
        let by_char: BTreeMap<char, u32> = self
            .glyphs
            .iter()
            .zip(1u32..)
            .map(|((c, _), glyph)| (*c, glyph))
            .collect();
        let mut cmap = be(&[0, 1, 3, 10, 0, 12, 12, 0]);
        for v in [16 + 12 * by_char.len() as u32, 0, by_char.len() as u32] {
            cmap.extend(v.to_be_bytes());
        }
        for (c, glyph) in &by_char {
            for v in [*c as u32, *c as u32, *glyph] {
                cmap.extend(v.to_be_bytes());
            }
        }
        let mut head = be(&[1, 0, 1, 0, 0, 0, 0x5f0f, 0x3cf5, 0, units]);
        head.extend([0; 16]);
        head.extend(be(&[0, 0, units, units, 0, 8, 2, 1, 0]));
        let mut hhea = be(&[1, 0, self.ascent.into(), self.descent.into(), 0, units]);
        hhea.extend(be(&[0, 0, units, 1, 0, 0, 0, 0, 0, 0, 0, count]));
        let mut maxp = be(&[1, 0, count, 4, 1]);
        maxp.extend([0; 22]);
        let mut tables: Vec<(&[u8; 4], Vec<u8>)> = vec![
            (b"cmap", cmap),
            (b"glyf", glyf),
            (b"head", head),
            (b"hhea", hhea),
            (b"hmtx", be(&[units, 0].repeat(count as usize))),
            (b"loca", loca.iter().flat_map(|v| v.to_be_bytes()).collect()),
            (b"maxp", maxp),
        ];
        if let Some((position, thickness)) = self.underline {
            let mut post = be(&[3, 0, 0, 0, position.into(), thickness.into()]);
            post.extend([0; 20]);
            tables.push((b"post", post));
        }
        let mut out = be(&[1, 0, tables.len() as i32, 0, 0, 0]);
        let mut at = 12 + 16 * tables.len();
        for (tag, data) in &tables {
            out.extend(*tag);
            for v in [0, at as u32, data.len() as u32] {
                out.extend(v.to_be_bytes());
            }
            at += data.len().next_multiple_of(4);
        }
        for (_, data) in tables {
            out.extend(&data);
            out.resize(out.len().next_multiple_of(4), 0);
        }
        out
    }
}

/// `x` and a CJK character no embedded font has, both full boxes on the baseline.
fn boxes() -> Boxes {
    Boxes {
        units: 1000,
        ascent: 800,
        descent: -200,
        glyphs: vec![('x', [100, 0, 900, 700]), ('\u{4e2d}', [100, 0, 900, 700])],
        underline: Some((-150, 60)),
    }
}

#[test]
fn a_loaded_copy_draws_and_measures_as_the_original() {
    let (mut r, _) = with_fonts(&[SANS, BOLD, MONO]);
    for (loaded, builtin) in [(3, FONT_SANS), (4, FONT_BOLD), (5, FONT_MONO)] {
        let s = "Wiring 0123 \u{416}";
        assert!(draw(&mut r, loaded, s) == draw(&mut r, builtin, s));
        for size in [1, 13, 24, 96, 512] {
            assert_eq!(
                r.measure_text(loaded, size, Some(300), s),
                r.measure_text(builtin, size, Some(300), s)
            );
            assert_eq!(r.font_metrics(loaded, size), r.font_metrics(builtin, size));
        }
    }
}

/// Names inside a file never select a font: not over a built-in, not over another loaded font.
#[test]
fn colliding_names_shadow_nothing() {
    let sample = "Shadow iiii 0123";
    let mut plain = Renderer::new(FontMode::BuiltinOnly);
    let fake_sans = renamed(MONO, "Binaric UI Mono", "Binaric UI Sans");
    let fake_mono = renamed(BOLD, "Binaric UI Sans", "Binaric UI Mono");
    let (mut r, _) = with_fonts(&[&fake_sans, &fake_mono, SANS, &fake_sans]);
    let builtin = [FONT_SANS, FONT_MONO, FONT_BOLD].map(|id| {
        let want = draw(&mut plain, id, sample);
        assert!(draw(&mut r, id, sample) == want, "font {id} was replaced");
        assert_eq!(
            r.measure_text(id, 24, None, sample),
            plain.measure_text(id, 24, None, sample)
        );
        want
    });
    // Each loaded font is still its own face, whatever it calls itself.
    assert!(draw(&mut r, 3, sample) == builtin[1]);
    assert!(draw(&mut r, 4, sample) == builtin[2]);
    assert!(draw(&mut r, 5, sample) == builtin[0]);
    assert!(draw(&mut r, 6, sample) == builtin[1]);
}

#[test]
fn missing_glyphs_come_from_the_embedded_fonts_and_only_from_there() {
    let font = boxes().build();
    let mut plain = Renderer::new(FontMode::BuiltinOnly);
    let (mut r, _) = with_fonts(&[&font]);
    // The box font has no `W`: the embedded sans draws it.
    assert_eq!(
        r.measure_text(3, 24, None, "WWW"),
        plain.measure_text(FONT_SANS, 24, None, "WWW")
    );
    assert!(draw(&mut r, 3, "WWW") == draw(&mut plain, FONT_SANS, "WWW"));
    assert!(draw(&mut r, 3, "xxx") != draw(&mut plain, FONT_SANS, "xxx"));
    // No embedded font has U+4E2D, and the loaded one does not lend its glyph to them.
    let missing = draw(&mut plain, FONT_SANS, "\u{4e2d}");
    assert!(draw(&mut r, FONT_SANS, "\u{4e2d}") == missing);
    assert!(draw(&mut r, 3, "\u{4e2d}") != missing);
    // Nor to another loaded font.
    let (mut r, _) = with_fonts(&[&font, SANS]);
    assert!(draw(&mut r, 4, "\u{4e2d}") == missing);

    // The same with the installed fonts present.
    let mut r = Renderer::new(FontMode::System);
    let mut store = FontStore::default();
    store.load(&font, 0).unwrap();
    r.set_fonts(&store.set());
    assert!(draw(&mut r, 3, "WWW") == draw(&mut plain, FONT_SANS, "WWW"));
}

/// Runs placed at `baseline - ascent` sit on one device row, whatever the size, face or scale.
#[test]
fn mixed_runs_share_a_baseline() {
    let font = boxes().build();
    let (mut r, _) = with_fonts(&[MONO, &font]);
    let baseline = 101;
    let runs: Vec<(u16, u16, &str)> = vec![
        (FONT_SANS, 40, "H"),
        (FONT_SANS, 16, "H"),
        (FONT_MONO, 23, "H"),
        (FONT_BOLD, 57, "H"),
        (3, 40, "H"),
        (3, 17, "H"),
        (4, 31, "x"),
        (4, 16, "x"),
    ];
    let frame: Vec<Cmd> = runs
        .iter()
        .enumerate()
        .map(|(i, &(font, size, s))| {
            let m = r.font_metrics(font, size).unwrap();
            assert_eq!(m.ascent_x1000 % 1000, 0, "whole pixels");
            let y = baseline - (m.ascent_x1000 / 1000) as i32;
            text(i as i32 * 60, y, font, size, s)
        })
        .collect();
    for scale in [1.0f32, 1.1, 1.25, 1.5, 2.0, 3.0] {
        let p = r.render(&frame, 480, 140, scale).unwrap();
        let bottoms: Vec<u32> = (0..runs.len() as u32)
            .map(|i| {
                let column = |i: u32| (i as f32 * 60.0 * scale) as u32;
                ink_rows(&p, column(i)..column(i + 1)).unwrap().1 + 1
            })
            .collect();
        let want = (baseline as f32 * scale).round() as u32;
        assert_eq!(bottoms, vec![want; runs.len()], "scale {scale}");
    }
}

#[test]
fn metrics_describe_the_line_and_the_underline() {
    let (mut r, mut store) = with_fonts(&[&boxes().build()]);
    for id in [FONT_SANS, FONT_MONO, FONT_BOLD, 3] {
        for size in 1..=512u16 {
            let m = r.font_metrics(id, size).unwrap();
            let line = (f64::from(size) * 1.2).ceil() as i64 * 1000;
            assert_eq!(m.line_height_x1000, line, "{id} {size}");
            assert_eq!(
                m.line_height_x1000,
                r.measure_text(id, size, None, "x").1 * 1000
            );
            assert_eq!(m.ascent_x1000 + m.descent_x1000, line);
            assert!(m.ascent_x1000 > 0 && m.descent_x1000 >= 0);
            assert!(m.underline_y_x1000 > m.ascent_x1000);
            assert!(m.underline_px_x1000 >= 1000);
        }
    }
    // 100 px, line 120: (120 - 100) / 2 above the 80 px ascent; underline 15 px down, 6 thick.
    let m = r.font_metrics(3, 100).unwrap();
    assert_eq!(m.to_abi(), [90_000, 30_000, 120_000, 105_000, 6_000]);

    // No underline metrics, or absurd ones: a tenth down, a twentieth thick.
    for underline in [
        None,
        Some((0, 0)),
        Some((200, -5)),
        Some((i16::MIN, i16::MAX)),
    ] {
        let font = Boxes {
            underline,
            ..boxes()
        };
        let id = store.load(&font.build(), 0).unwrap();
        r.set_fonts(&store.set());
        let m = r.font_metrics(id, 100).unwrap();
        assert_eq!(m.to_abi()[3..], [100_000, 5_000], "{underline:?}");
    }
    assert_eq!(r.font_metrics(99, 16), None);
    assert_eq!(r.measure_text(99, 16, None, "x"), (0, 0));
}

#[test]
fn freed_fonts_leave_and_accepted_frames_keep_theirs() {
    let (mut r, mut store) = with_fonts(&[MONO]);
    let frame = [text(4, 4, 3, 24, "gone")];
    assert_eq!(store.check_draws(&frame), Ok(()));
    let accepted = store.set();
    let before = draw(&mut r, 3, "gone");
    assert_eq!(store.free(3), Ok(()));
    assert_eq!(store.free(3), Err(ENOENT));
    assert_eq!(store.free(1), Err(EINVAL));
    assert_eq!(store.check_draws(&frame), Err(ENOENT));
    // The frame accepted earlier can still be redrawn with the fonts it came with.
    r.set_fonts(&accepted);
    assert!(draw(&mut r, 3, "gone") == before);
    r.set_fonts(&store.set());
    assert_eq!(r.measure_text(3, 24, None, "gone"), (0, 0));
    assert_eq!(store.load(MONO, 0), Ok(4), "ids are not reused");
}

/// A collection holding `fonts`, whose table offsets are moved to their place in the file.
fn collection(fonts: &[&[u8]]) -> Vec<u8> {
    let mut out = b"ttcf\0\x01\0\0".to_vec();
    out.extend((fonts.len() as u32).to_be_bytes());
    let mut at = 12 + 4 * fonts.len();
    for font in fonts {
        out.extend((at as u32).to_be_bytes());
        at += font.len().next_multiple_of(4);
    }
    for font in fonts {
        let base = out.len() as u32;
        let mut font = font.to_vec();
        let tables = usize::from(u16::from_be_bytes([font[4], font[5]]));
        for i in 0..tables {
            let field = 12 + 16 * i + 8;
            let offset = u32::from_be_bytes(font[field..field + 4].try_into().unwrap());
            font[field..field + 4].copy_from_slice(&(offset + base).to_be_bytes());
        }
        out.extend(font);
        out.resize(out.len().next_multiple_of(4), 0);
    }
    out
}

#[test]
fn a_collection_gives_the_face_asked_for() {
    let ttc = collection(&[SANS, MONO]);
    let mut store = FontStore::default();
    assert_eq!(store.load(&ttc, 0), Ok(3));
    assert_eq!(store.load(&ttc, 1), Ok(4));
    assert_eq!(store.load(&ttc, 2), Err(EINVAL));
    assert_eq!(store.load(&ttc, u32::MAX), Err(EINVAL));
    assert_eq!(store.load(SANS, 1), Err(EINVAL));
    let mut r = Renderer::new(FontMode::BuiltinOnly);
    r.set_fonts(&store.set());
    assert!(draw(&mut r, 3, "Wide i") == draw(&mut r, FONT_SANS, "Wide i"));
    assert!(draw(&mut r, 4, "Wide i") == draw(&mut r, FONT_MONO, "Wide i"));
}

#[test]
fn hostile_files_are_refused_or_harmless() {
    let mut store = FontStore::default();
    let png = b"\x89PNG\r\n\x1a\n".repeat(64);
    let no_tables = b"\0\x01\0\0\0\0\0\0\0\0\0\0";
    let ttc_loop = b"ttcf\0\x01\0\0\xff\xff\xff\xff\0\0\0\0";
    for bad in [&b""[..], b"OTTO", b"wOFF", &png, no_tables, ttc_loop] {
        assert_eq!(store.load(bad, 0), Err(EINVAL));
    }
    assert_eq!(store.load(&vec![0; MAX_FONT_INPUT + 1], 0), Err(27));
    // Cut in the directory, in the tables, and just before the end.
    for cut in (0..512).step_by(7).chain([SANS.len() / 4, SANS.len() / 2]) {
        assert_eq!(store.load(&SANS[..cut], 0), Err(EINVAL), "cut at {cut}");
    }

    // A tiny em makes ordinary coordinates enormous: 65534 / 16 em per side.
    let bomb = Boxes {
        units: 16,
        ascent: i16::MAX,
        descent: i16::MIN,
        glyphs: vec![('x', [i16::MIN + 1, i16::MIN + 1, i16::MAX, i16::MAX])],
        underline: Some((i16::MIN, i16::MAX)),
    };
    let zero_em = Boxes {
        units: 0,
        ..boxes()
    };
    assert_eq!(store.load(&zero_em.build(), 0), Err(EINVAL));
    let id = store.load(&bomb.build(), 0).unwrap();
    let mut r = Renderer::new(FontMode::BuiltinOnly);
    r.set_fonts(&store.set());
    for size in [1, 16, 512] {
        r.render(&[text(0, 0, id, size, "xxx")], 64, 64, 2.0)
            .unwrap();
        let m = r.font_metrics(id, size).unwrap();
        assert!((0..=m.line_height_x1000).contains(&m.ascent_x1000));
        assert!(m.underline_y_x1000 <= m.ascent_x1000 + i64::from(size) * 1000);
    }
}

/// Damaged fonts load or not, but nothing they do escapes as a panic, and measuring and drawing
/// keep working.
#[test]
fn damaged_fonts_never_panic() {
    let mut x = 0x2545_f491u32;
    let mut random = |below: usize| {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x as usize % below
    };
    let small = boxes().build();
    let mut loaded = 0;
    let mut r = Renderer::new(FontMode::BuiltinOnly);
    for round in 0..240 {
        let mut font = if round % 4 == 0 { SANS } else { &small }.to_vec();
        for _ in 0..1 + random(6) {
            // Half of the damage goes to the directory and the first tables.
            let span = if random(2) == 0 { 400 } else { font.len() };
            let at = random(span.min(font.len()));
            font[at] = random(256) as u8;
        }
        let mut store = FontStore::default();
        let Ok(id) = store.load(&font, 0) else {
            continue;
        };
        loaded += 1;
        r.set_fonts(&store.set());
        let s = "xWx fi 0123 \u{4e2d}\n\u{416}";
        for size in [7, 90] {
            r.measure_text(id, size, Some(200), s);
            r.font_metrics(id, size).unwrap();
            r.render(&[text(2, 2, id, size, s)], 200, 120, 1.0).unwrap();
        }
    }
    assert!(loaded > 20, "only {loaded} damaged fonts loaded");
}

struct Os2Metrics {
    fs_selection: u16,
    typo_asc: i16,
    typo_desc: i16,
    typo_gap: i16,
    win_asc: u16,
    win_desc: u16,
}

fn build_metrics_font(
    hhea_asc: i16,
    hhea_desc: i16,
    hhea_gap: i16,
    os2: Option<Os2Metrics>,
) -> Vec<u8> {
    let be =
        |vs: &[i32]| -> Vec<u8> { vs.iter().flat_map(|v| (*v as u16).to_be_bytes()).collect() };
    let units = 1000i32;
    let count = 2i32;
    let mut glyf = Vec::new();
    let mut loca = vec![0u32, 0];
    glyf.extend(be(&[1, 100, 0, 900, 700, 3, 0]));
    glyf.extend([1u8; 4]);
    glyf.extend(be(&[100, 0, 800, 0, 0, 700, 0, -700]));
    loca.push(glyf.len() as u32);
    let mut cmap = be(&[0, 1, 3, 10, 0, 12, 12, 0]);
    for v in [28u32, 0, 1, 'x' as u32, 'x' as u32, 1] {
        cmap.extend(v.to_be_bytes());
    }
    let mut head = be(&[1, 0, 1, 0, 0, 0, 0x5f0f, 0x3cf5, 0, units]);
    head.extend([0; 16]);
    head.extend(be(&[0, 0, units, units, 0, 8, 2, 1, 0]));
    let mut hhea = be(&[
        1,
        0,
        hhea_asc.into(),
        hhea_desc.into(),
        hhea_gap.into(),
        units,
    ]);
    hhea.extend(be(&[0, 0, units, 1, 0, 0, 0, 0, 0, 0, 0, count]));
    let mut maxp = be(&[1, 0, count, 4, 1]);
    maxp.extend([0; 22]);
    let mut tables: Vec<(&[u8; 4], Vec<u8>)> = vec![
        (b"cmap", cmap),
        (b"glyf", glyf),
        (b"head", head),
        (b"hhea", hhea),
        (b"hmtx", be(&[units, 0].repeat(count as usize))),
        (b"loca", loca.iter().flat_map(|v| v.to_be_bytes()).collect()),
        (b"maxp", maxp),
    ];
    if let Some(m) = os2 {
        let mut buf = vec![0u8; 96];
        buf[0..2].copy_from_slice(&4u16.to_be_bytes());
        buf[62..64].copy_from_slice(&m.fs_selection.to_be_bytes());
        buf[68..70].copy_from_slice(&m.typo_asc.to_be_bytes());
        buf[70..72].copy_from_slice(&m.typo_desc.to_be_bytes());
        buf[72..74].copy_from_slice(&m.typo_gap.to_be_bytes());
        buf[74..76].copy_from_slice(&m.win_asc.to_be_bytes());
        buf[76..78].copy_from_slice(&m.win_desc.to_be_bytes());
        tables.push((b"OS/2", buf));
    }
    let mut out = be(&[1, 0, tables.len() as i32, 0, 0, 0]);
    let mut at = 12 + 16 * tables.len();
    for (tag, data) in &tables {
        out.extend(*tag);
        for v in [0, at as u32, data.len() as u32] {
            out.extend(v.to_be_bytes());
        }
        at += data.len().next_multiple_of(4);
    }
    for (_, data) in tables {
        out.extend(&data);
        out.resize(out.len().next_multiple_of(4), 0);
    }
    out
}

#[test]
fn font_line_metrics_follow_opentype_precedence_and_keep_v1_metrics() {
    let r = Renderer::new(FontMode::BuiltinOnly);
    for font in [FONT_SANS, FONT_MONO, FONT_BOLD] {
        let m16 = r.font_line_metrics(font, 16 * 64).unwrap();
        let m32 = r.font_line_metrics(font, 32 * 64).unwrap();
        assert!(m16.ascent_x1000 > 0 && m16.descent_x1000 > 0 && m16.units_per_em > 0);
        assert_eq!(m16.units_per_em, m32.units_per_em);
        assert!((m32.ascent_x1000 - 2 * m16.ascent_x1000).abs() <= 2);
        assert_eq!(r.font_line_metrics(font, 0), None);
        assert_eq!(r.font_line_metrics(font, 32769), None);
    }

    // 1. USE_TYPO_METRICS (0x0080) set -> OS/2 typo wins over hhea; natural height != 1.2x.
    let f1 = build_metrics_font(
        900,
        -100,
        50,
        Some(Os2Metrics {
            fs_selection: 0x0080,
            typo_asc: 1100,
            typo_desc: -300,
            typo_gap: 200,
            win_asc: 1200,
            win_desc: 400,
        }),
    );
    // 2. USE_TYPO_METRICS unset + non-zero hhea -> hhea wins.
    let f2 = build_metrics_font(
        950,
        -250,
        150,
        Some(Os2Metrics {
            fs_selection: 0,
            typo_asc: 1100,
            typo_desc: -300,
            typo_gap: 200,
            win_asc: 1200,
            win_desc: 400,
        }),
    );
    // 3. Zero hhea + non-zero OS/2 typo -> OS/2 typo wins.
    let f3 = build_metrics_font(
        0,
        0,
        0,
        Some(Os2Metrics {
            fs_selection: 0,
            typo_asc: 850,
            typo_desc: -150,
            typo_gap: 100,
            win_asc: 1200,
            win_desc: 400,
        }),
    );
    // 4. Zero hhea + zero OS/2 typo -> OS/2 win wins with gap 0.
    let f4 = build_metrics_font(
        0,
        0,
        0,
        Some(Os2Metrics {
            fs_selection: 0,
            typo_asc: 0,
            typo_desc: 0,
            typo_gap: 99,
            win_asc: 1050,
            win_desc: 350,
        }),
    );

    let (mut r, _) = with_fonts(&[&f1, &f2, &f3, &f4]);
    let s = 20 * 64;
    let m1 = r.font_line_metrics(3, s).unwrap();
    assert_eq!(
        (
            m1.ascent_x1000,
            m1.descent_x1000,
            m1.line_gap_x1000,
            m1.units_per_em
        ),
        (22_000, 6_000, 4_000, 1000)
    );
    let m2 = r.font_line_metrics(4, s).unwrap();
    assert_eq!(
        (
            m2.ascent_x1000,
            m2.descent_x1000,
            m2.line_gap_x1000,
            m2.units_per_em
        ),
        (19_000, 5_000, 3_000, 1000)
    );
    let m3 = r.font_line_metrics(5, s).unwrap();
    assert_eq!(
        (
            m3.ascent_x1000,
            m3.descent_x1000,
            m3.line_gap_x1000,
            m3.units_per_em
        ),
        (17_000, 3_000, 2_000, 1000)
    );
    let m4 = r.font_line_metrics(6, s).unwrap();
    assert_eq!(
        (
            m4.ascent_x1000,
            m4.descent_x1000,
            m4.line_gap_x1000,
            m4.units_per_em
        ),
        (21_000, 7_000, 0, 1000)
    );

    // Existing `ui_font_metrics` (`/1`) stays at `text_line_height(20) * 1000 == 24000`.
    let v1 = r.font_metrics(3, 20).unwrap();
    assert_eq!(
        v1.line_height_x1000,
        binaric::ui::text_line_height(20) as i64 * 1000
    );
}
