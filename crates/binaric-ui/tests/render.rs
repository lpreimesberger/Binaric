//! Rendering and measurement of hand-built frames.

use binaric::bui::{decode, BuiWriter, Cmd, Font};
use binaric_ui::render::{to_png, to_softbuffer, FontMode, Pixmap, Renderer};

const BG: u32 = 0x1020_30ff;
const RED: u32 = 0xff00_00ff;
const GREEN: u32 = 0x00ff_00ff;
const BLUE: u32 = 0x0000_ffff;
const WHITE: u32 = 0xffff_ffff;

fn rgb(p: &Pixmap, x: u32, y: u32) -> u32 {
    let i = ((y * p.width() + x) * 4) as usize;
    let d = p.data();
    u32::from_be_bytes([0, d[i], d[i + 1], d[i + 2]])
}

fn decoded(cmds: &[Cmd]) -> Vec<Cmd> {
    let mut w = BuiWriter::new();
    for c in cmds {
        w.push(c);
    }
    decode(&w.finish()).expect("valid frame")
}

fn fill(x: i32, y: i32, w: i32, h: i32, radius: u16, rgba: u32) -> Cmd {
    Cmd::FillRect {
        x,
        y,
        w,
        h,
        radius,
        rgba,
    }
}

fn text(x: i32, y: i32, font: Font, text: &str) -> Cmd {
    Cmd::DrawText {
        x,
        y,
        max_w: 0,
        font_id: font.id(),
        size_px: 20,
        rgba: WHITE,
        text: text.to_string(),
    }
}

fn every_command() -> Vec<Cmd> {
    decoded(&[
        Cmd::Clear { rgba: BG },
        fill(20, 20, 40, 40, 8, RED),
        Cmd::StrokeRect {
            x: 80,
            y: 20,
            w: 40,
            h: 40,
            radius: 0,
            stroke_px: 4,
            rgba: GREEN,
        },
        Cmd::Line {
            x0: 10,
            y0: 80,
            x1: 150,
            y1: 80,
            stroke_px: 1,
            rgba: BLUE,
        },
        text(10, 90, Font::Sans, "Hello"),
        Cmd::ClipPush {
            x: 130,
            y: 20,
            w: 20,
            h: 20,
        },
        fill(100, 0, 100, 100, 0, BLUE),
        Cmd::ClipPop,
        Cmd::BlitRgba {
            x: 130,
            y: 50,
            w: 2,
            h: 1,
            // Opaque green, then fully transparent.
            pixels: vec![0, 255, 0, 255, 255, 0, 0, 0],
        },
    ])
}

#[test]
fn every_command_draws_where_it_should() {
    let p = Renderer::new(FontMode::BuiltinOnly)
        .render(&every_command(), 160, 120, 1.0)
        .unwrap();
    assert_eq!((p.width(), p.height()), (160, 120));
    assert!(
        p.data().as_chunks::<4>().0.iter().all(|px| px[3] == 255),
        "opaque"
    );
    assert_eq!(rgb(&p, 0, 0), 0x102030, "clear");
    assert_eq!(rgb(&p, 40, 40), 0xff0000, "fill center");
    assert_eq!(rgb(&p, 20, 20), 0x102030, "rounded corner");
    // The stroke is inside the rect.
    assert_eq!(rgb(&p, 81, 40), 0x00ff00, "stroke edge");
    assert_eq!(rgb(&p, 79, 40), 0x102030, "outside the stroke");
    assert_eq!(rgb(&p, 100, 40), 0x102030, "stroke interior");
    assert_eq!(rgb(&p, 70, 80), 0x0000ff, "1px line is crisp");
    assert_eq!(rgb(&p, 70, 79), 0x102030);
    assert_eq!(rgb(&p, 70, 81), 0x102030);
    assert_eq!(rgb(&p, 140, 30), 0x0000ff, "inside the clip");
    for (x, y) in [(129, 30), (150, 30), (140, 40), (110, 10)] {
        assert_eq!(rgb(&p, x, y), 0x102030, "clipped at {x},{y}");
    }
    assert_eq!(rgb(&p, 130, 50), 0x00ff00, "blit");
    assert_eq!(rgb(&p, 131, 50), 0x102030, "transparent blit pixel");
}

#[test]
fn scale_maps_logical_to_device_pixels() {
    let p = Renderer::new(FontMode::BuiltinOnly)
        .render(&every_command(), 160, 120, 2.0)
        .unwrap();
    assert_eq!((p.width(), p.height()), (320, 240));
    assert_eq!(rgb(&p, 80, 80), 0xff0000);
    assert_eq!(rgb(&p, 280, 60), 0x0000ff, "clip is scaled");
    assert_eq!(rgb(&p, 257, 60), 0x102030);
    assert_eq!(rgb(&p, 261, 101), 0x00ff00, "blit is scaled");
}

/// Coordinates span all of `i32`, and sizes reach the format's limits.
#[test]
fn extreme_coordinates_are_clipped_not_fatal() {
    let (lo, hi) = (i32::MIN, i32::MAX);
    let mut r = Renderer::new(FontMode::BuiltinOnly);
    let p = r
        .render(
            &decoded(&[
                fill(lo, lo, hi, hi, u16::MAX, RED),
                Cmd::ClipPush {
                    x: hi,
                    y: hi,
                    w: hi,
                    h: hi,
                },
                Cmd::Clear { rgba: RED },
                Cmd::ClipPop,
                Cmd::StrokeRect {
                    x: lo,
                    y: lo,
                    w: hi,
                    h: hi,
                    radius: u16::MAX,
                    stroke_px: u16::MAX,
                    rgba: RED,
                },
                text(lo, lo, Font::Sans, "far"),
                text(hi, hi, Font::Sans, "far"),
                Cmd::BlitRgba {
                    x: hi,
                    y: lo,
                    w: 1,
                    h: 1,
                    pixels: vec![255; 4],
                },
            ]),
            64,
            64,
            1.0,
        )
        .unwrap();
    assert_eq!(rgb(&p, 32, 32), 0);
    // A diagonal between the far corners still crosses the canvas.
    let p = r
        .render(
            &decoded(&[Cmd::Line {
                x0: lo,
                y0: lo,
                x1: hi,
                y1: hi,
                stroke_px: 3,
                rgba: RED,
            }]),
            64,
            64,
            1.0,
        )
        .unwrap();
    assert_eq!(rgb(&p, 32, 32), 0xff0000);
    let p = r
        .render(&decoded(&[fill(-5, -5, hi, hi, 0, GREEN)]), 64, 64, 1.0)
        .unwrap();
    assert_eq!((rgb(&p, 0, 0), rgb(&p, 63, 63)), (0x00ff00, 0x00ff00));
    assert!(r.render(&[], 0, 64, 1.0).is_none());
    assert!(r.render(&[], 9000, 64, 1.0).is_none());
}

/// The embedded faces alone render all three fonts, as a container with no fonts would.
#[test]
fn builtin_fonts_draw_text() {
    let mut r = Renderer::new(FontMode::BuiltinOnly);
    let mut seen = Vec::new();
    for font in [Font::Sans, Font::Mono, Font::Bold] {
        let p = r
            .render(&decoded(&[text(4, 4, font, "Wiring 0123")]), 200, 40, 1.0)
            .unwrap();
        let lit = p
            .data()
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|px| px[0] > 128)
            .count();
        assert!(lit > 50, "{font:?}: {lit} lit pixels");
        let (w, h) = r.measure_text(font.id(), 20, None, "Wiring 0123");
        for (i, px) in p.data().as_chunks::<4>().0.iter().enumerate() {
            let (x, y) = (i as i64 % 200, i as i64 / 200);
            if px[0] > 0 {
                assert!(x >= 3 && x <= 5 + w && y >= 3 && y <= 5 + h, "{x},{y}");
            }
        }
        seen.push(p.data().to_vec());
    }
    assert!(seen[0] != seen[1] && seen[0] != seen[2] && seen[1] != seen[2]);
}

#[test]
fn text_respects_the_clip() {
    let p = Renderer::new(FontMode::BuiltinOnly)
        .render(
            &decoded(&[
                Cmd::ClipPush {
                    x: 0,
                    y: 0,
                    w: 20,
                    h: 40,
                },
                text(4, 4, Font::Sans, "MMMMMMMM"),
            ]),
            200,
            40,
            1.0,
        )
        .unwrap();
    let lit_at = |x: u32| (0..40).any(|y| rgb(&p, x, y) != 0);
    assert!((0..20).any(lit_at));
    assert!(!(20..200).any(lit_at));
}

#[test]
fn measure_is_monotonic_and_wraps() {
    let mut r = Renderer::new(FontMode::BuiltinOnly);
    for font in [Font::Sans, Font::Mono, Font::Bold] {
        let mut last = 0;
        for n in 1..30 {
            let (w, _) = r.measure_text(font.id(), 16, None, &"a".repeat(n));
            assert!(w > last, "{font:?} length {n}");
            last = w;
        }
        let mut last = (0, 0);
        for size in [1, 8, 12, 24, 96, 512] {
            let m = r.measure_text(font.id(), size, None, "measure me");
            assert!(m.0 > last.0 && m.1 > last.1, "{font:?} size {size}: {m:?}");
            last = m;
        }
    }
    let one = r.measure_text(Font::Sans.id(), 16, None, "one two three four");
    let wrapped = r.measure_text(Font::Sans.id(), 16, Some(60), "one two three four");
    assert!(wrapped.0 <= 60 && wrapped.1 > one.1);
    assert_eq!(
        r.measure_text(Font::Sans.id(), 16, None, "a\nb").1,
        2 * one.1
    );
    assert_eq!(r.measure_text(Font::Sans.id(), 16, None, ""), (0, one.1));
}

#[test]
fn output_conversions() {
    let p = Renderer::new(FontMode::BuiltinOnly)
        .render(&decoded(&[Cmd::Clear { rgba: 0x1122_33ff }]), 3, 2, 1.0)
        .unwrap();
    let mut words = vec![0; 6];
    to_softbuffer(&p, &mut words);
    assert_eq!(words, vec![0x0011_2233; 6]);
    let bytes = to_png(&p).unwrap();
    let mut reader = png::Decoder::new(std::io::Cursor::new(bytes))
        .read_info()
        .unwrap();
    let mut out = vec![0; reader.output_buffer_size().unwrap()];
    let info = reader.next_frame(&mut out).unwrap();
    assert_eq!((info.width, info.height), (3, 2));
    assert_eq!(&out[..4], [0x11, 0x22, 0x33, 0xff]);
}

/// cosmic-text breaks after a hyphen and shapes the two sides apart. The expected widths are
/// HarfBuzz's for the whole string (2538.8 and 4467.3); shaped word by word they are 2674 and
/// 4552. None of the embedded fonts kerns against a space, so the hyphen stands in for it.
#[test]
fn kerning_is_kept_across_word_edges() {
    let mut r = Renderer::new(FontMode::BuiltinOnly);
    let text = "y-T y-V y-Y";
    assert_eq!(r.measure_text(Font::Sans.id(), 500, None, text).0, 2539);
    let other = "AV To-Vo we-y, T-T";
    assert_eq!(r.measure_text(Font::Sans.id(), 500, None, other).0, 4468);

    // The drawing uses the same positions as the measurement.
    let frame = decoded(&[Cmd::DrawText {
        x: 0,
        y: 0,
        max_w: 0,
        font_id: Font::Sans.id(),
        size_px: 500,
        rgba: WHITE,
        text: text.to_string(),
    }]);
    let p = r.render(&frame, 2800, 700, 1.0).unwrap();
    let right = (0..p.width())
        .rev()
        .find(|&x| (0..p.height()).any(|y| rgb(&p, x, y) != 0))
        .unwrap();
    // The last glyph may antialias one pixel past its advance.
    assert!((2480..=2540).contains(&right), "ink ends at {right}");
}

#[test]
fn tab_stops_survive_kerning() {
    let mut r = Renderer::new(FontMode::BuiltinOnly);
    let mut width = |text| r.measure_text(Font::Sans.id(), 20, None, text).0;
    assert_eq!(width("y-T\t"), width("\t"));
    assert_eq!(width("y-T y-T\t"), width("\t\t"));
}

#[test]
fn fractional_text_and_advances_match_rendered_ink() {
    let mut r = Renderer::new(FontMode::BuiltinOnly);
    let text = "y-T y-V y-Y";
    let w22 = r.measure_text_fx(Font::Sans.id(), 22 * 64, None, text).0;
    let w_frac = r.measure_text_fx(Font::Sans.id(), 1451, None, text).0; // 22.67 px
    let w23 = r.measure_text_fx(Font::Sans.id(), 23 * 64, None, text).0;
    assert!(
        w22 < w_frac && w_frac < w23,
        "expected {w22} < {w_frac} < {w23}"
    );

    let frame = decoded(&[Cmd::DrawTextFx {
        x_64: 0,
        y_64: 0,
        max_w_64: 0,
        font_id: Font::Sans.id(),
        size_64: 1451,
        rgba: WHITE,
        text: text.to_string(),
    }]);
    let p = r.render(&frame, 200, 64, 1.0).unwrap();
    let right = (0..p.width())
        .rev()
        .find(|&x| (0..p.height()).any(|y| rgb(&p, x, y) != 0))
        .unwrap();
    let measured_px = w_frac as f64 / 1000.0;
    assert!(
        ((measured_px - 3.0)..=(measured_px + 2.0)).contains(&f64::from(right)),
        "ink ends at {right}, measured_px={measured_px}"
    );

    for sample in [text, "héllo Wörld", ""] {
        let adv = r.text_advances(Font::Sans.id(), 1451, sample).unwrap();
        assert_eq!(adv.len(), sample.chars().count() * 4);
        let sum: i64 = adv
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| i64::from(i32::from_le_bytes(*c)))
            .sum();
        let mw = r.measure_text_fx(Font::Sans.id(), 1451, None, sample).0;
        assert!(
            (sum - mw).abs() <= 1,
            "sample={sample:?}: sum={sum} mw={mw}"
        );
    }

    assert_eq!(r.measure_text_fx(Font::Sans.id(), 0, None, "a"), (0, 0));
    assert_eq!(r.measure_text_fx(Font::Sans.id(), 32769, None, "a"), (0, 0));
    assert_eq!(r.text_advances(Font::Sans.id(), 0, "a"), None);
    assert_eq!(r.text_advances(Font::Sans.id(), 32769, "a"), None);
}
