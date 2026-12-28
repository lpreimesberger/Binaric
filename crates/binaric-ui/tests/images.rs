//! Retained images on the window shell: decode, DrawImage, and the screenshot path.

use binaric::bui::{BuiWriter, Cmd};
use binaric_ui::images::ImageStore;
use binaric_ui::render::{font_database, FontMode, Renderer};

fn png_rgba(w: u32, h: u32, rgba: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, w, h);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().unwrap();
    writer.write_image_data(rgba).unwrap();
    writer.finish().unwrap();
    out
}

#[test]
fn load_create_encode_and_reject_a_self_draw() {
    let mut store = ImageStore::default();
    let png = png_rgba(
        2,
        2,
        &[
            255, 0, 0, 255, 255, 0, 0, 255, 255, 0, 0, 255, 255, 0, 0, 255,
        ],
    );
    let stat = store.stat(&png);
    assert!(stat.0);
    assert_eq!((stat.1, stat.2, stat.3), (2, 2, 1));
    let (id, w, h, err) = store.load(&png, 0, 0);
    assert_eq!((w, h, err), (2, 2, 0));
    assert!(id > 0);
    let (created, err) = store.create(2, 2, 0x0000_ffff);
    assert_eq!(err, 0);
    let mut renderer = Renderer::with_database(font_database(FontMode::BuiltinOnly));
    let mut frame = BuiWriter::new();
    frame.draw_image(0, 0, 2, 2, id as u32);
    let cmds = binaric::bui::decode(&frame.finish()).unwrap();
    store.render_into(created, &cmds, &mut renderer).unwrap();
    let (ok, encoded, err) = store.encode_png(created);
    assert!(ok);
    assert_eq!(err, 0);
    let mut self_draw = BuiWriter::new();
    self_draw.draw_image(0, 0, 2, 2, created as u32);
    let cmds = binaric::bui::decode(&self_draw.finish()).unwrap();
    assert_eq!(store.render_into(created, &cmds, &mut renderer), Err(22));
    assert!(store.free(id).0);
    assert_eq!(store.free(id), (false, 2));
    let _ = encoded;
    let _ = Cmd::ClipPop;
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn jpeg_and_webp_decode_to_rgba() {
    let mut store = ImageStore::default();
    // 2x2, red with a green pixel, written by Pillow.
    let jpeg = unhex("ffd8ffe000104a46494600010100000100010000ffdb0043000302020302020303030304030304050805050404050a070706080c0a0c0c0b0a0b0b0d0e12100d0e110e0b0b1016101113141515150c0f171816141812141514ffdb00430103040405040509050509140d0b0d1414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414ffc00011080002000203012200021101031101ffc4001f0000010501010101010100000000000000000102030405060708090a0bffc400b5100002010303020403050504040000017d01020300041105122131410613516107227114328191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a434445464748494a535455565758595a636465666768696a737475767778797a838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1f2f3f4f5f6f7f8f9faffc4001f0100030101010101010101010000000000000102030405060708090a0bffc400b51100020102040403040705040400010277000102031104052131061241510761711322328108144291a1b1c109233352f0156272d10a162434e125f11718191a262728292a35363738393a434445464748494a535455565758595a636465666768696a737475767778797a82838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae2e3e4e5e6e7e8e9eaf2f3f4f5f6f7f8f9faffda000c03010002110311003f00f0a87c5bae5b431c30eb3a845146a11234ba902aa818000078028a28afe59a9f1bf53ebb34ff007fc47f8e5ffa533fffd9");
    let webp = unhex(
        "5249464622000000574542505650384c160000002f014000000fb0fff31ff31f15140208808226a2ffe1",
    );
    let js = store.stat(&jpeg);
    assert_eq!((js.0, js.1, js.2, js.3), (true, 2, 2, 2));
    let (jid, jw, jh, jerr) = store.load(&jpeg, 0, 0);
    assert_eq!((jw, jh, jerr), (2, 2, 0), "jpeg load");
    let ws = store.stat(&webp);
    assert_eq!((ws.0, ws.1, ws.2, ws.3), (true, 2, 2, 3));
    let (wid, ww, wh, werr) = store.load(&webp, 1, 0);
    assert_eq!((ww, wh, werr), (1, 1, 0), "webp thumbnail");
    assert!(jid > 0 && wid > 0);
}

#[test]
fn draw_image_paints_the_retained_pixels() {
    let mut store = ImageStore::default();
    let (id, err) = store.create(1, 1, 0xff00_00ff);
    assert_eq!(err, 0);
    let mut frame = BuiWriter::new();
    frame.push(&Cmd::Clear { rgba: 0x0000_00ff });
    frame.draw_image(1, 1, 2, 2, id as u32);
    let cmds = binaric::bui::decode(&frame.finish()).unwrap();
    store.check_draws(&cmds).unwrap();
    let mut renderer = Renderer::with_database(font_database(FontMode::BuiltinOnly));
    let pixmap = renderer.render_with(&cmds, 4, 4, 1.0, &store).unwrap();
    let px = pixmap.pixel(2, 2).unwrap();
    assert_eq!((px.red(), px.green(), px.blue()), (255, 0, 0));
}

/// Loads a `w` x `h` image that is white where `white` says so and black elsewhere.
fn pattern(store: &mut ImageStore, w: u32, h: u32, white: impl Fn(u32, u32) -> bool) -> u32 {
    let mut rgba = Vec::new();
    for y in 0..h {
        for x in 0..w {
            let v = if white(x, y) { 255 } else { 0 };
            rgba.extend_from_slice(&[v, v, v, 255]);
        }
    }
    let (id, _, _, err) = store.load(&png_rgba(w, h, &rgba), 0, 0);
    assert_eq!(err, 0);
    id as u32
}

/// The grey levels of image `id` drawn at `w` x `h` on a canvas of that size.
fn drawn(renderer: &mut Renderer, store: &ImageStore, id: u32, w: u32, h: u32) -> Vec<u8> {
    let mut frame = BuiWriter::new();
    frame.draw_image(0, 0, w as _, h as _, id);
    let cmds = binaric::bui::decode(&frame.finish()).unwrap();
    let pixmap = renderer.render_with(&cmds, w, h, 1.0, store).unwrap();
    pixmap.data().iter().step_by(4).copied().collect()
}

#[test]
fn fine_patterns_drawn_small_average_to_grey() {
    let mut store = ImageStore::default();
    let mut renderer = Renderer::with_database(font_database(FontMode::BuiltinOnly));
    let checker = pattern(&mut store, 64, 64, |x, y| (x + y) % 2 == 0);
    let columns = pattern(&mut store, 64, 64, |x, _| x % 2 == 0);
    let rows = pattern(&mut store, 64, 64, |_, y| y % 2 == 0);
    let odd = pattern(&mut store, 101, 101, |x, y| (x + y) % 2 == 0);
    for (id, w, h) in [
        (checker, 16, 16),
        (checker, 7, 7),
        (columns, 16, 64),
        (rows, 64, 16),
        (odd, 25, 25),
    ] {
        let grey = drawn(&mut renderer, &store, id, w, h);
        assert!(
            grey.iter().all(|v| (124..=131).contains(v)),
            "image {id} at {w}x{h}: {grey:?}"
        );
    }
}

#[test]
fn drawing_at_full_size_is_exact() {
    let mut store = ImageStore::default();
    let mut renderer = Renderer::with_database(font_database(FontMode::BuiltinOnly));
    let white = |x: u32, y: u32| (x * 7 + y * 3) % 5 < 2;
    let id = pattern(&mut store, 16, 16, white);
    let before = store.retained_bytes();
    let expected: Vec<u8> = (0..16 * 16)
        .map(|i| if white(i % 16, i / 16) { 255 } else { 0 })
        .collect();
    assert_eq!(drawn(&mut renderer, &store, id, 16, 16), expected);
    assert_eq!(store.retained_bytes(), before, "no reduced copy");
}

#[test]
fn reduced_copies_share_the_image_budget() {
    let mut store = ImageStore::default();
    let mut renderer = Renderer::with_database(font_database(FontMode::BuiltinOnly));
    let id = pattern(&mut store, 64, 64, |x, _| x % 2 == 0);
    let full = 64 * 64 * 4;
    drawn(&mut renderer, &store, id, 16, 16);
    drawn(&mut renderer, &store, id, 16, 16);
    assert_eq!(store.retained_bytes(), full + 32 * 32 * 4, "cached once");

    // Drawing onto the image drops its stale copy.
    let mut frame = BuiWriter::new();
    frame.push(&Cmd::FillRect {
        x: 0,
        y: 0,
        w: 64,
        h: 64,
        radius: 0,
        rgba: 0xffff_ffff,
    });
    let cmds = binaric::bui::decode(&frame.finish()).unwrap();
    store.render_into(id.into(), &cmds, &mut renderer).unwrap();
    assert_eq!(store.retained_bytes(), full);
    let grey = drawn(&mut renderer, &store, id, 16, 16);
    assert!(grey.iter().all(|&v| v == 255));

    assert!(store.free(id.into()).0);
    assert_eq!(store.retained_bytes(), 0);

    // A cached copy never makes an image that fits fail to load.
    let (big, err) = store.create(4096, 2048, 0); // 32 MiB
    assert_eq!(err, 0);
    drawn(&mut renderer, &store, big as u32, 1024, 512); // caches 8 MiB
    assert_eq!(store.retained_bytes(), 40 << 20);
    let (_, err) = store.create(4096, 1792, 0); // 28 MiB
    assert_eq!(err, 0);
    assert_eq!(store.retained_bytes(), 60 << 20);
}

/// Decodes `ui_image_encode_png` output to straight RGBA.
fn decode_png(png: &[u8]) -> (u32, u32, Vec<u8>) {
    let mut reader = png::Decoder::new(std::io::Cursor::new(png))
        .read_info()
        .unwrap();
    let mut buf = vec![0; reader.output_buffer_size().unwrap()];
    let info = reader.next_frame(&mut buf).unwrap();
    assert_eq!(info.color_type, png::ColorType::Rgba);
    (info.width, info.height, buf)
}

#[test]
fn image_load_shrinking_far_averages_fine_detail() {
    // 2 px stripes loaded at 15/64 of their size. A 4-tap filter lands on two whites or two
    // blacks depending on the phase (moire); averaging every source pixel stays grey.
    let (w, h) = (64u32, 64u32);
    let mut rgba = Vec::new();
    for _y in 0..h {
        for x in 0..w {
            let v = if (x / 2) % 2 == 0 { 255 } else { 0 };
            rgba.extend([v, v, v, 255]);
        }
    }
    let mut store = ImageStore::default();
    let (id, lw, lh, err) = store.load(&png_rgba(w, h, &rgba), 15, 15);
    assert_eq!((lw, lh, err), (15, 15, 0));
    let (ok, png, _) = store.encode_png(id);
    assert!(ok);
    let (_, _, px) = decode_png(&png);
    for p in px.as_chunks::<4>().0 {
        assert!((104..=151).contains(&p[0]), "not an even grey: {p:?}");
        assert_eq!((p[0], p[0], 255), (p[1], p[2], p[3]));
    }
}

#[test]
fn image_load_shrinking_ignores_the_color_of_transparent_pixels() {
    // Opaque white beside fully transparent red, 4x1 down to 1x1.
    let rgba = [
        255, 255, 255, 255, 255, 0, 0, 0, 255, 255, 255, 255, 255, 0, 0, 0,
    ];
    let mut store = ImageStore::default();
    let (id, lw, lh, err) = store.load(&png_rgba(4, 1, &rgba), 1, 1);
    assert_eq!((lw, lh, err), (1, 1, 0));
    let (_, png, _) = store.encode_png(id);
    let (_, _, px) = decode_png(&png);
    assert_eq!(&px[..3], &[255, 255, 255], "transparent red bled in");
    assert!((127..=128).contains(&px[3]), "{px:?}");
}
