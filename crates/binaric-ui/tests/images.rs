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
