//! v0.21b retained window images (wire ops `191..=196`, UI_BEDROCK_v0.21.md):
//! probe, load, create, encode, free, offscreen render, and BUI1 `DrawImage`.

use binaric::bui::{BuiWriter, Cmd};
use binaric::bytecode::{compile_to_bytecode, vm_exec, BedrockExtOp};
use binaric::hash::{canonicalize_and_hash, CommittedProgram, HASH_FORMAT_VERSION};
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult, RecordingHost,
};
use binaric::ir::{BedrockId, CapLaw, EffectMask, ResourceId, Type, V021B_BEDROCKS};
use binaric::llvm::emit_llvm_module;
use binaric::os_host::OsHost;
use binaric::sexpr::parse_program;
use binaric::ui::{
    decode_png_rgba, encode_png_rgba, probe_image, RecordingImages, COLOR_RGBA8, EFBIG, EINVAL,
    ENOENT, FORMAT_JPEG, FORMAT_PNG, FORMAT_WEBP,
};
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EmbedHostArg, ResourceId as EmbedRes,
    SliceResolver, VmScratch, XipImage,
};

const FUEL: u64 = 1_000_000;
const ENOSYS: i64 = 38;

fn commit(src: &str) -> CommittedProgram {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}\n{src}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("check failed: {e}\n{src}"))
}

fn window() -> HostArg {
    HostArg::Cap(ResourceId::Window)
}

fn interp<H: HostEnv>(p: &CommittedProgram, args: &[HostArg], host: &mut H) -> Vec<HostResult> {
    exec_with_resolver(p, args.to_vec(), host, &EmptyResolver, FUEL).expect("interp")
}

fn birc<H: HostEnv>(p: &CommittedProgram, args: &[HostArg], host: &mut H) -> Vec<HostResult> {
    let image = compile_to_bytecode(p);
    vm_exec(&image, args.to_vec(), host, &EmptyResolver, FUEL).expect("BIRC")
}

fn both(
    p: &CommittedProgram,
    args: &[HostArg],
    host: &RecordingHost,
) -> (Vec<HostResult>, RecordingHost) {
    let (mut a, mut b) = (host.clone(), host.clone());
    let ra = interp(p, args, &mut a);
    let rb = birc(p, args, &mut b);
    assert_eq!(ra, rb, "interp != BIRC");
    assert_eq!(a.ui, b.ui, "interp != BIRC window log");
    (ra, a)
}

fn i(r: &HostResult) -> i64 {
    match r {
        HostResult::I64(v) => *v,
        other => panic!("not i64: {other:?}"),
    }
}

fn b(r: &HostResult) -> bool {
    match r {
        HostResult::Bool(v) => *v,
        other => panic!("not bool: {other:?}"),
    }
}

fn bytes(r: &HostResult) -> &[u8] {
    match r {
        HostResult::Bytes(v) => v,
        other => panic!("not bytes: {other:?}"),
    }
}

fn red_png() -> Vec<u8> {
    encode_png_rgba(2, 1, &[255, 0, 0, 255, 0, 255, 0, 255])
}

/// Minimal JPEG whose SOF0 says 3x2, 8-bit, 3 components. Pixels are not required for stat.
fn jpeg_header() -> Vec<u8> {
    let mut j = vec![0xff, 0xd8, 0xff, 0xc0, 0x00, 0x11, 8, 0, 2, 0, 3, 3];
    j.extend_from_slice(&[1, 0x11, 0, 2, 0x11, 0, 3, 0x11, 0, 0xff, 0xd9]);
    j
}

/// Minimal WebP VP8X header: 4x5, no alpha.
fn webp_header() -> Vec<u8> {
    let mut w = b"RIFF".to_vec();
    w.extend_from_slice(&22u32.to_le_bytes());
    w.extend_from_slice(b"WEBPVP8X");
    w.extend_from_slice(&10u32.to_le_bytes());
    w.extend_from_slice(&[0, 0, 0, 0]);
    w.extend_from_slice(&[3, 0, 0]); // width-1 = 3
    w.extend_from_slice(&[4, 0, 0]); // height-1 = 4
    w
}

fn draw_frame(id: u32) -> Vec<u8> {
    let mut w = BuiWriter::new();
    w.draw_image(0, 0, 2, 1, id);
    w.finish()
}

#[test]
fn contracts_are_additive_and_pinned() {
    assert_eq!(HASH_FORMAT_VERSION, 3);
    let expect = [
        (191, "ui_image_stat", "binaric.ui.image_stat/1"),
        (192, "ui_image_load", "binaric.ui.image_load/1"),
        (193, "ui_image_create", "binaric.ui.image_create/1"),
        (194, "ui_image_encode_png", "binaric.ui.image_encode_png/1"),
        (195, "ui_image_free", "binaric.ui.image_free/1"),
        (196, "ui_image_render", "binaric.ui.image_render/1"),
    ];
    for (id, (op, name, contract)) in V021B_BEDROCKS.into_iter().zip(expect) {
        assert_eq!(id.name(), name);
        assert_eq!(id.contract_id(), contract);
        assert_eq!(id.effect(), EffectMask::UI);
        assert_eq!(id.cap_law(), CapLaw::Preserve);
        assert_eq!(id.input_types()[0], Type::Cap(ResourceId::Window));
        assert_eq!(id.output_types()[0], Type::Cap(ResourceId::Window));
        assert_eq!(BedrockExtOp::from_bedrock_id(id).map(|o| o as u8), Some(op));
        assert_eq!(
            BedrockExtOp::from_u8(op).map(|o| o.to_bedrock_id()),
            Some(id)
        );
        assert!(BedrockId::ALL.contains(&id));
    }
    assert_eq!(BedrockExtOp::from_u8(197), None);
}

#[test]
fn header_probe_reads_formats_without_pixels() {
    let png = red_png();
    let info = probe_image(&png).unwrap();
    assert_eq!(
        (info.w, info.h, info.format, info.color_kind),
        (2, 1, FORMAT_PNG, COLOR_RGBA8)
    );
    let jpeg = probe_image(&jpeg_header()).unwrap();
    assert_eq!((jpeg.w, jpeg.h, jpeg.format), (3, 2, FORMAT_JPEG));
    let webp = probe_image(&webp_header()).unwrap();
    assert_eq!((webp.w, webp.h, webp.format), (4, 5, FORMAT_WEBP));
    assert_eq!(probe_image(b"not an image"), Err(EINVAL));
    let decoded = decode_png_rgba(&png).unwrap();
    assert_eq!(&decoded[..4], &[255, 0, 0, 255]);
}

const CREATE: &str = r#"(program [ui] ((%w (cap window))) -> ((cap window) i64 i64 bool bytes i64 bool i64)
  ((%w1 %id %err) (bedrock ui_image_create %w 2 1 4278190335))
  ((%w2 %ok %png %eerr) (bedrock ui_image_encode_png %w1 %id))
  ((%w3 %fok %ferr) (bedrock ui_image_free %w2 %id))
  (results %w3 %id %err %ok %png %eerr %fok %ferr))"#;

#[test]
fn create_encode_and_free_agree_across_engines() {
    let p = commit(CREATE);
    let (r, host) = both(&p, &[window()], &RecordingHost::default());
    assert_eq!(r[0], HostResult::Cap(ResourceId::Window));
    assert!(i(&r[1]) > 0);
    assert_eq!(i(&r[2]), 0);
    assert!(b(&r[3]));
    assert_eq!(i(&r[5]), 0);
    assert!(b(&r[6]));
    assert_eq!(i(&r[7]), 0);
    let png = bytes(&r[4]);
    let info = probe_image(png).unwrap();
    assert_eq!((info.w, info.h, info.format), (2, 1, FORMAT_PNG));
    let rgba = decode_png_rgba(png).unwrap();
    // 0xFF0000FF, twice.
    assert_eq!(rgba, [255, 0, 0, 255, 255, 0, 0, 255]);
    assert!(!host.ui.images.contains(i(&r[1]) as u32));
}

const STAT_LOAD: &str = r#"(program [ui] ((%w (cap window)) (%data bytes)) -> ((cap window) bool i64 i64 i64 i64 i64 i64 i64 i64 i64)
  ((%w1 %ok %wdt %hgt %fmt %ck %err) (bedrock ui_image_stat %w %data))
  ((%w2 %id %lw %lh %lerr) (bedrock ui_image_load %w1 %data 1 0))
  (results %w2 %ok %wdt %hgt %fmt %ck %err %id %lw %lh %lerr))"#;

#[test]
fn stat_and_load_agree_and_downscale() {
    let p = commit(STAT_LOAD);
    let png = red_png();
    let (r, host) = both(
        &p,
        &[window(), HostArg::Bytes(png)],
        &RecordingHost::default(),
    );
    assert!(b(&r[1]));
    assert_eq!(
        (i(&r[2]), i(&r[3]), i(&r[4]), i(&r[5]), i(&r[6])),
        (2, 1, FORMAT_PNG, COLOR_RGBA8, 0)
    );
    assert!(i(&r[7]) > 0);
    // max_w 1 fits the width; height follows, never upscaled.
    assert_eq!((i(&r[8]), i(&r[9]), i(&r[10])), (1, 1, 0));
    assert!(host.ui.images.contains(i(&r[7]) as u32));
}

const PRESENT_DRAW: &str = r#"(program [ui] ((%w (cap window)) (%frame bytes)) -> ((cap window) bool i64)
  ((%w1 %ok %err) (bedrock ui_present %w %frame))
  (results %w1 %ok %err))"#;

#[test]
fn present_rejects_an_unknown_image_and_draws_nothing() {
    let p = commit(PRESENT_DRAW);
    let frame = draw_frame(1);
    let (r, host) = both(
        &p,
        &[window(), HostArg::Bytes(frame)],
        &RecordingHost::default(),
    );
    assert!(!b(&r[1]));
    assert_eq!(i(&r[2]), ENOENT);
    assert!(host.ui.frames.is_empty());
}

const RENDER: &str = r#"(program [ui] ((%w (cap window)) (%frame bytes)) -> ((cap window) i64 bool i64 bool i64)
  ((%w1 %id %err) (bedrock ui_image_create %w 4 4 255))
  ((%w2 %ok %rerr) (bedrock ui_image_render %w1 %id %frame))
  ((%w3 %sok %serr) (bedrock ui_image_render %w2 %id %frame))
  (results %w3 %id %ok %rerr %sok %serr))"#;

#[test]
fn render_rejects_self_draw_and_records_a_good_frame() {
    let mut clear = BuiWriter::new();
    clear.push(&Cmd::Clear { rgba: 0x0000_ffff });
    let good = clear.finish();
    let p = commit(RENDER);
    // First render uses the good frame passed as the program... the program takes one frame.
    // Self-draw is a second program below.
    let (r, host) = both(
        &p,
        &[window(), HostArg::Bytes(good.clone())],
        &RecordingHost::default(),
    );
    assert!(b(&r[2]));
    assert_eq!(i(&r[3]), 0);
    assert_eq!(host.ui.images.renders.len(), 2);
    assert_eq!(host.ui.images.renders[0].1, good);

    let self_draw = r#"(program [ui] ((%w (cap window)) (%frame bytes)) -> ((cap window) bool i64)
  ((%w1 %id %err) (bedrock ui_image_create %w 2 2 255))
  ((%w2 %ok %rerr) (bedrock ui_image_render %w1 %id %frame))
  (results %w2 %ok %rerr))"#;
    let p = commit(self_draw);
    let (r, host) = both(
        &p,
        &[window(), HostArg::Bytes(draw_frame(1))],
        &RecordingHost::default(),
    );
    assert!(!b(&r[1]));
    assert_eq!(i(&r[2]), EINVAL);
    assert!(host.ui.images.renders.is_empty());
}

#[test]
fn bad_sizes_and_missing_ids_fail_closed() {
    let mut images = RecordingImages::default();
    assert_eq!(images.create(0, 4, 0), (0, EINVAL));
    assert_eq!(images.create(4, 4097, 0), (0, EINVAL));
    assert_eq!(images.free(1), (false, ENOENT));
    assert_eq!(images.encode_png(1), (false, Vec::new(), ENOENT));
    let mut huge = red_png();
    // IHDR width lives at bytes 16..20. 20000 exceeds the 16384 source cap.
    huge[16..20].copy_from_slice(&20_000u32.to_be_bytes());
    assert_eq!(images.load(&huge, 0, 0).3, EFBIG);
    assert_eq!(images.load(&jpeg_header(), 0, 0).3, EINVAL);
    let big = vec![0u8; binaric::ui::MAX_IMAGE_INPUT + 1];
    assert_eq!(images.stat(&big).5, EFBIG);
}

#[test]
fn hosts_without_a_window_answer_enosys() {
    let p = commit(CREATE);
    let r = interp(&p, &[window()], &mut OsHost::new());
    assert_eq!(i(&r[1]), 0);
    assert_eq!(i(&r[2]), ENOSYS);
    assert!(!b(&r[3]));
    assert_eq!(i(&r[5]), ENOSYS);
}

struct NoHost;
impl EmbedHost for NoHost {
    fn stdout_write(&mut self, _msg: &str) {}
    fn kv_get(&mut self, _key: &str) -> i64 {
        0
    }
    fn kv_put(&mut self, _key: &str, _val: i64) {}
    fn clock_now_ms(&mut self) -> i64 {
        0
    }
}

#[test]
fn embed_vm_answers_enosys_for_image_ops() {
    let bytes_img = compile_to_bytecode(&commit(CREATE)).to_exec_bytes();
    let xip = XipImage::validate(&bytes_img, u64::MAX).expect("valid image");
    let args = [EmbedHostArg::Cap(EmbedRes::Window)];
    let mut scratch: VmScratch<256, 16384> = VmScratch::new();
    let outs = embed_vm_exec(
        &xip,
        &args,
        &mut NoHost,
        &SliceResolver(&[]),
        &mut scratch,
        FUEL,
    )
    .expect("embed VM");
    let r = binaric::embed_demo::embed_outputs_to_host(&xip, &outs).expect("outputs");
    assert_eq!(r[0], HostResult::Cap(ResourceId::Window));
    assert_eq!(i(&r[1]), 0);
    assert_eq!(i(&r[2]), ENOSYS);
    assert!(!b(&r[3]));
    assert!(bytes(&r[4]).is_empty());
    assert_eq!(i(&r[5]), ENOSYS);
}

#[test]
fn native_codegen_refuses_image_ops() {
    let err = emit_llvm_module(&commit(CREATE), &EmptyResolver)
        .expect_err("no native window")
        .to_string();
    assert!(
        err.contains("UI apps run as .bnr bundles inside binaric-ui"),
        "{err}"
    );
}

#[test]
fn malformed_draw_image_is_einval_before_the_host() {
    let p = commit(PRESENT_DRAW);
    let bad = [window(), HostArg::Bytes(b"BUI1\x09".to_vec())];
    let r = interp(&p, &bad, &mut RecordingHost::default());
    assert!(!b(&r[1]));
    assert_eq!(i(&r[2]), EINVAL);
}
