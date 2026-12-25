//! v0.24 (UI_BEDROCK_v0.21.md §12, BEDROCK_CONTRACTS.md): pure `inflate_raw` on every engine, and
//! the window ops `ui_font_load`, `ui_font_free`, `ui_font_metrics` and `ui_set_fullscreen` on
//! the recording host, the windowless hosts and the embedded VM.

use binaric::bui::{decode, BuiWriter, Cmd};
use binaric::bytecode::{compile_to_bytecode, vm_exec, BedrockExtOp};
use binaric::hash::{canonicalize_and_hash, CommittedProgram, HASH_FORMAT_VERSION};
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult, RecordingHost,
};
use binaric::ir::{BedrockId, CapLaw, EffectMask, ResourceId, Type, V024_BEDROCKS};
use binaric::llvm::{compile_to_native, emit_llvm_module};
use binaric::os_host::OsHost;
use binaric::sexpr::{parse_program, print_program};
use binaric::ui::{
    FontTable, Key, UiEvent, EACCES, EINVAL, ENOBUFS, ENOENT, ENOMEM, MAX_FONTS, MAX_FONT_BYTES,
    MAX_FONT_INPUT,
};
use binaric_embed::{
    bui_frame_errno, vm_exec as embed_vm_exec, EmbedHost, HostArg as EmbedHostArg,
    ResourceId as EmbedRes, SliceResolver, VmScratch, XipImage,
};
use std::path::{Path, PathBuf};
use std::process::Command;

const FUEL: u64 = 1_000_000;
const EFBIG: i64 = 27;
const ENOSYS: i64 = 38;
const MIB64: i64 = 64 * 1024 * 1024;
const SANS: &[u8] = include_bytes!("../crates/binaric-ui/fonts/sans.ttf");

fn commit(src: &str) -> CommittedProgram {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}\n{src}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("check failed: {e}\n{src}"))
}

fn window() -> HostArg {
    HostArg::Cap(ResourceId::Window)
}

fn bytes(v: &[u8]) -> HostArg {
    HostArg::Bytes(v.to_vec())
}

/// Runs on the interpreter and the BIRC VM against equal hosts and checks they agree.
fn both<H: HostEnv>(
    p: &CommittedProgram,
    args: &[HostArg],
    host: impl Fn() -> H,
) -> (Vec<HostResult>, H) {
    let (mut a, mut b) = (host(), host());
    let ra = exec_with_resolver(p, args.to_vec(), &mut a, &EmptyResolver, FUEL).expect("interp");
    let image = compile_to_bytecode(p);
    let rb = vm_exec(&image, args.to_vec(), &mut b, &EmptyResolver, FUEL).expect("BIRC");
    assert_eq!(ra, rb, "interp != BIRC");
    (ra, a)
}

fn recorded(
    p: &CommittedProgram,
    args: &[HostArg],
    host: &RecordingHost,
) -> (Vec<HostResult>, RecordingHost) {
    both(p, args, || host.clone())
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

fn embed(p: &CommittedProgram, args: &[EmbedHostArg<'_>]) -> Vec<HostResult> {
    let image = compile_to_bytecode(p).to_exec_bytes();
    let xip = XipImage::validate(&image, u64::MAX).expect("valid image");
    let mut scratch: VmScratch<256, 16384> = VmScratch::new();
    let outs = embed_vm_exec(
        &xip,
        args,
        &mut NoHost,
        &SliceResolver(&[]),
        &mut scratch,
        FUEL,
    )
    .expect("embed VM");
    binaric::embed_demo::embed_outputs_to_host(&xip, &outs).expect("outputs")
}

/// Results without the window, as integers.
fn ints(r: &[HostResult]) -> Vec<i64> {
    r.iter()
        .filter_map(|r| match r {
            HostResult::I64(v) => Some(*v),
            HostResult::Bool(v) => Some(i64::from(*v)),
            HostResult::Cap(_) => None,
            other => panic!("not a number: {other:?}"),
        })
        .collect()
}

fn text(font_id: u16) -> Cmd {
    Cmd::DrawText {
        x: 0,
        y: 0,
        max_w: 0,
        font_id,
        size_px: 16,
        rgba: 0xffff_ffff,
        text: "hi".to_string(),
    }
}

fn frame(cmds: &[Cmd]) -> Vec<u8> {
    let mut w = BuiWriter::new();
    for cmd in cmds {
        w.push(cmd);
    }
    w.finish()
}

// ---- contracts --------------------------------------------------------------

#[test]
fn contracts_are_additive_and_pinned() {
    assert_eq!(HASH_FORMAT_VERSION, 3);
    let w = || Type::Cap(ResourceId::Window);
    let (int, boolean, blob) = (|| Type::I64, || Type::Bool, || Type::Bytes);
    let rows = [
        (
            203,
            "inflate_raw",
            "binaric.compress.inflate_raw/1",
            vec![blob(), int()],
            vec![boolean(), blob(), int()],
        ),
        (
            204,
            "ui_font_load",
            "binaric.ui.font_load/1",
            vec![w(), blob(), int()],
            vec![w(), int(), int()],
        ),
        (
            205,
            "ui_font_free",
            "binaric.ui.font_free/1",
            vec![w(), int()],
            vec![w(), boolean(), int()],
        ),
        (
            206,
            "ui_font_metrics",
            "binaric.ui.font_metrics/1",
            vec![w(), int(), int()],
            vec![w(), boolean(), int(), int(), int(), int(), int(), int()],
        ),
        (
            207,
            "ui_set_fullscreen",
            "binaric.ui.set_fullscreen/1",
            vec![w(), boolean()],
            vec![w(), boolean(), int()],
        ),
    ];
    for (id, (op, name, contract, inputs, outputs)) in V024_BEDROCKS.into_iter().zip(rows) {
        assert_eq!(id.name(), name);
        assert_eq!(id.contract_id(), contract);
        assert_eq!(id.input_types(), inputs, "{name}");
        assert_eq!(id.output_types(), outputs, "{name}");
        assert_eq!(id.cap_law(), CapLaw::Preserve);
        let effect = if id == BedrockId::InflateRaw {
            EffectMask::PURE
        } else {
            EffectMask::UI
        };
        assert_eq!(id.effect(), effect);
        assert!(!id.cnsa2_rejects());
        id.verify_cap_law();
        assert_eq!(BedrockExtOp::from_bedrock_id(id).map(|o| o as u8), Some(op));
        assert_eq!(
            BedrockExtOp::from_u8(op).map(|o| o.to_bedrock_id()),
            Some(id)
        );
        assert!(BedrockId::ALL.contains(&id));
    }
    for src in [INFLATE, FONT_LIFE, METRICS, FULLSCREEN] {
        let p = commit(src);
        assert_eq!(commit(&print_program(&p.program)).hash, p.hash);
    }
}

// ---- inflate_raw ------------------------------------------------------------

const INFLATE: &str = r#"(program [] ((%d bytes) (%m i64)) -> (bool bytes i64)
  ((%ok %out %err) (bedrock inflate_raw %d %m))
  (results %ok %out %err))"#;

/// A ZIP archive written by Python's `zipfile`: `word/document.xml`, method 8.
const ZIP: &[u8] = b"\
    \x50\x4b\x03\x04\x14\x00\x00\x00\x08\x00\x00\x00\x21\x5c\x15\x98\
    \x83\x16\x72\x00\x00\x00\x51\x02\x00\x00\x11\x00\x00\x00\x77\x6f\
    \x72\x64\x2f\x64\x6f\x63\x75\x6d\x65\x6e\x74\x2e\x78\x6d\x6c\xb3\
    \xb1\xaf\xc8\xcd\x51\x28\x4b\x2d\x2a\xce\xcc\xcf\xb3\x55\x32\xd4\
    \x33\x50\xb2\xb7\xb3\x29\xb7\x4a\xc9\x4f\x2e\xcd\x4d\xcd\x2b\x01\
    \xb1\x93\xf2\x53\x2a\x41\x74\x01\x88\x28\x02\x11\x25\x76\x01\x89\
    \x45\x89\xe9\x45\x89\x05\x19\x0a\x06\x36\xfa\x20\x01\x10\x59\x04\
    \x26\x0b\x70\xab\x35\x24\x41\xad\x11\x09\x6a\x8d\x49\x50\x6b\x42\
    \x82\x5a\x53\x12\xd4\x9a\x91\xa0\xd6\x9c\x04\xb5\x16\x24\xa8\xb5\
    \x24\x25\x2e\x48\x8a\x38\x6c\x31\xa7\x0f\x4b\x1a\xfa\x48\xe9\x05\
    \x00\x50\x4b\x01\x02\x14\x03\x14\x00\x00\x00\x08\x00\x00\x00\x21\
    \x5c\x15\x98\x83\x16\x72\x00\x00\x00\x51\x02\x00\x00\x11\x00\x00\
    \x00\x00\x00\x00\x00\x00\x00\x00\x00\x80\x01\x00\x00\x00\x00\x77\
    \x6f\x72\x64\x2f\x64\x6f\x63\x75\x6d\x65\x6e\x74\x2e\x78\x6d\x6c\
    \x50\x4b\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00\x3f\x00\x00\x00\
    \xa1\x00\x00\x00\x00\x00\
    ";

/// The document in [`ZIP`].
fn document() -> Vec<u8> {
    let paragraphs: String = (0..12)
        .map(|n| format!("<w:p><w:r><w:t>Paragraph {n}</w:t></w:r></w:p>"))
        .collect();
    format!("<?xml version=\"1.0\"?><w:document><w:body>{paragraphs}</w:body></w:document>")
        .into_bytes()
}

/// The raw stream of the first member, found through its local header.
fn zip_member(zip: &[u8]) -> &[u8] {
    let u16_at = |at: usize| usize::from(u16::from_le_bytes([zip[at], zip[at + 1]]));
    assert_eq!(&zip[..4], b"PK\x03\x04");
    assert_eq!(u16_at(8), 8, "deflate");
    let start = 30 + u16_at(26) + u16_at(28);
    &zip[start..start + u16_at(18)]
}

/// `(ok, out, err)`.
type Inflated = (bool, Vec<u8>, i64);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("binaric_p45_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hex_bytes(v: &[u8]) -> String {
    let hex: String = v.iter().map(|x| format!("{x:02x}")).collect();
    format!("#x\"{hex}\"")
}

fn native(elf: &Path, data: &[u8], max_out: i64) -> String {
    let out = Command::new(elf)
        .args([hex_bytes(data), max_out.to_string()])
        .output()
        .expect("run elf");
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn inflate_raw_agrees_on_every_engine() {
    let p = commit(INFLATE);
    let dir = TempDir::new();
    let elf = dir.0.join("inflate");
    compile_to_native(&p, &EmptyResolver, &elf).expect("native");

    let doc = document();
    let member = zip_member(ZIP);
    let n = doc.len() as i64;
    let stored = b"\x01\x05\x00\xfa\xffhello";
    // `a` and nine more by an overlapping match, fixed Huffman.
    let fixed = b"\x4b\x4c\x84\x01\x00";
    let mut trailing = member.to_vec();
    trailing.push(0);
    let bad = |errno| (false, Vec::new(), errno);
    let good = |v: &[u8]| (true, v.to_vec(), 0);
    let cases: Vec<(&str, &[u8], i64, Inflated)> = vec![
        ("zip member", member, 1 << 20, good(&doc)),
        ("exact cap", member, n, good(&doc)),
        ("one under", member, n - 1, bad(EFBIG)),
        ("zero cap", member, 0, bad(EFBIG)),
        ("stored", stored, 5, good(b"hello")),
        ("fixed", fixed, 100, good(b"aaaaaaaaaa")),
        ("empty output", b"\x03\x00", 0, good(b"")),
        ("largest cap", b"\x03\x00", MIB64, good(b"")),
        ("cap over 64 MiB", b"\x03\x00", MIB64 + 1, bad(EINVAL)),
        ("negative cap", b"\x03\x00", -1, bad(EINVAL)),
        ("no stream", b"", 100, bad(EINVAL)),
        (
            "truncated",
            &member[..member.len() - 1],
            1 << 20,
            bad(EINVAL),
        ),
        (
            "cut in half",
            &member[..member.len() / 2],
            1 << 20,
            bad(EINVAL),
        ),
        ("trailing byte", &trailing, 1 << 20, bad(EINVAL)),
        ("whole archive", ZIP, 1 << 20, bad(EINVAL)),
        ("reserved block type", b"\x07", 100, bad(EINVAL)),
        (
            "stored length mismatch",
            b"\x01\x05\x00\xfa\xfehello",
            100,
            bad(EINVAL),
        ),
    ];
    for (name, data, max_out, (ok, out, err)) in cases {
        let want = [
            HostResult::Bool(ok),
            HostResult::Bytes(out.clone()),
            HostResult::I64(err),
        ];
        let args = [bytes(data), HostArg::I64(max_out)];
        assert_eq!(both(&p, &args, RecordingHost::default).0, want, "{name}");
        let args = [EmbedHostArg::Bytes(data), EmbedHostArg::I64(max_out)];
        assert_eq!(embed(&p, &args), want, "{name}: embed");
        assert_eq!(
            native(&elf, data, max_out),
            format!("{ok}\n{}\n{err}\n", hex_bytes(&out)),
            "{name}: native"
        );
    }
}

// ---- fonts ------------------------------------------------------------------

const FONT_LIFE: &str = r#"(program [ui] ((%w (cap window)) (%font bytes) (%face i64) (%frame bytes)) -> ((cap window) i64 i64 i64 i64 bool i64 bool i64 bool i64 bool i64 i64 i64)
  ((%w1 %id %lerr) (bedrock ui_font_load %w %font %face))
  ((%w2 %tw %th) (bedrock ui_measure_text %w1 %id 10 0 "hello"))
  ((%w3 %pok %perr) (bedrock ui_present %w2 %frame))
  ((%w4 %fok %ferr) (bedrock ui_font_free %w3 %id))
  ((%w5 %gok %gerr) (bedrock ui_font_free %w4 %id))
  ((%w6 %qok %qerr) (bedrock ui_present %w5 %frame))
  ((%w7 %uw %uh) (bedrock ui_measure_text %w6 %id 10 0 "hello"))
  (results %w7 %id %lerr %tw %th %pok %perr %fok %ferr %gok %gerr %qok %qerr %uw %uh))"#;

#[test]
fn a_font_lives_from_load_to_free() {
    let p = commit(FONT_LIFE);
    let shown = frame(&[text(0), text(3)]);
    let args = [window(), bytes(SANS), HostArg::I64(0), bytes(&shown)];
    let (r, host) = recorded(&p, &args, &RecordingHost::default());
    assert_eq!(
        ints(&r),
        // id 3; 5 chars of 6 px, one line; shown; freed; not twice; frame refused; no size.
        [3, 0, 30, 12, 1, 0, 1, 0, 0, ENOENT, 0, ENOENT, 0, 0]
    );
    assert_eq!(host.ui.frames, [shown], "the second frame was not drawn");
}

const LOAD: &str = r#"(program [ui] ((%w (cap window)) (%font bytes) (%face i64)) -> ((cap window) i64 i64)
  ((%w1 %id %err) (bedrock ui_font_load %w %font %face))
  (results %w1 %id %err))"#;

#[test]
fn bad_font_files_and_limits_fail_closed() {
    let p = commit(LOAD);
    let load = |data: &[u8], face: i64, host: &RecordingHost| {
        let (r, host) = recorded(&p, &[window(), bytes(data), HostArg::I64(face)], host);
        (ints(&r), host)
    };
    let fresh = RecordingHost::default();
    let cases: [(&[u8], i64, i64); 7] = [
        (b"", 0, EINVAL),
        (b"not a font at all", 0, EINVAL),
        (&SANS[..40], 0, EINVAL),
        (SANS, 1, EINVAL),
        (SANS, -1, EINVAL),
        (SANS, i64::MAX, EINVAL),
        (&vec![0; MAX_FONT_INPUT + 1], 0, EFBIG),
    ];
    for (data, face, errno) in cases {
        let (got, host) = load(data, face, &fresh);
        assert_eq!(got, [0, errno]);
        assert_eq!(host.ui.fonts, fresh.ui.fonts, "nothing retained");
    }

    // Sixty-four live fonts, then none until one is freed; its id does not come back.
    let mut host = fresh.clone();
    for id in 3..3 + MAX_FONTS as i64 {
        assert_eq!(host.ui.fonts.load(SANS, 0), (id, 0));
    }
    let (got, mut host) = load(SANS, 0, &host);
    assert_eq!(got, [0, ENOMEM]);
    assert_eq!(host.ui.fonts.free(10), (true, 0));
    assert_eq!(load(SANS, 0, &host).0, [3 + MAX_FONTS as i64, 0]);

    // Four 8 MiB fonts fill the byte budget.
    let mut big = SANS.to_vec();
    big.resize(MAX_FONT_INPUT, 0);
    let mut host = fresh;
    for id in 3..3 + (MAX_FONT_BYTES / MAX_FONT_INPUT) as i64 {
        assert_eq!(host.ui.fonts.load(&big, 0), (id, 0));
    }
    let (got, mut host) = load(SANS, 0, &host);
    assert_eq!(got, [0, ENOBUFS]);
    assert_eq!(host.ui.fonts.free(3), (true, 0));
    assert_eq!(load(SANS, 0, &host).0, [7, 0]);
}

#[test]
fn font_ids_run_out_instead_of_wrapping() {
    let mut table = FontTable::<()>::default();
    for id in 3..=u16::MAX {
        assert_eq!(table.insert(1, ()), Ok(id));
        assert_eq!(table.remove(id.into()), Ok(()));
    }
    assert_eq!(table.insert(1, ()), Err(ENOMEM));
    assert!(table.contains(2) && !table.contains(3));
}

const FREE: &str = r#"(program [ui] ((%w (cap window)) (%id i64)) -> ((cap window) bool i64)
  ((%w1 %ok %err) (bedrock ui_font_free %w %id))
  (results %w1 %ok %err))"#;

#[test]
fn built_in_fonts_cannot_be_freed() {
    let p = commit(FREE);
    let cases = [
        (0, EINVAL),
        (1, EINVAL),
        (2, EINVAL),
        (3, ENOENT),
        (-1, ENOENT),
        (65_536 + 3, ENOENT),
        (i64::MIN, ENOENT),
    ];
    for (id, errno) in cases {
        let (r, _) = recorded(&p, &[window(), HostArg::I64(id)], &RecordingHost::default());
        assert_eq!(ints(&r), [0, errno], "{id}");
    }
}

/// One unknown font anywhere rejects the whole frame, on the window and into an image.
#[test]
fn unknown_fonts_reject_the_whole_frame() {
    let p = commit(
        r#"(program [ui] ((%w (cap window)) (%frame bytes)) -> ((cap window) bool i64 bool i64)
  ((%w1 %ok %err) (bedrock ui_present %w %frame))
  ((%w2 %img %cerr) (bedrock ui_image_create %w1 4 4 255))
  ((%w3 %rok %rerr) (bedrock ui_image_render %w2 %img %frame))
  (results %w3 %ok %err %rok %rerr))"#,
    );
    let clear = Cmd::Clear { rgba: 0xff };
    for (font, want) in [
        (2, [1, 0, 1, 0]),
        (3, [0, ENOENT, 0, ENOENT]),
        (u16::MAX, [0, ENOENT, 0, ENOENT]),
    ] {
        let data = frame(&[clear.clone(), text(0), text(font)]);
        let args = [window(), bytes(&data)];
        let (r, host) = recorded(&p, &args, &RecordingHost::default());
        assert_eq!(ints(&r), want, "font {font}");
        assert_eq!(host.ui.frames.len(), usize::from(want[0] == 1));
    }
}

const METRICS: &str = r#"(program [ui] ((%w (cap window)) (%id i64) (%size i64)) -> ((cap window) bool i64 i64 i64 i64 i64 i64)
  ((%w1 %ok %asc %desc %line %uy %upx %err) (bedrock ui_font_metrics %w %id %size))
  (results %w1 %ok %asc %desc %line %uy %upx %err))"#;

#[test]
fn metrics_are_deterministic_and_checked() {
    let p = commit(METRICS);
    let mut host = RecordingHost::default();
    assert_eq!(host.ui.fonts.load(SANS, 0), (3, 0));
    let get = |id: i64, size: i64| {
        let args = [window(), HostArg::I64(id), HostArg::I64(size)];
        ints(&recorded(&p, &args, &host).0)
    };
    for id in 0..=3 {
        assert_eq!(get(id, 40), [1, 40_000, 8_000, 48_000, 44_000, 2_000, 0]);
        assert_eq!(get(id, 1), [1, 1_000, 1_000, 2_000, 2_000, 1_000, 0]);
        assert_eq!(get(id, 512)[6], 0);
        for size in [0, -1, 513, i64::MAX, 65_536 + 16] {
            assert_eq!(get(id, size), [0, 0, 0, 0, 0, 0, EINVAL]);
        }
    }
    for id in [4, -1, 65_536, i64::MIN] {
        assert_eq!(get(id, 16), [0, 0, 0, 0, 0, 0, ENOENT]);
    }
    assert_eq!(get(4, 0)[6], EINVAL, "the size is checked first");
}

// ---- keys and fullscreen ----------------------------------------------------

#[test]
fn named_keys_have_pinned_codes_and_names() {
    let names = [
        "PageUp", "PageDown", "Home", "End", "Insert", "Delete", "F1", "F2", "F3", "F4", "F5",
        "F6", "F7", "F8", "F9", "F10", "F11", "F12",
    ];
    let p = commit(
        r#"(program [ui] ((%w (cap window))) -> ((cap window) i64 i64 i64 i64 str)
  ((%w1 %kind %a %b %c %text) (bedrock ui_poll_event %w 0))
  (results %w1 %kind %a %b %c %text))"#,
    );
    for (code, name) in (0x11_0004..=0x11_0015).zip(names) {
        let key = Key::from_name(name).unwrap_or_else(|| panic!("no key {name}"));
        assert!(char::from_u32(code).is_none(), "never a character");
        for down in [true, false] {
            let mut host = RecordingHost::default();
            let event = if down {
                UiEvent::KeyDown {
                    key,
                    modifiers: 2,
                    repeat: false,
                }
            } else {
                UiEvent::KeyUp { key, modifiers: 2 }
            };
            host.ui.events.push_back(event);
            let (r, _) = recorded(&p, &[window()], &host);
            assert_eq!(r[2], HostResult::I64(code.into()), "{name}");
            assert_eq!(r[3], HostResult::I64(2));
            assert_eq!(r[5], HostResult::Str(name.to_string()));
        }
    }
    assert_eq!(Key::from_name("F13"), None);
    assert_eq!(Key::NAMED.len(), 26);
}

const FULLSCREEN: &str = r#"(program [ui] ((%w (cap window)) (%on bool)) -> ((cap window) bool i64)
  ((%w1 %ok %err) (bedrock ui_set_fullscreen %w %on))
  (results %w1 %ok %err))"#;

#[test]
fn fullscreen_needs_a_grant_to_enter_but_not_to_leave() {
    let p = commit(FULLSCREEN);
    for (granted, on, want) in [
        (false, true, [0, EACCES]),
        (false, false, [1, 0]),
        (true, true, [1, 0]),
        (true, false, [1, 0]),
    ] {
        let mut host = RecordingHost::default();
        host.ui.allow_fullscreen = granted;
        host.ui.fullscreen = granted && !on;
        let (r, host) = recorded(&p, &[window(), HostArg::Bool(on)], &host);
        assert_eq!(ints(&r), want);
        assert_eq!(host.ui.fullscreen, granted && on);
    }
}

// ---- hosts without a window -------------------------------------------------

#[test]
fn windowless_hosts_check_the_request_then_answer_enosys() {
    let load = commit(LOAD);
    let huge = vec![0; MAX_FONT_INPUT + 1];
    let loads: [(&[u8], i64, i64); 4] = [
        (SANS, 0, ENOSYS),
        (b"not a font", 0, ENOSYS),
        (SANS, -1, EINVAL),
        (&huge, 0, EFBIG),
    ];
    for (data, face, errno) in loads {
        let args = [window(), bytes(data), HostArg::I64(face)];
        assert_eq!(ints(&both(&load, &args, OsHost::new).0), [0, errno]);
    }
    // Program arguments of the embedded VM share a 64 KiB arena.
    for (data, face, errno) in [(&SANS[..40], 0, ENOSYS), (&SANS[..40], -1, EINVAL)] {
        let args = [
            EmbedHostArg::Cap(EmbedRes::Window),
            EmbedHostArg::Bytes(data),
            EmbedHostArg::I64(face),
        ];
        assert_eq!(ints(&embed(&load, &args)), [0, errno], "embed");
    }

    let free = commit(FREE);
    for (id, errno) in [(0, EINVAL), (2, EINVAL), (3, ENOSYS), (-1, ENOSYS)] {
        let args = [window(), HostArg::I64(id)];
        assert_eq!(ints(&both(&free, &args, OsHost::new).0), [0, errno]);
        let args = [EmbedHostArg::Cap(EmbedRes::Window), EmbedHostArg::I64(id)];
        assert_eq!(ints(&embed(&free, &args)), [0, errno], "embed");
    }

    let metrics = commit(METRICS);
    for (size, errno) in [(0, EINVAL), (513, EINVAL), (1, ENOSYS), (512, ENOSYS)] {
        let want = [0, 0, 0, 0, 0, 0, errno];
        let args = [window(), HostArg::I64(0), HostArg::I64(size)];
        assert_eq!(ints(&both(&metrics, &args, OsHost::new).0), want);
        let args = [
            EmbedHostArg::Cap(EmbedRes::Window),
            EmbedHostArg::I64(0),
            EmbedHostArg::I64(size),
        ];
        assert_eq!(ints(&embed(&metrics, &args)), want, "embed");
    }

    let fullscreen = commit(FULLSCREEN);
    for on in [true, false] {
        let args = [window(), HostArg::Bool(on)];
        assert_eq!(ints(&both(&fullscreen, &args, OsHost::new).0), [0, ENOSYS]);
        let args = [EmbedHostArg::Cap(EmbedRes::Window), EmbedHostArg::Bool(on)];
        assert_eq!(ints(&embed(&fullscreen, &args)), [0, ENOSYS], "embed");
    }

    // A malformed frame is told from a missing window; any font id is well formed.
    let present = commit(
        r#"(program [ui] ((%w (cap window)) (%frame bytes)) -> ((cap window) bool i64)
  ((%w1 %ok %err) (bedrock ui_present %w %frame))
  (results %w1 %ok %err))"#,
    );
    let named = frame(&[text(u16::MAX)]);
    let frames: [(&[u8], i64); 2] = [(&named, ENOSYS), (b"BUI1\x7f", EINVAL)];
    for (data, errno) in frames {
        let args = [window(), bytes(data)];
        assert_eq!(ints(&both(&present, &args, OsHost::new).0), [0, errno]);
        let args = [
            EmbedHostArg::Cap(EmbedRes::Window),
            EmbedHostArg::Bytes(data),
        ];
        assert_eq!(ints(&embed(&present, &args)), [0, errno], "embed");
    }
}

/// The embedded VM's allocation-free frame check and `bui::decode` accept the same frames.
#[test]
fn the_embedded_frame_check_matches_the_decoder() {
    let every = [
        Cmd::Clear { rgba: 1 },
        Cmd::FillRect {
            x: -1,
            y: 2,
            w: 3,
            h: 4,
            radius: 5,
            rgba: 6,
        },
        Cmd::StrokeRect {
            x: 1,
            y: 2,
            w: 3,
            h: 4,
            radius: 5,
            stroke_px: 1,
            rgba: 6,
        },
        Cmd::Line {
            x0: 0,
            y0: 0,
            x1: 9,
            y1: 9,
            stroke_px: 1,
            rgba: 7,
        },
        Cmd::ClipPush {
            x: 0,
            y: 0,
            w: 9,
            h: 9,
        },
        text(700),
        Cmd::BlitRgba {
            x: 0,
            y: 0,
            w: 1,
            h: 2,
            pixels: vec![9; 8],
        },
        Cmd::ClipPop,
        Cmd::DrawImage {
            x: 0,
            y: 0,
            w: 1,
            h: 1,
            image_id: 8,
        },
    ];
    let good = frame(&every);
    let same = |data: &[u8]| {
        let want = decode(data).map_or_else(|e| e.errno(), |_| 0);
        assert_eq!(bui_frame_errno(data), want, "{data:02x?}");
        want
    };
    assert_eq!(same(&good), 0);
    for cut in 0..good.len() {
        same(&good[..cut]);
    }
    let (mut accepted, mut refused) = (0, 0);
    for at in 0..good.len() {
        for value in 0..=255 {
            let mut data = good.clone();
            data[at] = value;
            if same(&data) == 0 {
                accepted += 1;
            } else {
                refused += 1;
            }
        }
    }
    assert!(accepted > 1000 && refused > 1000, "{accepted} {refused}");
    let clip = Cmd::ClipPush {
        x: 0,
        y: 0,
        w: 1,
        h: 1,
    };
    for depth in [15, 16, 17] {
        same(&frame(&vec![clip.clone(); depth]));
    }
    for count in [4096, 4097] {
        same(&frame(&vec![Cmd::Clear { rgba: 0 }; count]));
    }
    for len in [256 * 1024, 256 * 1024 + 1] {
        let mut data = good.clone();
        data.resize(len, 1);
        same(&data);
    }
}

#[test]
fn native_codegen_refuses_the_window_ops() {
    for src in [LOAD, FREE, METRICS, FULLSCREEN] {
        let err = emit_llvm_module(&commit(src), &EmptyResolver)
            .expect_err("no native window")
            .to_string();
        assert!(
            err.contains("UI apps run as .bnr bundles inside binaric-ui"),
            "{err}"
        );
    }
}
