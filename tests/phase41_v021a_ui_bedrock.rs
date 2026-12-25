//! v0.21a capability-safe display-list UI (wire ops `186..=190`, UI_BEDROCK_v0.21.md):
//! `(cap window)`, the `[ui]` effect, BUI1 frame validation and the event ABI.

use binaric::bui::{BuiWriter, Cmd, FONT_SANS, MAX_COMMANDS, MAX_FRAME_BYTES};
use binaric::bytecode::{compile_to_bytecode, vm_exec, BedrockExtOp};
use binaric::hash::{canonicalize_and_hash, CommittedProgram, HASH_FORMAT_VERSION};
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult, RecordingHost,
};
use binaric::ir::{BedrockId, CapLaw, CapWire, EffectMask, ResourceId, Type, V021A_BEDROCKS};
use binaric::llvm::emit_llvm_module;
use binaric::os_host::OsHost;
use binaric::sexpr::{parse_program, print_program};
use binaric::ui::{Key, UiEvent, UiHost, MOD_CTRL, MOD_SHIFT};
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EmbedHostArg, ResourceId as EmbedRes,
    SliceResolver, VmScratch, XipImage,
};
use std::process::Command;
use std::sync::{Arc, Mutex};

const FUEL: u64 = 1_000_000;
const EINVAL: i64 = 22;
const EFBIG: i64 = 27;
const ENOSYS: i64 = 38;

fn commit(src: &str) -> CommittedProgram {
    let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e}\n{src}"));
    canonicalize_and_hash(&prog).unwrap_or_else(|e| panic!("check failed: {e}\n{src}"))
}

/// Why `src` is rejected (at parse or check).
fn rejection(src: &str) -> String {
    match parse_program(src) {
        Err(e) => e.to_string(),
        Ok(p) => match canonicalize_and_hash(&p) {
            Err(e) => format!("{e:?}"),
            Ok(_) => panic!("accepted:\n{src}"),
        },
    }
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

/// Runs on both engines against equal hosts and checks they agree on results and window log.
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

fn s(r: &HostResult) -> &str {
    match r {
        HostResult::Str(v) => v,
        other => panic!("not str: {other:?}"),
    }
}

/// All five ops once: results are
/// `[window, w, h, scale, title_ok, title_err, text_w, text_h, ok, err, kind, a, b, c, text]`.
const ALL_OPS: &str = r#"(program [ui] ((%w (cap window)) (%frame bytes)) -> ((cap window) i64 i64 i64 bool i64 i64 i64 bool i64 i64 i64 i64 i64 str)
  ((%w1 %width %height %scale) (bedrock ui_size %w))
  ((%w2 %tok %terr) (bedrock ui_set_title %w1 "Demo"))
  ((%w3 %tw %th) (bedrock ui_measure_text %w2 1 10 0 "hello"))
  ((%w4 %ok %err) (bedrock ui_present %w3 %frame))
  ((%w5 %kind %a %b %c %text) (bedrock ui_poll_event %w4 16))
  (results %w5 %width %height %scale %tok %terr %tw %th %ok %err %kind %a %b %c %text))"#;

fn sample_frame() -> Vec<u8> {
    let mut w = BuiWriter::new();
    w.push(&Cmd::Clear { rgba: 0x0000_00ff })
        .push(&Cmd::DrawText {
            x: 4,
            y: 4,
            max_w: 0,
            font_id: FONT_SANS,
            size_px: 16,
            rgba: 0xffff_ffff,
            text: "hi".to_string(),
        });
    w.finish()
}

fn scripted(events: impl IntoIterator<Item = UiEvent>) -> RecordingHost {
    let mut host = RecordingHost::default();
    host.ui.events = events.into_iter().collect();
    host
}

#[test]
fn contracts_are_additive_and_pinned() {
    assert_eq!(HASH_FORMAT_VERSION, 3);
    assert_eq!(EffectMask::UI.bits(), 1 << 13);
    assert_eq!(ResourceId::Window.wire_repr(), CapWire::Simple(29));
    assert_eq!(ResourceId::from_simple_wire(29), Some(ResourceId::Window));
    assert_eq!(ResourceId::from_name("window"), Some(ResourceId::Window));
    let expect = [
        (186, "ui_size", "binaric.ui.size/1"),
        (187, "ui_set_title", "binaric.ui.set_title/1"),
        (188, "ui_measure_text", "binaric.ui.measure_text/1"),
        (189, "ui_present", "binaric.ui.present/1"),
        (190, "ui_poll_event", "binaric.ui.poll_event/1"),
    ];
    for (id, (op, name, contract)) in V021A_BEDROCKS.into_iter().zip(expect) {
        assert_eq!(id.name(), name);
        assert_eq!(id.contract_id(), contract);
        assert_eq!(id.effect(), EffectMask::UI);
        assert_eq!(id.cap_law(), CapLaw::Preserve);
        assert_eq!(id.input_types()[0], Type::Cap(ResourceId::Window));
        assert_eq!(id.output_types()[0], Type::Cap(ResourceId::Window));
        assert!(!id.cnsa2_rejects());
        id.verify_cap_law();
        assert_eq!(BedrockExtOp::from_bedrock_id(id).map(|o| o as u8), Some(op));
        assert_eq!(
            BedrockExtOp::from_u8(op).map(|o| o.to_bedrock_id()),
            Some(id)
        );
        assert!(BedrockId::ALL.contains(&id));
    }
    let p = commit(ALL_OPS);
    assert_eq!(commit(&print_program(&p.program)).hash, p.hash);
}

#[test]
fn all_five_ops_agree_across_engines() {
    let p = commit(ALL_OPS);
    let host = scripted([UiEvent::PointerDown {
        x: 3,
        y: 4,
        button: 2,
    }]);
    let frame = sample_frame();
    let (r, host) = both(&p, &[window(), HostArg::Bytes(frame.clone())], &host);
    assert_eq!((i(&r[1]), i(&r[2]), i(&r[3])), (800, 600, 1000));
    assert!(b(&r[4]));
    assert_eq!(i(&r[5]), 0);
    // 5 chars * 10 px * 6 / 10, one line of 10 * 12 / 10.
    assert_eq!((i(&r[6]), i(&r[7])), (30, 12));
    assert!(b(&r[8]));
    assert_eq!(i(&r[9]), 0);
    assert_eq!(
        (i(&r[10]), i(&r[11]), i(&r[12]), i(&r[13]), s(&r[14])),
        (4, 3, 4, 2, "")
    );
    assert_eq!(host.ui.titles, ["Demo"]);
    assert_eq!(host.ui.frames, [frame]);
    assert_eq!(host.ui.polls, [16]);
}

const PRESENT: &str = r#"(program [ui] ((%w (cap window)) (%frame bytes)) -> ((cap window) bool i64)
  ((%w1 %ok %err) (bedrock ui_present %w %frame))
  (results %w1 %ok %err))"#;

#[test]
fn bad_frames_are_refused_and_never_recorded() {
    let p = commit(PRESENT);
    let good = sample_frame();
    let mut truncated = good.clone();
    truncated.pop();
    let mut underflow = BuiWriter::new();
    underflow.push(&Cmd::ClipPop);
    let mut many = BuiWriter::new();
    for _ in 0..=MAX_COMMANDS {
        many.push(&Cmd::ClipPush {
            x: 0,
            y: 0,
            w: 1,
            h: 1,
        });
    }
    let mut unknown = good.clone();
    unknown.push(0x7f);
    let mut oversize = good.clone();
    oversize.resize(MAX_FRAME_BYTES + 1, 0);
    let cases = [
        (b"nope".to_vec(), EINVAL),
        (Vec::new(), EINVAL),
        (truncated, EINVAL),
        (underflow.finish(), EINVAL),
        (many.finish(), EINVAL),
        (unknown, EINVAL),
        (oversize, EFBIG),
    ];
    for (frame, errno) in cases {
        let (r, host) = both(
            &p,
            &[window(), HostArg::Bytes(frame)],
            &RecordingHost::default(),
        );
        assert!(!b(&r[1]));
        assert_eq!(i(&r[2]), errno);
        assert!(host.ui.frames.is_empty());
    }
}

#[test]
fn measure_text_is_deterministic_and_total() {
    let p = commit(
        r#"(program [ui] ((%w (cap window)) (%font i64) (%size i64) (%max i64) (%t str)) -> ((cap window) i64 i64)
  ((%w1 %tw %th) (bedrock ui_measure_text %w %font %size %max %t))
  (results %w1 %tw %th))"#,
    );
    let measure = |font: i64, size: i64, max: i64, text: &str| {
        let args = [
            window(),
            HostArg::I64(font),
            HostArg::I64(size),
            HostArg::I64(max),
            HostArg::Str(text.to_string()),
        ];
        let (r, _) = both(&p, &args, &RecordingHost::default());
        (i(&r[1]), i(&r[2]))
    };
    assert_eq!(measure(0, 20, 0, "abcd"), (48, 24));
    assert_eq!(measure(2, 20, -1, "ab\nabcd"), (48, 48));
    // 30 px holds 2 characters of 12 px: "abcde" takes three lines.
    assert_eq!(measure(0, 20, 30, "abcde"), (24, 72));
    assert_eq!(measure(0, 20, 1, "ab"), (12, 48));
    assert_eq!(measure(0, 20, 0, ""), (0, 24));
    for bad in [(3, 20), (-1, 20), (0, 0), (0, -5), (0, 513), (0, i64::MAX)] {
        assert_eq!(measure(bad.0, bad.1, 0, "x"), (0, 0), "{bad:?}");
    }
}

/// Polls five times with the given timeouts and returns every event.
const POLLS: &str = r#"(program [ui] ((%w (cap window))) -> ((cap window) i64 i64 i64 i64 str i64 i64 i64 i64 str i64 i64 i64 i64 str i64 i64 i64 i64 str i64 i64 i64 i64 str)
  ((%w1 %k1 %a1 %b1 %c1 %t1) (bedrock ui_poll_event %w -5))
  ((%w2 %k2 %a2 %b2 %c2 %t2) (bedrock ui_poll_event %w1 0))
  ((%w3 %k3 %a3 %b3 %c3 %t3) (bedrock ui_poll_event %w2 100))
  ((%w4 %k4 %a4 %b4 %c4 %t4) (bedrock ui_poll_event %w3 120000))
  ((%w5 %k5 %a5 %b5 %c5 %t5) (bedrock ui_poll_event %w4 -9223372036854775808))
  (results %w5 %k1 %a1 %b1 %c1 %t1 %k2 %a2 %b2 %c2 %t2 %k3 %a3 %b3 %c3 %t3 %k4 %a4 %b4 %c4 %t4 %k5 %a5 %b5 %c5 %t5))"#;

#[test]
fn poll_clamps_timeouts_and_keeps_script_order() {
    let p = commit(POLLS);
    let host = scripted([
        UiEvent::KeyDown {
            key: Key::Enter,
            modifiers: MOD_SHIFT | MOD_CTRL,
            repeat: true,
        },
        UiEvent::KeyUp {
            key: Key::Char('q'),
            modifiers: 0,
        },
        UiEvent::TextInput {
            text: "\u{e9}".to_string(),
            modifiers: MOD_SHIFT,
        },
        UiEvent::Resized {
            w: 10,
            h: 20,
            scale_x1000: 1500,
        },
    ]);
    let (r, host) = both(&p, &[window()], &host);
    let got: Vec<(i64, i64, i64, i64, &str)> = r[1..]
        .chunks(5)
        .map(|e| (i(&e[0]), i(&e[1]), i(&e[2]), i(&e[3]), s(&e[4])))
        .collect();
    assert_eq!(
        got,
        [
            (7, 13, 3, 1, "Enter"),
            (8, 113, 0, 0, "q"),
            (9, 0, 1, 0, "\u{e9}"),
            (2, 10, 20, 1500, ""),
            // The script is over: close requested.
            (1, 0, 0, 0, ""),
        ]
    );
    assert_eq!(host.ui.polls, [-1, 0, 100, 60_000, -1]);
}

#[test]
fn event_loop_ends_on_close() {
    let p = commit(
        r#"(program [ui] ((%w (cap window))) -> ((cap window) i64)
  ((%w_end %count)
    (theta ((%s (cap window) %w) (%n i64 0))
      ((%s1 %kind %a %b %c %text) (bedrock ui_poll_event %s -1))
      (%more (prim not (prim eq %kind 1)))
      (%n1 (prim add %n 1))
      (results %more %s1 %n1)))
  (results %w_end %count))"#,
    );
    let host = scripted([
        UiEvent::NoEvent,
        UiEvent::RedrawRequested { w: 1, h: 1 },
        UiEvent::Scroll {
            dx_x10: 0,
            dy_x10: -30,
            modifiers: 0,
        },
    ]);
    let (r, _) = both(&p, &[window()], &host);
    assert_eq!(i(&r[1]), 4);
}

#[test]
fn window_is_linear_and_needs_the_ui_effect() {
    let dropped = r#"(program [ui] ((%w (cap window))) -> (i64)
  ((%w1 %a %b %c) (bedrock ui_size %w))
  (results %a))"#;
    let unused = r#"(program [ui] ((%w (cap window))) -> ()
  (results))"#;
    let duplicated = r#"(program [ui] ((%w (cap window))) -> ((cap window) (cap window))
  ((%w1 %a %b %c) (bedrock ui_size %w))
  ((%w2 %ok %err) (bedrock ui_set_title %w "x"))
  (results %w1 %w2))"#;
    let returned_twice = r#"(program [] ((%w (cap window))) -> ((cap window) (cap window))
  (results %w %w))"#;
    for src in [dropped, unused, duplicated, returned_twice] {
        let why = rejection(src);
        assert!(
            why.contains("Linear") || why.contains("Cap") || why.contains("UseAfterMove"),
            "{why}"
        );
    }
    let no_effect = r#"(program [] ((%w (cap window))) -> ((cap window) i64)
  ((%w1 %a %b %c) (bedrock ui_size %w))
  (results %w1 %a))"#;
    let why = rejection(no_effect);
    assert!(why.contains("Effect") || why.contains("effect"), "{why}");
}

#[derive(Default)]
struct Log {
    titles: Vec<String>,
    frames: Vec<Vec<Cmd>>,
    polls: Vec<i64>,
}

struct FakeUi(Arc<Mutex<Log>>);

impl UiHost for FakeUi {
    fn size(&mut self) -> (i64, i64, i64) {
        (320, 240, 2000)
    }
    fn set_title(&mut self, title: &str) -> Result<(), i64> {
        self.0.lock().unwrap().titles.push(title.to_string());
        Ok(())
    }
    fn measure_text(&mut self, _: u16, _: u16, _: Option<u32>, _: &str) -> (i64, i64) {
        (7, 9)
    }
    fn present(&mut self, frame: Vec<Cmd>) -> Result<(), i64> {
        self.0.lock().unwrap().frames.push(frame);
        Ok(())
    }
    fn poll_event(&mut self, timeout_ms: i64) -> UiEvent {
        self.0.lock().unwrap().polls.push(timeout_ms);
        UiEvent::RedrawRequested { w: 320, h: 240 }
    }
}

#[test]
fn os_host_drives_an_attached_backend() {
    let p = commit(ALL_OPS);
    let args = [window(), HostArg::Bytes(sample_frame())];
    for engine in [interp::<OsHost>, birc::<OsHost>] {
        let log = Arc::new(Mutex::new(Log::default()));
        let mut host = OsHost::new().with_ui(Box::new(FakeUi(Arc::clone(&log))));
        let r = engine(&p, &args, &mut host);
        assert_eq!((i(&r[1]), i(&r[2]), i(&r[3])), (320, 240, 2000));
        assert_eq!((i(&r[6]), i(&r[7])), (7, 9));
        assert!(b(&r[8]));
        assert_eq!(i(&r[10]), 10);
        let log = log.lock().unwrap();
        assert_eq!(log.titles, ["Demo"]);
        assert_eq!(log.frames.len(), 1);
        assert_eq!(log.frames[0].len(), 2);
        assert_eq!(log.polls, [16]);
    }
}

#[test]
fn os_host_backend_follows_the_window_into_par() {
    let p = commit(
        r#"(program [ui] ((%w (cap window))) -> ((cap window) bool)
  ((%w2 %ok %n)
    (par
      (branch ((%x (cap window) %w)) -> ((cap window) bool)
        ((%x1 %ok1 %err1) (bedrock ui_set_title %x "branch"))
        (results %x1 %ok1))
      (branch () -> (i64)
        (%one (const i64 1))
        (results %one))))
  ((%w3 %ok3 %err3) (bedrock ui_set_title %w2 "after"))
  (results %w3 (prim and %ok %ok3)))"#,
    );
    for engine in [interp::<OsHost>, birc::<OsHost>] {
        let log = Arc::new(Mutex::new(Log::default()));
        let mut host = OsHost::new().with_ui(Box::new(FakeUi(Arc::clone(&log))));
        let r = engine(&p, &[window()], &mut host);
        assert!(b(&r[1]));
        assert_eq!(log.lock().unwrap().titles, ["branch", "after"]);
    }
}

#[test]
fn os_host_without_a_backend_is_enosys() {
    let p = commit(ALL_OPS);
    let args = [window(), HostArg::Bytes(sample_frame())];
    let r = interp(&p, &args, &mut OsHost::new());
    assert_eq!((i(&r[1]), i(&r[2]), i(&r[3])), (0, 0, 0));
    assert!(!b(&r[4]));
    assert_eq!(i(&r[5]), ENOSYS);
    assert!(!b(&r[8]));
    assert_eq!(i(&r[9]), ENOSYS);
    assert_eq!(i(&r[10]), 1, "close requested, so loops end");
    // Validation is in the shared dispatch, ahead of any backend.
    let bad = [window(), HostArg::Bytes(b"BUI1\x7f".to_vec())];
    assert_eq!(i(&interp(&p, &bad, &mut OsHost::new())[9]), EINVAL);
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
fn embed_vm_decodes_every_ui_op_and_answers_enosys() {
    let bytes = compile_to_bytecode(&commit(ALL_OPS)).to_exec_bytes();
    let xip = XipImage::validate(&bytes, u64::MAX).expect("valid image");
    assert!(
        XipImage::validate(&bytes, !EffectMask::UI.bits()).is_err(),
        "UI must be declared"
    );
    let frame = sample_frame();
    let args = [
        EmbedHostArg::Cap(EmbedRes::Window),
        EmbedHostArg::Bytes(&frame),
    ];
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
    assert_eq!((i(&r[1]), i(&r[2]), i(&r[3])), (0, 0, 0));
    assert!(!b(&r[4]));
    assert_eq!(i(&r[5]), ENOSYS);
    assert_eq!((i(&r[6]), i(&r[7])), (0, 0));
    assert!(!b(&r[8]));
    assert_eq!(i(&r[9]), ENOSYS);
    assert_eq!((i(&r[10]), s(&r[14])), (1, ""));
}

#[test]
fn native_codegen_refuses_ui_programs() {
    let pass_through = r#"(program [] ((%w (cap window))) -> ((cap window))
  (results %w))"#;
    for src in [ALL_OPS, PRESENT, pass_through] {
        let err = emit_llvm_module(&commit(src), &EmptyResolver)
            .expect_err("no native window")
            .to_string();
        assert!(
            err.contains("UI apps run as .bnr bundles inside binaric-ui"),
            "{err}"
        );
    }
}

#[test]
fn cli_run_scripts_a_window_and_the_os_host_refuses() {
    let dir = std::env::temp_dir().join(format!("binaric_p41_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("ui.sexpr");
    std::fs::write(
        &path,
        r#"(program [ui] ((%w (cap window))) -> ((cap window) i64)
  ((%w1 %kind %a %b %c %text) (bedrock ui_poll_event %w -1))
  (results %w1 %kind))"#,
    )
    .unwrap();
    let run = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_binaric"))
            .arg("run")
            .arg(&path)
            .args(extra)
            .output()
            .unwrap()
    };
    for extra in [&[][..], &["--profile", "cnsa-2.0"][..]] {
        let out = run(extra);
        assert!(out.status.success(), "{out:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("I64(1)"));
    }
    let out = run(&["--fs-root", dir.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("(cap window)"));
    let _ = std::fs::remove_dir_all(&dir);
}
