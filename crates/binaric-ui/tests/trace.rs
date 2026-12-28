//! `--trace` / `--frames` (#39), `(cap mono)` and `(cap args)` (#32) and fullscreen events
//! (#33), all headless: no test here may need a display.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use binaric::bui::{BuiWriter, Cmd};
use binaric::ui::UiEvent;
use binaric_ui::live::FullscreenTracker;
use serde_json::Value;

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir =
            std::env::temp_dir().join(format!("binaric-ui-trace-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn write(&self, name: &str, contents: impl AsRef<[u8]>) {
        fs::write(self.0.join(name), contents).unwrap();
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(dir: &Dir, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_binaric-ui"))
        .current_dir(&dir.0)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("WAYLAND_SOCKET")
        .args(args)
        .output()
        .unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn frame_hex() -> String {
    let mut w = BuiWriter::new();
    w.push(&Cmd::Clear { rgba: 0x0000_80ff });
    hex(&w.finish())
}

/// Loops on events: presents only on `redraw_requested`, retitles on `pointer_down`, and
/// stops at `close_requested`. Pointer moves are ignored.
fn loop_app() -> String {
    format!(
        r#"(program [ui] ((%w (cap window))) -> ((cap window))
  ((%w_end)
    (theta ((%s (cap window) %w))
      ((%s1 %kind %a %b %c %t) (bedrock ui_poll_event %s -1))
      (%is_redraw (prim eq %kind 10))
      (%is_down (prim eq %kind 4))
      ((%s2) (gamma %is_redraw ((%g (cap window) %s1)) -> ((cap window))
        (branch false ((%f (cap window))) -> ((cap window)) (results %f))
        (branch true ((%p (cap window))) -> ((cap window))
          (%fr (const bytes #x"{frame}"))
          ((%p1 %ok %err) (bedrock ui_present %p %fr))
          (results %p1))))
      ((%s3) (gamma %is_down ((%g2 (cap window) %s2)) -> ((cap window))
        (branch false ((%f2 (cap window))) -> ((cap window)) (results %f2))
        (branch true ((%q (cap window))) -> ((cap window))
          ((%q1 %tok %terr) (bedrock ui_set_title %q "clicked"))
          (results %q1))))
      (results (prim not (prim eq %kind 1)) %s3)))
  (results %w_end))"#,
        frame = frame_hex()
    )
}

const SCRIPT: &str = r#"[
  {"kind": "redraw_requested"},
  {"kind": "pointer_move", "x": 3, "y": 4},
  {"kind": "pointer_move", "x": 5, "y": 6},
  {"kind": "pointer_down", "x": 5, "y": 6},
  {"kind": "redraw_requested", "delay_ms": 16},
  {"kind": "close_requested"}
]"#;

fn traced(dir: &Dir, extra: &[&str]) -> (Vec<Value>, String) {
    dir.write("app.sexpr", loop_app());
    dir.write("events.json", SCRIPT);
    let mut args = vec![
        "run",
        "app.sexpr",
        "--width",
        "64",
        "--height",
        "32",
        "--screenshot",
        "out.png",
        "--events",
        "events.json",
        "--trace",
        "trace.json",
    ];
    args.extend(extra);
    let o = run(dir, &args);
    assert!(o.status.success(), "{}", stderr(&o));
    let text = fs::read_to_string(dir.0.join("trace.json")).unwrap();
    (serde_json::from_str(&text).unwrap(), text)
}

fn op(entry: &Value) -> &str {
    entry["op"].as_str().unwrap()
}

#[test]
fn trace_records_titles_events_and_only_real_frames() {
    let dir = Dir::new("loop");
    let (trace, _) = traced(&dir, &["--frames", "frames"]);

    let presents: Vec<&Value> = trace.iter().filter(|e| op(e) == "present").collect();
    assert_eq!(presents.len(), 2, "one frame per redraw: {trace:#?}");
    assert_eq!(presents[0]["w"], 64);
    assert_eq!(presents[0]["h"], 32);
    assert_eq!(presents[0]["blake3"].as_str().unwrap().len(), 64);

    // Pointer moves reach the app and cause no frame.
    let kinds: Vec<&str> = trace
        .iter()
        .filter(|e| op(e) == "event")
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        [
            "redraw_requested",
            "pointer_move",
            "pointer_move",
            "pointer_down",
            "redraw_requested",
            "close_requested"
        ]
    );
    let first_move = trace
        .iter()
        .position(|e| e["kind"] == "pointer_move")
        .unwrap();
    let down = trace
        .iter()
        .position(|e| e["kind"] == "pointer_down")
        .unwrap();
    assert!(
        trace[first_move..down].iter().all(|e| op(e) != "present"),
        "a pointer move caused a frame"
    );

    // The title changes after the click, not before.
    let title = trace.iter().position(|e| op(e) == "title").unwrap();
    assert_eq!(trace[title]["title"], "clicked");
    assert!(title > down);
    assert_eq!(trace.iter().filter(|e| op(e) == "title").count(), 1);

    // The scripted clock: the second redraw came 16 ms later.
    let redraws: Vec<&Value> = trace
        .iter()
        .filter(|e| e["kind"] == "redraw_requested")
        .collect();
    assert_eq!(redraws[0]["t_ms"], 0);
    assert_eq!(redraws[1]["t_ms"], 16);

    // --frames wrote each presented frame.
    let mut names: Vec<String> = fs::read_dir(dir.0.join("frames"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["frame_0001.png", "frame_0002.png"]);
    assert_eq!(
        fs::read(dir.0.join("frames/frame_0002.png")).unwrap(),
        fs::read(dir.0.join("out.png")).unwrap(),
        "the last frame is the screenshot"
    );
}

#[test]
fn trace_is_identical_between_runs() {
    let dir = Dir::new("repeat");
    let (_, first) = traced(&dir, &[]);
    let (_, second) = traced(&dir, &[]);
    assert_eq!(first, second);
}

#[test]
fn trace_and_frames_need_a_screenshot() {
    let dir = Dir::new("needs_shot");
    dir.write("app.sexpr", loop_app());
    for flag in ["--trace", "--frames"] {
        let o = run(&dir, &["run", "app.sexpr", flag, "x"]);
        assert!(!o.status.success());
        assert!(
            stderr(&o).contains("--trace and --frames apply only with --screenshot"),
            "{}",
            stderr(&o)
        );
    }
}

/// A `mono_now_ns` read placed after the poll that produced `kind`: effects on different caps
/// are unordered, so the read sits in a `gamma` on the event, which makes it depend on it.
/// (An app reading the clock once per loop iteration gets this order from the loop.)
fn mono_after(kind: &str, m: &str, out_m: &str, out_ns: &str) -> String {
    format!(
        r#"(%c_{out_ns} (prim ge {kind} 0))
  (({out_m} {out_ns}) (gamma %c_{out_ns} ((%gm_{out_ns} (cap mono) {m})) -> ((cap mono) i64)
    (branch false ((%fm_{out_ns} (cap mono))) -> ((cap mono) i64)
      (%z_{out_ns} (const i64 0))
      (results %fm_{out_ns} %z_{out_ns}))
    (branch true ((%tm_{out_ns} (cap mono))) -> ((cap mono) i64)
      ((%tm1_{out_ns} %v_{out_ns}) (bedrock mono_now_ns %tm_{out_ns}))
      (results %tm1_{out_ns} %v_{out_ns}))))"#
    )
}

/// Polls twice, reading `(cap mono)` after each, and draws a 1 px square at the difference
/// in milliseconds (the `probe` convention of cli.rs).
fn mono_app() -> String {
    format!(
        r#"(program [ui clock] ((%w (cap window)) (%m (cap mono))) -> ((cap window) (cap mono))
  ((%w1 %k1 %a1 %b1 %c1 %t1) (bedrock ui_poll_event %w -1))
  {first}
  ; The second poll's timeout (still -1) uses the first reading, so it waits for it.
  (%block (prim sub (prim mul %ns1 0) 1))
  ((%w2 %k2 %a2 %b2 %c2 %t2) (bedrock ui_poll_event %w1 %block))
  {second}
  ((%dok %ms) (prim div_s (prim sub %ns2 %ns1) 1000000))
  (%frame (prim bytes_concat #x"42554931" #x"02" (prim bytes_of_u8 %ms)
    #x"000000" #x"000000000100000001000000" #x"0000" #x"ff0000ff"))
  ((%w3 %ok %err) (bedrock ui_present %w2 %frame))
  (results %w3 %m2))"#,
        first = mono_after("%k1", "%m", "%m1", "%ns1"),
        second = mono_after("%k2", "%m1", "%m2", "%ns2"),
    )
}

/// Draws the square at `args_count` plus the first byte of the first argument.
const ARGS_APP: &str = r#"(program [ui io] ((%w (cap window)) (%g (cap args))) -> ((cap window) (cap args))
  ((%g1 %n) (bedrock args_count %g))
  ((%g2 %ok0 %first) (bedrock args_get %g1 0))
  ((%okb %b0) (prim bytes_at %first 0))
  (%x (prim add %n (select %okb %b0 0)))
  (%frame (prim bytes_concat #x"42554931" #x"02" (prim bytes_of_u8 %x)
    #x"000000" #x"000000000100000001000000" #x"0000" #x"ff0000ff"))
  ((%w3 %ok %err) (bedrock ui_present %w %frame))
  (results %w3 %g2))"#;

/// The x of the red square in a 256x1 screenshot.
fn square_x(dir: &Dir, name: &str) -> usize {
    let data = std::io::Cursor::new(fs::read(dir.0.join(name)).unwrap());
    let mut reader = png::Decoder::new(data).read_info().unwrap();
    let mut buf = vec![0; reader.output_buffer_size().unwrap()];
    reader.next_frame(&mut buf).unwrap();
    buf.as_chunks::<4>()
        .0
        .iter()
        .position(|p| p[..3] == [0xff, 0, 0])
        .expect("no square")
}

const PROBE: [&str; 6] = [
    "--width",
    "256",
    "--height",
    "1",
    "--screenshot",
    "probe.png",
];

#[test]
fn mono_measures_scripted_time_between_events() {
    let dir = Dir::new("mono");
    dir.write("app.sexpr", mono_app());
    dir.write(
        "events.json",
        r#"[{"kind":"none","delay_ms":5},{"kind":"pointer_down","x":1,"y":1,"delay_ms":40}]"#,
    );
    let mut args = vec![
        "run",
        "app.sexpr",
        "--allow-mono",
        "--events",
        "events.json",
        "--trace",
        "trace.json",
    ];
    args.extend(PROBE);
    let o = run(&dir, &args);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stderr(&o).contains("caps=[window mono]"), "{}", stderr(&o));
    let trace = fs::read_to_string(dir.0.join("trace.json")).unwrap();
    assert_eq!(square_x(&dir, "probe.png"), 40, "{trace}");

    // A `none` event without a delay stands for a timed-out wait of the poll's timeout; this
    // app blocks (-1), which advances nothing.
    dir.write(
        "events.json",
        r#"[{"kind":"none"},{"kind":"none","delay_ms":7}]"#,
    );
    let o = run(&dir, &args);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(square_x(&dir, "probe.png"), 7);

    let o = run(&dir, &["run", "app.sexpr", "--screenshot", "no.png"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("(cap mono)"), "{}", stderr(&o));
}

#[test]
fn args_after_double_dash_reach_the_app() {
    let dir = Dir::new("args");
    dir.write("app.sexpr", ARGS_APP);
    let mut args = vec!["run", "app.sexpr", "--allow-args"];
    args.extend(PROBE);
    args.extend(["--", "\u{1}", "b", "c"]);
    let o = run(&dir, &args);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stderr(&o).contains("caps=[window args]"), "{}", stderr(&o));
    assert_eq!(square_x(&dir, "probe.png"), 3 + 1);

    // No arguments: count 0 and no first byte.
    let mut none = vec!["run", "app.sexpr", "--allow-args"];
    none.extend(PROBE);
    let o = run(&dir, &none);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(square_x(&dir, "probe.png"), 0);

    let o = run(&dir, &["run", "app.sexpr", "--screenshot", "no.png"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("(cap args)"), "{}", stderr(&o));

    let o = run(
        &dir,
        &["run", "app.sexpr", "--screenshot", "no.png", "--", "x"],
    );
    assert!(!o.status.success());
    assert!(stderr(&o).contains("need --allow-args"), "{}", stderr(&o));
}

/// Polls once and draws the square at `kind * 10 + a`.
const FULLSCREEN_PROBE: &str = r#"(program [ui] ((%w (cap window))) -> ((cap window))
  ((%w1 %kind %a %b %c %t) (bedrock ui_poll_event %w -1))
  (%x (prim add (prim mul %kind 10) %a))
  (%frame (prim bytes_concat #x"42554931" #x"02" (prim bytes_of_u8 %x)
    #x"000000" #x"000000000100000001000000" #x"0000" #x"ff0000ff"))
  ((%w3 %ok %err) (bedrock ui_present %w1 %frame))
  (results %w3))"#;

#[test]
fn scripted_fullscreen_changed_reaches_the_app() {
    let dir = Dir::new("fs_event");
    dir.write("app.sexpr", FULLSCREEN_PROBE);
    for (fullscreen, a) in [(true, 1), (false, 0)] {
        dir.write(
            "events.json",
            format!(r#"[{{"kind":"fullscreen_changed","fullscreen":{fullscreen}}}]"#),
        );
        let mut args = vec!["run", "app.sexpr", "--events", "events.json"];
        args.extend(PROBE);
        let o = run(&dir, &args);
        assert!(o.status.success(), "{}", stderr(&o));
        assert_eq!(square_x(&dir, "probe.png"), 110 + a);
    }
    assert_eq!(binaric::ui::EVENT_FULLSCREEN_CHANGED, 11);
    assert_eq!(
        UiEvent::FullscreenChanged { fullscreen: true }.to_abi(),
        (11, 1, 0, 0, String::new())
    );
}

#[test]
fn live_tracker_reports_each_change_once_including_the_exit_chord() {
    let mut told = FullscreenTracker::default();
    // Started windowed: nothing to say.
    assert_eq!(told.observe(false), None);
    // The app switched in; the window system's later resize repeats the state.
    assert_eq!(
        told.observe(true),
        Some(UiEvent::FullscreenChanged { fullscreen: true })
    );
    assert_eq!(told.observe(true), None);
    // Alt+F11 / Super+Escape (or the window manager) takes it out.
    assert_eq!(
        told.observe(false),
        Some(UiEvent::FullscreenChanged { fullscreen: false })
    );
    assert_eq!(told.observe(false), None);
}
