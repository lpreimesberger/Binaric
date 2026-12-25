//! The `binaric-ui` binary, run headless: no test here may need a display.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use binaric::bui::{BuiWriter, Cmd};
use binaric::bundle::{write_keypair_files, Bundle, SIG_ALG_ED25519, SIG_ALG_ML_DSA_87};
use binaric::hash::canonicalize_and_hash;
use binaric::sexpr::{format_type, parse_program};
use binaric::store::Store;
use binaric::trust::{entry_for_add, write_trust_entry};

const BANNER: &str = "[binaric-ui] effects=[ui] caps=[window] (no fs, no net, no env, no proc)";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A program that presents a Clear and a FillRect and returns the window.
fn static_app() -> String {
    let mut w = BuiWriter::new();
    w.push(&Cmd::Clear { rgba: 0x0000_80ff })
        .push(&Cmd::FillRect {
            x: 10,
            y: 10,
            w: 20,
            h: 20,
            radius: 0,
            rgba: 0xff00_00ff,
        });
    format!(
        "(program [ui] ((%w (cap window))) -> ((cap window))\n  \
         ((%w1 %ok %err) (bedrock ui_present %w #x\"{}\"))\n  (results %w1))",
        hex(&w.finish())
    )
}

/// Polls once and draws a 20x20 red square whose x is the event's `a` output.
const FOLLOW_APP: &str = r#"(program [ui] ((%w (cap window))) -> ((cap window))
  ((%w1 %kind %a %b %c %text) (bedrock ui_poll_event %w 0))
  (%frame (prim bytes_concat #x"42554931" #x"02" (prim bytes_of_u8 %a)
    #x"000000" #x"000000001400000014000000" #x"0000" #x"ff0000ff"))
  ((%w2 %ok %err) (bedrock ui_present %w1 %frame))
  (results %w2))"#;

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("binaric-ui-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn write(&self, name: &str, contents: impl AsRef<[u8]>) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, contents).unwrap();
        path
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

/// `(width, height, pixels as 0xRRGGBB)`.
fn read_png(path: &Path) -> (u32, u32, Vec<u32>) {
    let data = std::io::Cursor::new(fs::read(path).unwrap());
    let mut reader = png::Decoder::new(data).read_info().unwrap();
    let mut out = vec![0; reader.output_buffer_size().unwrap()];
    let info = reader.next_frame(&mut out).unwrap();
    let pixels = out
        .as_chunks::<4>()
        .0
        .iter()
        .map(|p| u32::from_be_bytes([0, p[0], p[1], p[2]]))
        .collect();
    (info.width, info.height, pixels)
}

fn refused(o: &Output, why: &str) {
    assert!(!o.status.success(), "accepted");
    let err = stderr(o);
    assert!(err.contains(why), "{err}");
    assert!(
        !err.contains("effects=["),
        "banner for a refused app: {err}"
    );
}

#[test]
fn screenshot_of_a_sexpr_app_on_both_engines() {
    let dir = Dir::new("shot");
    dir.write("app.sexpr", static_app());
    for engine in ["birc", "interp"] {
        let o = run(
            &dir,
            &[
                "run",
                "app.sexpr",
                "--engine",
                engine,
                "--width",
                "64",
                "--height",
                "48",
                "--screenshot",
                "out.png",
            ],
        );
        assert!(o.status.success(), "{}", stderr(&o));
        assert_eq!(stderr(&o).trim(), BANNER);
        let (w, h, px) = read_png(&dir.0.join("out.png"));
        assert_eq!((w, h), (64, 48));
        assert_eq!(px[0], 0x000080);
        assert_eq!(px[20 * 64 + 20], 0xff0000);
    }
}

#[test]
fn scripted_events_reach_the_app() {
    let dir = Dir::new("events");
    dir.write("app.sexpr", FOLLOW_APP);
    dir.write("events.json", r#"[{"kind":"pointer_down","x":40,"y":5}]"#);
    let o = run(
        &dir,
        &[
            "run",
            "app.sexpr",
            "--screenshot",
            "out.png",
            "--events",
            "events.json",
        ],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    let (w, h, px) = read_png(&dir.0.join("out.png"));
    assert_eq!((w, h), (960, 640), "default size");
    let row = 5 * w as usize;
    assert_eq!(
        (px[row + 39], px[row + 40], px[row + 59], px[row + 60]),
        (0, 0xff0000, 0xff0000, 0)
    );

    dir.write("bad.json", r#"[{"kind":"teleport"}]"#);
    let o = run(
        &dir,
        &[
            "run",
            "app.sexpr",
            "--screenshot",
            "no.png",
            "--events",
            "bad.json",
        ],
    );
    refused(&o, "unknown kind 'teleport'");
    assert!(!dir.0.join("no.png").exists());
    refused(
        &run(&dir, &["run", "app.sexpr", "--events", "events.json"]),
        "--events applies only with --screenshot",
    );
}

#[test]
fn a_looping_app_runs_out_of_fuel() {
    let dir = Dir::new("loop");
    dir.write(
        "app.sexpr",
        r#"(program [ui] ((%w (cap window))) -> ((cap window))
  ((%end) (theta ((%s (cap window) %w))
      ((%s1 %ok %err) (bedrock ui_present %s #x"42554931"))
      (results true %s1)))
  (results %end))"#,
    );
    let o = run(
        &dir,
        &["run", "app.sexpr", "--screenshot", "no.png", "--fuel", "50"],
    );
    assert!(!o.status.success());
    assert!(stderr(&o).to_lowercase().contains("fuel"), "{}", stderr(&o));
    assert!(!dir.0.join("no.png").exists());
}

#[test]
fn anything_beyond_the_window_is_refused() {
    let dir = Dir::new("refuse");
    let entry = |effects: &str, params: &str, results: &str, values: &str| {
        format!("(program [{effects}] ({params}) -> ({results}) (results {values}))")
    };
    let window = "(%w (cap window))";
    let cases = [
        (
            entry(
                "ui",
                "(%w (cap window)) (%o (cap stdout))",
                "(cap window) (cap stdout)",
                "%w %o",
            ),
            "requires (cap stdout)",
        ),
        (
            entry("io ui", window, "(cap window)", "%w"),
            "declares effect(s) io",
        ),
        (entry("", "(%n i64)", "i64", "%n"), "not a UI app"),
        (
            entry(
                "ui",
                "(%w (cap window)) (%n i64)",
                "(cap window) i64",
                "%w %n",
            ),
            "not a UI app",
        ),
    ];
    for (i, (src, why)) in cases.iter().enumerate() {
        let name = format!("{i}.sexpr");
        dir.write(&name, src);
        refused(&run(&dir, &["run", &name, "--screenshot", "no.png"]), why);
    }
    assert!(!dir.0.join("no.png").exists());
}

#[test]
fn a_retained_image_is_drawn_into_the_screenshot() {
    let dir = Dir::new("draw");
    // Create a 1x1 red image (id 1) and draw it over a 8x8 black frame at (2, 2) size 3x3.
    dir.write(
        "app.sexpr",
        r#"(program [ui] ((%w (cap window))) -> ((cap window))
  ((%w1 %id %err) (bedrock ui_image_create %w 1 1 4278190335))
  (%frame (prim bytes_concat #x"42554931" #x"01ff000000"
    #x"09" #x"02000000" #x"02000000" #x"03000000" #x"03000000" #x"01000000"))
  ((%w2 %ok %perr) (bedrock ui_present %w1 %frame))
  (results %w2))"#,
    );
    let o = run(
        &dir,
        &[
            "run",
            "app.sexpr",
            "--width",
            "8",
            "--height",
            "8",
            "--screenshot",
            "out.png",
        ],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    let (_, _, px) = read_png(&dir.0.join("out.png"));
    assert_eq!(px[3 * 8 + 3], 0xff0000);
    assert_eq!(px[0], 0x000000);
}

#[test]
fn fs_root_is_opt_in_and_named_in_the_banner() {
    let dir = Dir::new("fs");
    dir.write("note.txt", "hi");
    dir.write(
        "app.sexpr",
        r#"(program [ui fs] ((%w (cap window)) (%root (cap fs_root))) -> ((cap window) (cap fs_root))
  (%path (const bytes #x"6e6f74652e747874"))
  ((%root1 %ok %size %kind %mtime %err) (bedrock fs_stat/2 %root %path))
  ((%w1 %pok %perr) (bedrock ui_present %w #x"4255493101ff000000"))
  (results %w1 %root1))"#,
    );
    refused(
        &run(&dir, &["run", "app.sexpr", "--screenshot", "no.png"]),
        "requires (cap fs_root)",
    );
    let o = run(
        &dir,
        &[
            "run",
            "app.sexpr",
            "--fs-root",
            ".",
            "--width",
            "4",
            "--height",
            "4",
            "--screenshot",
            "out.png",
        ],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("caps=[window fs_root]"),
        "{}",
        stderr(&o)
    );
    assert!(dir.0.join("out.png").exists());
}

#[test]
fn clipboard_is_opt_in_and_roundtrips_headless() {
    let dir = Dir::new("clip");
    dir.write(
        "app.sexpr",
        r#"(program [ui clipboard] ((%c (cap clipboard)) (%w (cap window))) -> ((cap clipboard) (cap window))
  ((%c1 %ok %text %err) (bedrock clipboard_get %c))
  (%want (const str "hello"))
  (%hit (prim str_eq %text %want))
  ((%w2)
    (if %hit
      (then
        ((%w1 %pok %perr) (bedrock ui_present %w #x"4255493101ff0000ff"))
        (results %w1))
      (else
        ((%w1 %pok %perr) (bedrock ui_present %w #x"4255493101ff000000"))
        (results %w1))))
  (results %c1 %w2))"#,
    );
    refused(
        &run(&dir, &["run", "app.sexpr", "--screenshot", "no.png"]),
        "requires (cap clipboard)",
    );
    let o = run(
        &dir,
        &[
            "run",
            "app.sexpr",
            "--allow-clipboard",
            "--clipboard",
            "hello",
            "--width",
            "4",
            "--height",
            "4",
            "--screenshot",
            "out.png",
        ],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("caps=[clipboard window]"),
        "{}",
        stderr(&o)
    );
    assert!(stderr(&o).contains("clipboard"), "{}", stderr(&o));
    let (_, _, px) = read_png(&dir.0.join("out.png"));
    assert_eq!(px[0], 0xff0000);

    let empty = run(
        &dir,
        &[
            "run",
            "app.sexpr",
            "--allow-clipboard",
            "--width",
            "4",
            "--height",
            "4",
            "--screenshot",
            "empty.png",
        ],
    );
    assert!(empty.status.success(), "{}", stderr(&empty));
    let (_, _, px) = read_png(&dir.0.join("empty.png"));
    assert_eq!(px[0], 0x000000);
}

#[test]
fn a_live_run_without_a_display_fails_cleanly() {
    // Only where the display is named by the environment.
    if !cfg!(target_os = "linux") {
        return;
    }
    let dir = Dir::new("nodisplay");
    dir.write("app.sexpr", static_app());
    let o = run(&dir, &["run", "app.sexpr"]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("cannot open a window"),
        "{}",
        stderr(&o)
    );
}

#[test]
fn bundles_are_verified_before_they_run() {
    let dir = Dir::new("bundle");
    let store = Store::open(dir.0.join("store")).unwrap();
    let program = parse_program(&static_app()).unwrap();
    assert_eq!(
        format_type(&program.regions[&program.body].args[0]),
        "(cap window)"
    );
    let hash = store
        .put(&canonicalize_and_hash(&program).unwrap())
        .unwrap();
    store.bind_name("app", hash).unwrap();
    let (raw, _) = Bundle::export_from_store(&store, &["app".to_string()], false, None).unwrap();
    dir.write("app.bnr", &raw);

    let (key, _) = write_keypair_files(&dir.0.join("mine"), SIG_ALG_ED25519).unwrap();
    write_keypair_files(&dir.0.join("other"), SIG_ALG_ED25519).unwrap();
    let (alg, public, secret) = key.decoded_keys().unwrap();
    let (signed, _) = Bundle::sign_bundle_bytes(&raw, alg, &public, &secret).unwrap();
    dir.write("signed.bnr", &signed);

    let shot = |extra: &[&str]| {
        let mut args = vec!["run"];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--screenshot", "out.png"]);
        run(&dir, &args)
    };
    let o = shot(&["app.bnr", "--root", "app"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(stderr(&o).trim(), BANNER);
    refused(&shot(&["app.bnr", "--require-signed"]), "signature");
    let o = shot(&[
        "signed.bnr",
        "--require-signed",
        "--trust",
        "mine.bpub.json",
    ]);
    assert!(o.status.success(), "{}", stderr(&o));
    refused(
        &shot(&["signed.bnr", "--trust", "other.bpub.json"]),
        "did not match any trusted public key",
    );
    // A flipped signature byte is refused even when no trust was asked for.
    let mut bad = signed.clone();
    let at = bad.windows(64).rposition(|w| w != [0; 64]).unwrap();
    bad[at + 63] ^= 1;
    dir.write("bad.bnr", &bad);
    assert!(!shot(&["bad.bnr"]).status.success());
    // Source files are unsigned: a trust requirement cannot be silently dropped.
    dir.write("app.sexpr", static_app());
    refused(
        &shot(&["app.sexpr", "--require-signed"]),
        "apply only to .bnr bundles",
    );
    refused(
        &shot(&["app.bnr", "--store", "store"]),
        "--store cannot be combined",
    );
}

#[test]
fn ui_demo_sample_renders_a_multicolor_screenshot() {
    let dir = Dir::new("ui_demo");
    let sample = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tools/samples/ui_demo.sexpr"
    );
    let shot = dir.0.join("demo.png");
    let o = run(
        &dir,
        &["run", sample, "--screenshot", shot.to_str().unwrap()],
    );
    assert!(o.status.success(), "{}", stderr(&o));

    let data = std::io::Cursor::new(fs::read(&shot).unwrap());
    let mut reader = png::Decoder::new(data).read_info().unwrap();
    let mut buf = vec![0; reader.output_buffer_size().unwrap()];
    let info = reader.next_frame(&mut buf).unwrap();
    assert_eq!((info.width, info.height), (960, 640), "default size");
    assert_eq!(info.color_type, png::ColorType::Rgba);
    let distinct: std::collections::BTreeSet<[u8; 4]> =
        buf.as_chunks::<4>().0.iter().copied().collect();
    assert!(
        distinct.len() >= 4,
        "expected background, card, button and text colors, got {} distinct",
        distinct.len()
    );
    fs::remove_file(&shot).unwrap();
}

#[test]
fn keyless_crypto_runs_and_crypto_caps_stay_refused() {
    let dir = Dir::new("crypto");
    dir.write(
        "app.sexpr",
        r#"(program [ui crypto] ((%w (cap window))) -> ((cap window))
  (%msg (const bytes #x"00"))
  (%digest (bedrock sha256 %msg))
  (%ok (bedrock verify_mldsa87_ctx %msg %msg %msg %msg))
  ((%w1 %pok %perr) (bedrock ui_present %w #x"4255493101ff0000ff"))
  (results %w1))"#,
    );
    let o = run(
        &dir,
        &[
            "run",
            "app.sexpr",
            "--width",
            "4",
            "--height",
            "4",
            "--screenshot",
            "out.png",
        ],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("effects=[ui crypto]") || stderr(&o).contains("effects=[crypto ui]"),
        "{}",
        stderr(&o)
    );
    assert!(stderr(&o).contains("crypto"), "{}", stderr(&o));

    dir.write(
        "rng.sexpr",
        "(program [ui crypto] ((%w (cap window)) (%k (cap key_rng))) -> ((cap window) (cap key_rng)) (results %w %k))",
    );
    refused(
        &run(&dir, &["run", "rng.sexpr", "--screenshot", "no.png"]),
        "requires (cap key_rng)",
    );
    dir.write(
        "store.sexpr",
        "(program [ui crypto] ((%w (cap window)) (%k (cap keystore))) -> ((cap window) (cap keystore)) (results %w %k))",
    );
    refused(
        &run(&dir, &["run", "store.sexpr", "--screenshot", "no.png"]),
        "requires (cap keystore)",
    );
}

#[test]
fn trust_is_opt_in_and_checks_a_signed_bundle_fingerprint() {
    let dir = Dir::new("trust");
    let store = Store::open(dir.0.join("store")).unwrap();
    let program = parse_program(&static_app()).unwrap();
    let hash = store
        .put(&canonicalize_and_hash(&program).unwrap())
        .unwrap();
    store.bind_name("app", hash).unwrap();
    let (raw, _) = Bundle::export_from_store(&store, &["app".to_string()], false, None).unwrap();
    let (key, _) = write_keypair_files(&dir.0.join("signer"), SIG_ALG_ML_DSA_87).unwrap();
    let (alg, public, secret) = key.decoded_keys().unwrap();
    let (_, bundle) = Bundle::sign_bundle_bytes(&raw, alg, &public, &secret).unwrap();
    let sig = &bundle.signatures[0];
    let trust = dir.0.join("trust");
    let entry = entry_for_add(&dir.0.join("signer.bpub.json"), "Signer", vec![]).unwrap();
    write_trust_entry(&trust, &entry).unwrap();

    let src = format!(
        r#"(program [ui crypto trust] ((%t (cap trust)) (%w (cap window))) -> ((cap trust) (cap window))
  (%pk (const bytes #x"{pk}"))
  (%msg (const bytes #x"{msg}"))
  (%ctx (const bytes #x"{ctx}"))
  (%sig (const bytes #x"{sig}"))
  (%ok (bedrock verify_mldsa87_ctx %pk %msg %ctx %sig))
  (%fp (bedrock sha256 %pk))
  ((%t1 %found %alg %out %label %roles %err) (bedrock trust_lookup %t %fp))
  (%hit (prim and %ok %found))
  ((%w2)
    (if %hit
      (then
        ((%w1 %pok %perr) (bedrock ui_present %w #x"4255493101ff0000ff"))
        (results %w1))
      (else
        ((%w1 %pok %perr) (bedrock ui_present %w #x"4255493101ffff0000"))
        (results %w1))))
  (results %t1 %w2))"#,
        pk = hex(&public),
        msg = hex(&bundle.bundle_id),
        ctx = hex(b"binaric-bundle-v1"),
        sig = hex(&sig.sig),
    );
    dir.write("app.sexpr", src);
    refused(
        &run(&dir, &["run", "app.sexpr", "--screenshot", "no.png"]),
        "requires (cap trust)",
    );
    refused(
        &run(
            &dir,
            &[
                "run",
                "app.sexpr",
                "--trust-dir",
                dir.0.join("missing").to_str().unwrap(),
                "--screenshot",
                "no.png",
            ],
        ),
        "trust dir",
    );
    let o = run(
        &dir,
        &[
            "run",
            "app.sexpr",
            "--trust-dir",
            trust.to_str().unwrap(),
            "--width",
            "4",
            "--height",
            "4",
            "--screenshot",
            "out.png",
        ],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stderr(&o).contains("trust"), "{}", stderr(&o));
    assert!(stderr(&o).contains("caps="), "{}", stderr(&o));
    let (_, _, px) = read_png(&dir.0.join("out.png"));
    assert_eq!(px[0], 0xff0000);

    let missing_default = Command::new(env!("CARGO_BIN_EXE_binaric-ui"))
        .current_dir(&dir.0)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("WAYLAND_SOCKET")
        .env("BINARIC_TRUST_DIR", dir.0.join("no-such-trust"))
        .args([
            "run",
            "app.sexpr",
            "--allow-trust",
            "--width",
            "4",
            "--height",
            "4",
            "--screenshot",
            "empty.png",
        ])
        .output()
        .unwrap();
    assert!(
        missing_default.status.success(),
        "{}",
        stderr(&missing_default)
    );
    let (_, _, px) = read_png(&dir.0.join("empty.png"));
    assert_eq!(px[0], 0x0000ff);
}
