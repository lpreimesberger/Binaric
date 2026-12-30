//! `binaric-ui pack` and the packed executables it writes, run headless.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use binaric::bui::{BuiWriter, Cmd};
use binaric::bundle::{write_keypair_files, Bundle, SIG_ALG_ED25519};
use binaric::fastpath::{eval_fastpath_bytes, FastPathKind};
use binaric::hash::canonicalize_and_hash;
use binaric::sexpr::parse_program;
use binaric::store::Store;

const UI: &str = env!("CARGO_BIN_EXE_binaric-ui");

/// Draws a red square if `doc.txt` is there, a second if `sibling.txt` is, and a white bar as
/// wide as the listing of the root.
const FS_APP: &str = r#"(program [ui fs] ((%w (cap window)) (%root (cap fs_root))) -> ((cap window) (cap fs_root))
  (%doc (const bytes #x"646f632e747874"))
  (%sib (const bytes #x"7369626c696e672e747874"))
  ((%r1 %dok %a1 %b1 %c1 %e1) (bedrock fs_stat/2 %root %doc))
  ((%r2 %sok %a2 %b2 %c2 %e2) (bedrock fs_stat/2 %r1 %sib))
  ((%r3 %lok %names %lerr) (bedrock fs_list %r2 (const bytes #x"2e")))
  (%red (const bytes #x"ff0000ff"))
  (%none (const bytes #x"00000000"))
  ((%dc) (if %dok (then (results %red)) (else (results %none))))
  ((%sc) (if %sok (then (results %red)) (else (results %none))))
  (%frame (prim bytes_concat #x"42554931" #x"01ff000000"
    #x"02" #x"000000000000000004000000040000000000" %dc
    #x"02" #x"080000000000000004000000040000000000" %sc
    #x"02" #x"0000000008000000" (prim bytes_of_u8 (prim bytes_len %names)) #x"000000" #x"040000000000" #x"ffffffff"))
  ((%w1 %pok %perr) (bedrock ui_present %w %frame))
  (results %w1 %r3))"#;

/// Takes the root and returns without presenting, which fails a screenshot run.
const SILENT_FS_APP: &str = r#"(program [ui fs] ((%w (cap window)) (%root (cap fs_root))) -> ((cap window) (cap fs_root))
  (results %w %root))"#;

fn static_app() -> String {
    let mut w = BuiWriter::new();
    w.push(&Cmd::Clear { rgba: 0x0000_80ff });
    let frame: String = w.finish().iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "(program [ui] ((%w (cap window))) -> ((cap window))\n  \
         ((%w1 %ok %err) (bedrock ui_present %w #x\"{frame}\"))\n  (results %w1))"
    )
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!(
            "binaric-ui-pack-test-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn bundle(&self, name: &str, source: &str) -> Vec<u8> {
        let store = Store::open(self.path(&format!("{name}.store"))).unwrap();
        let program = parse_program(source).unwrap();
        let hash = store
            .put(&canonicalize_and_hash(&program).unwrap())
            .unwrap();
        store.bind_name("app", hash).unwrap();
        let (raw, _) =
            Bundle::export_from_store(&store, &["app".to_string()], false, None).unwrap();
        fs::write(self.path(name), &raw).unwrap();
        raw
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn exec(program: &Path, dir: &Dir, args: &[&str], envs: &[(&str, &Path)]) -> Output {
    let mut command = Command::new(program);
    // Stderr is a pipe here: without this a failed start would also open a window (#35).
    command.env(binaric_ui::pack::NO_ERROR_WINDOW_ENV, "1");
    exec_with(command, dir, args, envs)
}

fn exec_with(mut command: Command, dir: &Dir, args: &[&str], envs: &[(&str, &Path)]) -> Output {
    command
        .current_dir(&dir.0)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("WAYLAND_SOCKET")
        .args(args);
    for (key, value) in envs {
        command.env(key, value);
    }
    loop {
        match command.output() {
            // Another test's fork can briefly hold a file this process just wrote.
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(Duration::from_millis(20));
            }
            other => return other.unwrap(),
        }
    }
}

fn tool(dir: &Dir, args: &[&str]) -> Output {
    exec(Path::new(UI), dir, args, &[])
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn ok(o: Output) -> Output {
    assert!(o.status.success(), "{}", stderr(&o));
    o
}

fn fails(o: &Output, why: &str) {
    assert!(!o.status.success(), "accepted: {why}");
    assert!(stderr(o).contains(why), "wanted '{why}': {}", stderr(o));
}

fn pack(dir: &Dir, input: &str, output: &str, extra: &[&str]) -> PathBuf {
    let mut args = vec!["pack", input, "-o", output];
    args.extend_from_slice(extra);
    ok(tool(dir, &args));
    dir.path(output)
        .with_extension(std::env::consts::EXE_EXTENSION)
}

/// `(width, pixels as 0xRRGGBB)`.
fn read_png(path: &Path) -> (usize, Vec<u32>) {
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
    (info.width as usize, pixels)
}

/// What `FS_APP` saw: `(doc.txt, sibling.txt, listing length)`.
fn seen(path: &Path) -> (bool, bool, usize) {
    let (w, px) = read_png(path);
    let bar = px[9 * w..10 * w]
        .iter()
        .take_while(|p| **p == 0xff_ffff)
        .count();
    (px[w + 1] == 0xff0000, px[w + 9] == 0xff0000, bar)
}

/// `(payload offset, payload length)` from the footer.
fn payload_range(image: &[u8]) -> (usize, usize) {
    let footer = &image[image.len() - 60..];
    assert_eq!(&footer[52..], b"BNRUIPK1");
    let at = |i: usize| u64::from_le_bytes(footer[i..i + 8].try_into().unwrap()) as usize;
    (at(0), at(8))
}

/// Recomputes the footer's hash after the payload was edited.
fn reseal(image: &mut [u8]) {
    let (offset, len) = payload_range(image);
    let hash = eval_fastpath_bytes(FastPathKind::Blake3Hash, &image[offset..offset + len]);
    let end = image.len();
    image[end - 44..end - 12].copy_from_slice(&hash);
}

fn write_exe(path: &Path, image: &[u8]) {
    // Copying the permissions of the test binary keeps the file executable.
    fs::copy(UI, path).unwrap();
    fs::write(path, image).unwrap();
}

#[test]
fn a_packed_app_runs_on_its_own() {
    let dir = Dir::new("alone");
    dir.bundle("demo.bnr", &static_app());
    let packed = pack(
        &dir,
        "demo.bnr",
        "demo",
        &["--title", "My App", "--width", "32", "--height", "24"],
    );
    let elsewhere = Dir::new("elsewhere");
    let app = elsewhere.path("demo");
    fs::copy(&packed, &app).unwrap();
    fs::remove_file(dir.path("demo.bnr")).unwrap();
    fs::remove_file(packed).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&app).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }

    let o = ok(exec(&app, &elsewhere, &["--info"], &[]));
    let info = String::from_utf8_lossy(&o.stdout);
    for line in [
        "title: My App",
        "root: app",
        "root hash: ",
        "signer: unsigned",
        "grants: window\n",
        "fs_policy: none",
        "size: 32x24",
    ] {
        assert!(info.contains(line), "{line}: {info}");
    }
    let o = ok(exec(&app, &elsewhere, &["--license"], &[]));
    assert_eq!(o.stdout, include_bytes!("../fonts/LICENSE-DejaVu.txt"));
    let o = ok(exec(&app, &elsewhere, &["--screenshot", "out.png"], &[]));
    assert!(stderr(&o).contains("grants=[window] signer=unsigned"));
    assert!(stderr(&o).contains("caps=[window]"));
    let (w, px) = read_png(&elsewhere.path("out.png"));
    assert_eq!((w, px.len(), px[0]), (32, 32 * 24, 0x000080));
}

#[test]
fn damage_is_refused() {
    let dir = Dir::new("damage");
    dir.bundle("demo.bnr", &static_app());
    let good = fs::read(pack(&dir, "demo.bnr", "good", &[])).unwrap();
    let (offset, len) = payload_range(&good);
    let end = good.len();
    let check = |image: &[u8], why: &str| {
        let app = dir.path("bad");
        write_exe(&app, image);
        fails(&exec(&app, &dir, &["--info"], &[]), why);
    };
    let flipped = |at: usize| {
        let mut image = good.clone();
        image[at] ^= 1;
        image
    };
    // Manifest, middle and last byte of the payload.
    for at in [offset + 10, offset + len / 2, offset + len - 1] {
        check(&flipped(at), "integrity");
    }
    // Footer: offset, length, hash, version.
    for at in [end - 60, end - 52, end - 44, end - 12] {
        check(&flipped(at), "integrity");
    }
    // Bytes missing before an intact footer.
    let mut short = good.clone();
    short.drain(offset..offset + 1);
    check(&short, "integrity");
    // A cut tail takes the magic with it: what is left is the bare shell, with no app in it.
    check(&good[..end - 1], "unknown command");
    // A length that would overflow.
    let mut huge = good.clone();
    huge[end - 52..end - 44].fill(0xff);
    check(&huge, "integrity");
}

#[test]
fn signatures_are_checked_at_pack_time_and_again_at_start() {
    let dir = Dir::new("signed");
    let raw = dir.bundle("app.bnr", &static_app());
    let (key, _) = write_keypair_files(&dir.path("mine"), SIG_ALG_ED25519).unwrap();
    write_keypair_files(&dir.path("other"), SIG_ALG_ED25519).unwrap();
    let (alg, public, secret) = key.decoded_keys().unwrap();
    let (signed, _) = Bundle::sign_bundle_bytes(&raw, alg, &public, &secret).unwrap();
    fs::write(dir.path("signed.bnr"), signed).unwrap();

    let refuse = |input: &str, key: &str, why: &str| {
        let args = [
            "pack",
            input,
            "-o",
            "no",
            "--require-signed",
            "--trust",
            key,
        ];
        fails(&tool(&dir, &args), why);
        assert!(!dir.path("no").exists());
    };
    refuse("signed.bnr", "other.bpub.json", "did not match any trusted");
    refuse("app.bnr", "mine.bpub.json", "no verified signature");

    let app = pack(
        &dir,
        "signed.bnr",
        "good",
        &["--require-signed", "--trust", "mine.bpub.json"],
    );
    let o = ok(exec(&app, &dir, &["--screenshot", "out.png"], &[]));
    assert!(stderr(&o).contains("signer=verified (ed25519) sha256:"));
    let o = ok(exec(&app, &dir, &["--info"], &[]));
    let info = String::from_utf8_lossy(&o.stdout);
    assert!(info.contains("require signed: yes"), "{info}");
    assert!(info.contains("trusted keys: mine sha256:"), "{info}");

    // The same package with the other key inside, correctly sealed.
    let mut image = fs::read(&app).unwrap();
    let mine = fs::read(dir.path("mine.bpub.json")).unwrap();
    let other = fs::read(dir.path("other.bpub.json")).unwrap();
    assert_eq!(mine.len(), other.len());
    let at = image.windows(mine.len()).rposition(|w| w == mine).unwrap();
    image[at..at + other.len()].copy_from_slice(&other);
    reseal(&mut image);
    let swapped = dir.path("swapped");
    write_exe(&swapped, &image);
    for args in [&["--screenshot", "no.png"][..], &["--info"]] {
        fails(
            &exec(&swapped, &dir, args, &[]),
            "did not match any trusted",
        );
    }
    assert!(!dir.path("no.png").exists());
}

#[test]
fn nothing_can_be_added_at_run_time() {
    let dir = Dir::new("escalate");
    dir.bundle("demo.bnr", &static_app());
    let app = pack(&dir, "demo.bnr", "demo", &[]);
    let cases: &[(&[&str], &str)] = &[
        (&["--allow-clipboard"], "--allow-clipboard is refused"),
        (&["--allow-trust"], "--allow-trust is refused"),
        (&["--fullscreen"], "--fullscreen is refused"),
        (&["--allow-fullscreen"], "--allow-fullscreen is refused"),
        (&["--fs-root", "."], "--fs-root is refused"),
        (&["."], "without filesystem access"),
        (&["run", "demo.bnr"], "'run' is not available"),
        (
            &["pack", "demo.bnr", "-o", "again"],
            "packed executable is refused",
        ),
        (&["--trust", "k"], "--trust is refused"),
        (&["--require-signed"], "--require-signed is refused"),
        (&["--root", "app"], "--root is refused"),
        (&["--engine", "interp"], "--engine is refused"),
        (&["--fuel", "9"], "--fuel is refused"),
        (&["--store", "."], "--store is refused"),
        (&["--clipboard", "x"], "without the clipboard"),
        (&["--trust-dir", "."], "without (cap trust)"),
        (&["--frobnicate"], "unknown option"),
        (&["-x"], "unknown option"),
        (
            &["--info", "--screenshot", "no.png"],
            "take no other arguments",
        ),
    ];
    for (args, why) in cases {
        let mut args = args.to_vec();
        if args[0] != "--info" {
            args.extend_from_slice(&["--screenshot", "no.png"]);
        }
        fails(&exec(&app, &dir, &args, &[]), why);
    }
    assert!(!dir.path("no.png").exists());
    assert!(!dir.path("again").exists());
}

#[test]
fn declared_grants_are_usable() {
    let dir = Dir::new("declared");
    dir.bundle("demo.bnr", &static_app());
    let app = pack(
        &dir,
        "demo.bnr",
        "demo",
        &["--allow-clipboard", "--allow-trust", "--fullscreen"],
    );
    fs::create_dir(dir.path("trust")).unwrap();
    let o = ok(exec(
        &app,
        &dir,
        &[
            "--clipboard",
            "x",
            "--trust-dir",
            "trust",
            "--screenshot",
            "out.png",
        ],
        &[],
    ));
    let err = stderr(&o);
    assert!(
        err.contains("grants=[window clipboard trust fullscreen(start)]"),
        "{err}"
    );
}

#[test]
fn pack_refuses_what_the_app_could_not_start_with() {
    let dir = Dir::new("packfail");
    dir.bundle("fs.bnr", FS_APP);
    dir.bundle("demo.bnr", &static_app());
    fs::write(dir.path("demo.sexpr"), static_app()).unwrap();
    fails(
        &tool(&dir, &["pack", "fs.bnr", "-o", "no"]),
        "requires (cap fs_root)",
    );
    fails(
        &tool(&dir, &["pack", "demo.sexpr", "-o", "no"]),
        "not a .sexpr",
    );
    fails(
        &tool(&dir, &["pack", "demo.bnr", "-o", "demo.bnr"]),
        "refusing to overwrite",
    );
    fails(
        &tool(&dir, &["pack", "demo.bnr", "-o", UI]),
        "refusing to overwrite",
    );
    assert!(!dir.path("no").exists());
}

#[test]
fn arg_dir_grants_the_named_directory() {
    let dir = Dir::new("argdir");
    dir.bundle("fs.bnr", FS_APP);
    let app = pack(&dir, "fs.bnr", "viewer", &["--fs-policy", "arg-dir"]);
    let docs = dir.path("docs");
    fs::create_dir(&docs).unwrap();
    fs::write(docs.join("doc.txt"), "d").unwrap();
    fs::write(docs.join("sibling.txt"), "s").unwrap();
    for args in [&["docs"][..], &["--fs-root", "docs"]] {
        let mut args = args.to_vec();
        args.extend_from_slice(&["--screenshot", "out.png"]);
        let o = ok(exec(&app, &dir, &args, &[]));
        assert!(stderr(&o).contains("fs_root(arg-dir)"));
        assert!(stderr(&o).contains("caps=[window fs_root]"));
        let (doc, sibling, _) = seen(&dir.path("out.png"));
        assert!(doc && sibling);
    }
    let shot = |extra: &[&str]| {
        let mut args = extra.to_vec();
        args.extend_from_slice(&["--screenshot", "no.png"]);
        exec(&app, &dir, &args, &[])
    };
    fails(&shot(&[]), "missing path");
    fails(&shot(&["docs", "docs"]), "only one path");
    fails(&shot(&["docs/doc.txt"]), "is not a directory");
    fails(&shot(&["absent"]), "absent");
}

#[test]
fn arg_file_exposes_only_a_private_copy() {
    let dir = Dir::new("argfile");
    dir.bundle("fs.bnr", FS_APP);
    dir.bundle("silent.bnr", SILENT_FS_APP);
    let app = pack(&dir, "fs.bnr", "viewer", &["--fs-policy", "arg-file"]);
    let docs = dir.path("docs");
    let tmp = dir.path("tmp");
    fs::create_dir(&docs).unwrap();
    fs::create_dir(&tmp).unwrap();
    fs::write(docs.join("doc.txt"), "d").unwrap();
    fs::write(docs.join("sibling.txt"), "s").unwrap();
    let shot = |app: &Path, path: &str, out: &str| {
        let var = if cfg!(windows) { "TMP" } else { "TMPDIR" };
        exec(app, &dir, &[path, "--screenshot", out], &[(var, &tmp)])
    };
    let removed = |o: &Output| {
        let err = stderr(o);
        let copy = err
            .lines()
            .find_map(|l| l.strip_prefix("[binaric-ui] private copy in "))
            .and_then(|l| l.strip_suffix(" (removed on exit)"))
            .unwrap_or_else(|| panic!("no private copy line: {err}"));
        let copy = Path::new(copy);
        assert!(copy.starts_with(&tmp) || copy.starts_with(fs::canonicalize(&tmp).unwrap()));
        assert!(!copy.exists());
        assert_eq!(fs::read_dir(&tmp).unwrap().count(), 0);
    };

    let o = ok(shot(&app, "docs/doc.txt", "out.png"));
    removed(&o);
    let (doc, sibling, listing) = seen(&dir.path("out.png"));
    assert!(doc, "the given file is visible");
    assert!(!sibling, "a sibling of the given file is visible");

    // The listing is that of a directory holding the one file.
    let lone = pack(&dir, "fs.bnr", "lister", &["--fs-policy", "arg-dir"]);
    fs::create_dir(dir.path("lone")).unwrap();
    fs::write(dir.path("lone/doc.txt"), "d").unwrap();
    ok(shot(&lone, "lone", "lone.png"));
    assert!(listing > 0);
    assert_eq!(seen(&dir.path("lone.png")), (true, false, listing));

    // An app that fails leaves nothing behind either.
    let silent = pack(&dir, "silent.bnr", "silent", &["--fs-policy", "arg-file"]);
    let o = shot(&silent, "docs/doc.txt", "no.png");
    fails(&o, "without presenting a frame");
    removed(&o);

    fails(&shot(&app, "docs", "no.png"), "is not a regular file");
    fails(&shot(&app, "absent", "no.png"), "absent");
    fails(
        &exec(&app, &dir, &["--fs-root", "docs"], &[]),
        "--fs-root is refused",
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&docs, dir.path("dirlink")).unwrap();
        fails(&shot(&app, "dirlink", "no.png"), "is not a regular file");
        // A link to a file is followed, and appears under the link's name.
        symlink(docs.join("sibling.txt"), dir.path("doc.txt")).unwrap();
        ok(shot(&app, "doc.txt", "link.png"));
        assert_eq!(seen(&dir.path("link.png")), (true, false, listing));
    }
    assert_eq!(fs::read_dir(&tmp).unwrap().count(), 0);
    assert_eq!(fs::read(docs.join("doc.txt")).unwrap(), b"d");
}

/// Signing pads the file to 8 bytes, appends the certificates and points the PE header at them.
#[cfg(windows)]
#[test]
fn a_code_signature_after_the_trailer_is_skipped() {
    let dir = Dir::new("signed");
    dir.bundle("app.bnr", &static_app());
    let exe = pack(&dir, "app.bnr", "app", &[]);
    let mut image = fs::read(&exe).unwrap();
    let u32_at = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    let pe = u32_at(&image, 0x3c) as usize;
    assert_eq!(image[pe + 24..pe + 26], [0x0b, 0x02], "a 64-bit executable");
    let entry = pe + 24 + 112 + 4 * 8;
    while image.len() % 8 != 0 {
        image.push(0);
    }
    let start = image.len() as u32;
    image.extend_from_slice(&[0x5a; 1024]);
    image[entry..entry + 4].copy_from_slice(&start.to_le_bytes());
    image[entry + 4..entry + 8].copy_from_slice(&1024u32.to_le_bytes());
    let signed = dir.path("signed.exe");
    write_exe(&signed, &image);
    ok(exec(&signed, &dir, &["--info"], &[]));

    // Damage in front of the signature is still found.
    let at = start as usize - 200;
    image[at] ^= 1;
    write_exe(&signed, &image);
    fails(&exec(&signed, &dir, &["--info"], &[]), "damaged packed app");
}

/// Draws a red square at `args_count` plus the first byte of the first argument.
const ARGS_APP: &str = r#"(program [ui io] ((%w (cap window)) (%g (cap args))) -> ((cap window) (cap args))
  ((%g1 %n) (bedrock args_count %g))
  ((%g2 %ok0 %first) (bedrock args_get %g1 0))
  ((%okb %b0) (prim bytes_at %first 0))
  (%x (prim add %n (select %okb %b0 0)))
  (%frame (prim bytes_concat #x"42554931" #x"02" (prim bytes_of_u8 %x)
    #x"000000" #x"000000000100000001000000" #x"0000" #x"ff0000ff"))
  ((%w3 %ok %err) (bedrock ui_present %w %frame))
  (results %w3 %g2))"#;

/// Reads `(cap mono)` once and presents a frame.
const MONO_APP: &str = r#"(program [ui clock] ((%w (cap window)) (%m (cap mono))) -> ((cap window) (cap mono))
  ((%m1 %ns) (bedrock mono_now_ns %m))
  ((%w1 %ok %err) (bedrock ui_present %w #x"42554931"))
  (results %w1 %m1))"#;

#[test]
fn packed_apps_get_mono_and_their_own_arguments_when_declared() {
    let dir = Dir::new("monoargs");
    dir.bundle("args.bnr", ARGS_APP);
    dir.bundle("mono.bnr", MONO_APP);
    fails(
        &tool(&dir, &["pack", "args.bnr", "-o", "no"]),
        "requires (cap args)",
    );
    fails(
        &tool(&dir, &["pack", "mono.bnr", "-o", "no"]),
        "requires (cap mono)",
    );

    let app = pack(&dir, "args.bnr", "argv", &["--allow-args"]);
    let shot = ["--width", "256", "--height", "1", "--screenshot", "out.png"];
    let mut args = shot.to_vec();
    args.extend(["--", "\u{2}", "two"]);
    let o = ok(exec(&app, &dir, &args, &[]));
    assert!(
        stderr(&o).contains("grants=[window args]"),
        "{}",
        stderr(&o)
    );
    let (_, px) = read_png(&dir.path("out.png"));
    assert_eq!(px.iter().position(|p| *p == 0xff0000), Some(2 + 2));
    // `--` ends the options: what follows is the app's, even if it looks like one.
    let mut args = shot.to_vec();
    args.extend(["--", "--allow-trust"]);
    ok(exec(&app, &dir, &args, &[]));
    let (_, px) = read_png(&dir.path("out.png"));
    assert_eq!(
        px.iter().position(|p| *p == 0xff0000),
        Some(1 + usize::from(b'-'))
    );
    let info = ok(exec(&app, &dir, &["--info"], &[]));
    assert!(String::from_utf8_lossy(&info.stdout).contains("grants: window args"));

    let plain = pack(&dir, "mono.bnr", "clock", &["--allow-mono"]);
    let o = ok(exec(&plain, &dir, &["--screenshot", "m.png"], &[]));
    assert!(
        stderr(&o).contains("grants=[window mono]"),
        "{}",
        stderr(&o)
    );
    fails(
        &exec(&plain, &dir, &["--screenshot", "m.png", "--", "x"], &[]),
        "packed without (cap args)",
    );
    fails(
        &exec(
            &plain,
            &dir,
            &["--allow-args", "--screenshot", "m.png"],
            &[],
        ),
        "grants are fixed when it is packed",
    );
}

#[test]
fn startup_error_window_only_when_nobody_reads_stderr() {
    use binaric_ui::pack::startup_error_window_wanted as wanted;
    // (stderr is a terminal, own console, --screenshot, disabled)
    assert!(
        !wanted(true, false, false, false),
        "terminal: stderr is enough"
    );
    assert!(wanted(false, false, false, false), "no terminal: show it");
    assert!(
        wanted(true, true, false, false),
        "a console of its own closes with it"
    );
    assert!(
        !wanted(false, false, true, false),
        "--screenshot behaves as today"
    );
    assert!(
        !wanted(false, true, false, true),
        "disabled by the environment"
    );
}

#[test]
fn a_failed_start_keeps_its_stderr_message_and_status() {
    let dir = Dir::new("startfail");
    dir.bundle("fs.bnr", FS_APP);
    let app = pack(&dir, "fs.bnr", "viewer", &["--fs-policy", "arg-file"]);
    let o = exec(&app, &dir, &["nope.odp"], &[]);
    assert_eq!(o.status.code(), Some(1));
    let err = stderr(&o);
    assert!(err.contains("error: 'nope.odp'"), "{err}");
    assert_eq!(err.matches("error:").count(), 1, "{err}");

    // With the window allowed but no display to open it on, nothing else changes.
    #[cfg(target_os = "linux")]
    {
        let o = exec_with(Command::new(&app), &dir, &["nope.odp"], &[]);
        assert_eq!(o.status.code(), Some(1));
        let err = stderr(&o);
        assert!(err.contains("error: 'nope.odp'"), "{err}");
        assert_eq!(err.matches("error:").count(), 1, "{err}");
    }
}

#[test]
fn help_flags_after_double_dash_reach_the_packed_app() {
    let dir = Dir::new("packed_help");
    for (idx, flag) in ["--help", "-h"].iter().enumerate() {
        let src = format!(
            r#"(program [ui io] ((%w (cap window)) (%g (cap args))) -> ((cap window) (cap args))
  ((%g1 %n) (bedrock args_count %g))
  ((%g2 %ok %arg) (bedrock args_get %g1 0))
  (%same (prim bytes_eq %arg (prim str_as_bytes "{flag}")))
  (%x (prim add (prim mul %n 10) (select (prim and %ok %same) 1 0)))
  (%frame (prim bytes_concat #x"42554931" #x"02" (prim bytes_of_u8 %x)
    #x"000000" #x"000000000100000001000000" #x"0000" #x"ff0000ff"))
  ((%w1 %pok %perr) (bedrock ui_present %w %frame))
  (results %w1 %g2))"#
        );
        let bundle = format!("help_{idx}.bnr");
        let name = format!("help_{idx}");
        let out = format!("out_{idx}.png");
        dir.bundle(&bundle, &src);
        let app = pack(&dir, &bundle, &name, &["--allow-args"]);
        let o = ok(exec(
            &app,
            &dir,
            &[
                "--width",
                "64",
                "--height",
                "1",
                "--screenshot",
                &out,
                "--",
                flag,
            ],
            &[],
        ));
        assert!(
            !String::from_utf8_lossy(&o.stdout).contains("usage:"),
            "{flag}: stdout={}",
            String::from_utf8_lossy(&o.stdout)
        );
        let (_, px) = read_png(&dir.path(&out));
        assert_eq!(px.iter().position(|p| *p == 0xff0000), Some(11), "{flag}");
    }
}

/// Takes the network and the scheduler, presents and returns.
const NET_SCHED_APP: &str = r#"(program [ui net sched] ((%w (cap window)) (%n (cap net)) (%s (cap sched))) -> ((cap window) (cap net) (cap sched))
  ((%w1 %ok %err) (bedrock ui_present %w #x"42554931"))
  (results %w1 %n %s))"#;

const PACK_NET_POLICY: &str = "lan";

#[test]
fn net_dns_and_sched_grants_are_packed_and_enforced() {
    let dir = Dir::new("netpack");
    dir.bundle("net.bnr", NET_SCHED_APP);
    let no = ["pack", "net.bnr", "-o", "no"];
    let refused = |flags: &[&str], why: &str| {
        let mut args = no.to_vec();
        args.extend_from_slice(flags);
        fails(&tool(&dir, &args), why);
    };
    refused(&[], "requires (cap net), (cap sched)");
    refused(&[], "(pass --allow-net <policy|any>, --allow-sched)");
    refused(&["--allow-sched"], "requires (cap net)");
    refused(&["--allow-sched", "--allow-dns"], "requires (cap net)");
    refused(&["--allow-net", "any"], "requires (cap sched)");
    for bad in ["nonsense", "host:x)", "host:a b", ""] {
        refused(
            &["--allow-sched", "--allow-net", bad],
            "invalid --allow-net policy",
        );
    }
    refused(&["--allow-net"], "--allow-net requires a value");
    assert!(!dir.path("no").exists());

    let app = pack(
        &dir,
        "net.bnr",
        "net",
        &[
            "--allow-net",
            PACK_NET_POLICY,
            "--allow-sched",
            "--allow-dns",
        ],
    );
    let named = format!("window net({PACK_NET_POLICY}) dns sched");
    let o = ok(exec(&app, &dir, &["--screenshot", "out.png"], &[]));
    assert!(
        stderr(&o).contains(&format!("grants=[{named}]")),
        "{}",
        stderr(&o)
    );
    assert!(
        stderr(&o).contains(&format!("caps=[window net({PACK_NET_POLICY}) sched]")),
        "{}",
        stderr(&o)
    );
    let info = ok(exec(&app, &dir, &["--info"], &[]));
    assert!(String::from_utf8_lossy(&info.stdout).contains(&format!("grants: {named}\n")));
    for flags in [
        &["--allow-net", "any"][..],
        &["--allow-dns"],
        &["--allow-sched"],
    ] {
        fails(
            &exec(&app, &dir, flags, &[]),
            "grants are fixed when it is packed",
        );
    }
}

#[test]
fn a_manifest_cannot_widen_or_forge_the_net_grant() {
    let dir = Dir::new("netmanifest");
    dir.bundle("net.bnr", NET_SCHED_APP);
    let policy = "host:127.0.0.1;ports:80-80";
    let app = pack(
        &dir,
        "net.bnr",
        "net",
        &["--allow-net", policy, "--allow-sched"],
    );
    let o = ok(exec(&app, &dir, &["--screenshot", "out.png"], &[]));
    assert!(
        stderr(&o).contains(&format!("grants=[window net({policy}) sched]")),
        "{}",
        stderr(&o)
    );
    let image = fs::read(&app).unwrap();
    // Same-length edits of the manifest, resealed so that only the edit itself is judged.
    let edited = |from: &str, to: &str| {
        assert_eq!(from.len(), to.len());
        let mut image = image.clone();
        let (offset, len) = payload_range(&image);
        let at = offset
            + image[offset..offset + len]
                .windows(from.len())
                .position(|w| w == from.as_bytes())
                .unwrap_or_else(|| panic!("no {from} in the manifest"));
        image[at..at + to.len()].copy_from_slice(to.as_bytes());
        reseal(&mut image);
        let path = dir.path("edited");
        write_exe(&path, &image);
        exec(&path, &dir, &["--screenshot", "no.png"], &[])
    };
    for bad in [
        "nonsense-nonsense-nonsense",
        "host:127.0.0.1]ports:80-80",
        "host:127.0.0.1)ports:80-80",
        "host:127.0.0.1 ports:80-80",
    ] {
        fails(&edited(policy, bad), "invalid manifest field 'allow_net'");
    }
    fails(
        &edited(&format!("\"{policy}\""), &format!("{:<28}", "false")),
        "invalid manifest field 'allow_net'",
    );
    // A manifest that does not mention a grant, as older ones do not, denies it.
    fails(
        &edited("\"allow_net\"", "\"allow_nex\""),
        "requires (cap net)",
    );
    fails(
        &edited("\"allow_sched\"", "\"allow_schex\""),
        "requires (cap sched)",
    );
    fails(
        &edited("\"allow_sched\":true", "\"allow_sched\":null"),
        "invalid manifest field 'allow_sched'",
    );
    assert!(!dir.path("no.png").exists());
}
