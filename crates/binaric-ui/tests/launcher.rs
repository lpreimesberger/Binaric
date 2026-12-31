//! The `.bnr` launcher: what it finds in a bundle, what it lets run, and with which flags.
//! Headless, and never with the user's own keys, advisories or remembered choices.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use binaric::advisory::{sign_payload, Retraction, Severity};
use binaric::bui::Cmd;
use binaric::bundle::{write_keypair_files, Bundle, BundleKeyFile, SIG_ALG_ED25519};
use binaric::hash::canonicalize_and_hash;
use binaric::msg::SigningKey;
use binaric::sexpr::parse_program;
use binaric::store::Store;
use binaric::trust::{entry_for_add, write_trust_entry};
use binaric_ui::launcher::grants::{self, Choices, Net};
use binaric_ui::launcher::inspect::{clean, preflight, Kind, Places, Preflight, Signer};
use binaric_ui::launcher::terminal::quote;
use binaric_ui::launcher::view::{Action, Effect, Field, Page, Sheet, Toggle};
use binaric_ui::render::{to_png, FontMode, Renderer};

const WINDOW: &str = "(program [ui] ((%w (cap window))) -> ((cap window))
  ((%w1 %ok %err) (bedrock ui_present %w #x\"4255493101ff0000ff\"))
  (results %w1))";
const LIBRARY: &str = "(program [] ((%x i64)) -> (i64) (results (prim add %x 1)))";
const TOOL: &str = "(program [io] ((%o (cap stdout))) -> ((cap stdout)) (results %o))";

/// A window app that takes `caps` and draws one blue frame.
fn asking(effects: &str, caps: &[&str]) -> String {
    let each = |f: &dyn Fn(usize, &str) -> String| -> String {
        caps.iter().enumerate().map(|(i, c)| f(i, c)).collect()
    };
    format!(
        "(program [ui {effects}] ((%w (cap window)){}) -> ((cap window){})
  ((%w1 %ok %err) (bedrock ui_present %w #x\"4255493101ff0000ff\"))
  (results %w1{}))",
        each(&|i, c| format!(" (%c{i} (cap {c}))")),
        each(&|_, c| format!(" (cap {c})")),
        each(&|i, _| format!(" %c{i}")),
    )
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir =
            std::env::temp_dir().join(format!("binaric-launcher-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn bundle(&self, roots: &[(&str, &str)]) -> PathBuf {
        let store = Store::open(self.join("store")).unwrap();
        let mut names = Vec::new();
        for (name, src) in roots {
            let program = parse_program(src).unwrap();
            let hash = store
                .put(&canonicalize_and_hash(&program).unwrap())
                .unwrap();
            store.bind_name(name, hash).unwrap();
            names.push(name.to_string());
        }
        let (raw, _) = Bundle::export_from_store(&store, &names, false, None).unwrap();
        let path = self.join("app.bnr");
        fs::write(&path, raw).unwrap();
        path
    }

    fn key(&self, name: &str) -> BundleKeyFile {
        write_keypair_files(&self.join(name), SIG_ALG_ED25519)
            .unwrap()
            .0
    }

    fn sign(&self, path: &Path, key: &BundleKeyFile) {
        let (alg, public, secret) = key.decoded_keys().unwrap();
        let raw = fs::read(path).unwrap();
        let (signed, _) = Bundle::sign_bundle_bytes(&raw, alg, &public, &secret).unwrap();
        fs::write(path, signed).unwrap();
    }

    fn trust(&self, name: &str) {
        let entry = entry_for_add(
            &self.join(&format!("{name}.bpub.json")),
            "Ada's key",
            vec![],
        )
        .unwrap();
        write_trust_entry(&self.join("trust"), &entry).unwrap();
    }

    fn places(&self) -> Places {
        Places {
            trust_dir: Some(self.join("trust")),
            advisory_cache: Some(self.join("advisories")),
        }
    }

    fn look(&self, path: &Path) -> Preflight {
        preflight(path, &self.places()).unwrap()
    }

    fn sheet(&self, path: &Path) -> Sheet {
        Sheet::new(
            Some(preflight(path, &self.places())),
            Some(self.join("saved")),
        )
    }

    fn cli(&self, args: &[OsString]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_binaric-ui"))
            .current_dir(&self.0)
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("WAYLAND_SOCKET")
            .env("BINARIC_LAUNCHER_DIR", self.join("saved"))
            .env("BINARIC_TRUST_DIR", self.join("trust"))
            .env("BINARIC_ADVISORY_CACHE", self.join("advisories"))
            .args(args)
            .output()
            .unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn os(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// The text of the sheet at a usual size. `$BINARIC_SHEET_SHOTS` names a directory to also
/// write it to as a PNG, to look at.
fn shown(sheet: &mut Sheet, name: &str) -> String {
    let mut renderer = Renderer::new(FontMode::BuiltinOnly);
    let frame = sheet.frame(&mut renderer, (680, 640));
    if let Some(dir) = std::env::var_os("BINARIC_SHEET_SHOTS") {
        let pixmap = renderer.render(&frame, 680, 640, 1.0).unwrap();
        let path = Path::new(&dir).join(format!("{name}.png"));
        fs::write(path, to_png(&pixmap).unwrap()).unwrap();
    }
    let text: Vec<_> = frame
        .iter()
        .filter_map(|c| match c {
            Cmd::DrawText { text, .. } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    text.join("\n")
}

fn says(text: &str, want: &str) {
    assert!(text.contains(want), "no '{want}' in:\n{text}");
}

fn all_on(folder: &Path) -> Choices {
    Choices {
        net: Net::Custom,
        net_text: "10.0.0.0/8".to_string(),
        folder: folder.to_str().unwrap().to_string(),
        dns: true,
        sched: true,
        mono: true,
        clipboard: true,
        trust: true,
        fullscreen: true,
    }
}

const EVERY_CAP: [&str; 7] = [
    "net",
    "dns",
    "fs_root",
    "clipboard",
    "trust",
    "sched",
    "mono",
];

fn greedy() -> String {
    asking("net fs clipboard trust sched clock", &EVERY_CAP)
}

#[test]
fn roots_are_sorted_into_window_apps_tools_and_libraries() {
    let dir = Dir::new("kinds");
    let path = dir.bundle(&[("app", WINDOW), ("tool", TOOL), ("lib", LIBRARY)]);
    let pre = dir.look(&path);
    let find = |name: &str| pre.roots.iter().find(|r| r.name == name).unwrap();
    assert_eq!(find("app").kind, Kind::Gui);
    assert_eq!(find("app").refusal, None);
    assert_eq!(find("tool").kind, Kind::Cli);
    assert_eq!(find("lib").kind, Kind::Library);
    assert_eq!(find("lib").signature, "(i64) -> (i64)");
    assert_eq!(pre.signer, Signer::Unsigned);
    assert!(!pre.advisories_checked);
    assert_eq!(
        pre.file_hash,
        binaric::ui::blake3_hex(&fs::read(&path).unwrap())
    );
    // The only window app is the one to open on; the others are a click away.
    let mut sheet = dir.sheet(&path);
    assert_eq!(sheet.root().unwrap().name, "app");
    says(&shown(&mut sheet, "window-only"), "UNSIGNED");
    sheet.act(Action::Page(Page::Roots));
    says(&shown(&mut sheet, "roots"), "command line");
    sheet.act(Action::Page(Page::Contents));
    says(&shown(&mut sheet, "contents"), "lib   (pure)");
}

#[test]
fn files_that_are_not_bundles_say_so() {
    let dir = Dir::new("junk");
    let junk = dir.join("junk.bnr");
    fs::write(&junk, "BNR1 not a bundle").unwrap();
    let why = |p: &Path| preflight(p, &dir.places()).unwrap_err();
    says(&why(&junk), "not a Binaric bundle");
    says(&why(&dir.join("absent.bnr")), "cannot read");
    says(&why(&dir.0), "it is not a file");
    fs::write(&junk, b"BINARIC\0 cut short").unwrap();
    says(&why(&junk), "damaged");
    let mut sheet = dir.sheet(&junk);
    says(&shown(&mut sheet, "damaged"), "damaged");
    assert_eq!(sheet.act(Action::Run), Effect::None);
}

#[test]
fn a_signer_is_trusted_unknown_or_invalid() {
    let dir = Dir::new("signer");
    let path = dir.bundle(&[("app", WINDOW)]);
    let key = dir.key("ada");
    dir.sign(&path, &key);
    let Signer::Unknown { fingerprint } = dir.look(&path).signer else {
        panic!("not unknown");
    };
    dir.trust("ada");
    assert_eq!(
        dir.look(&path).signer,
        Signer::Trusted {
            label: "Ada's key".to_string(),
            fingerprint
        }
    );
    let mut sheet = dir.sheet(&path);
    says(&shown(&mut sheet, "trusted"), "TRUSTED SIGNER");
    assert_eq!(sheet.held_back(), None);

    let mut bad = fs::read(&path).unwrap();
    let at = bad.windows(64).rposition(|w| w != [0; 64]).unwrap();
    bad[at + 63] ^= 1;
    fs::write(&path, bad).unwrap();
    // Refused as a file or shown as invalid, but never run.
    let mut sheet = dir.sheet(&path);
    let text = shown(&mut sheet, "invalid");
    assert!(
        text.contains("INVALID SIGNATURE") || text.contains("signature"),
        "{text}"
    );
    assert!(sheet.held_back().is_some());
    assert_eq!(sheet.act(Action::Run), Effect::None);
}

#[test]
fn a_retracted_app_needs_the_warning_read_every_time() {
    let dir = Dir::new("retracted");
    let path = dir.bundle(&[("app", WINDOW)]);
    let key = dir.key("ada");
    dir.sign(&path, &key);
    dir.trust("ada");
    let messages = dir.join("advisories").join("messages");
    fs::create_dir_all(&messages).unwrap();
    assert!(dir.look(&path).advisories_checked);
    assert!(dir.look(&path).notices.is_empty());

    let retraction = Retraction {
        target_hash: dir.look(&path).roots[0].hash.clone(),
        superseded_by: None,
        severity: Severity::Security,
        reason: "leaks the window title".to_string(),
        seq: 1,
    };
    let envelope = sign_payload(&retraction, &SigningKey::from_key_file(&key).unwrap()).unwrap();
    fs::write(
        messages.join("one.bmsg.json"),
        serde_json::to_vec(&envelope).unwrap(),
    )
    .unwrap();
    for _ in 0..2 {
        let mut sheet = dir.sheet(&path);
        let text = shown(&mut sheet, "retracted");
        says(&text, "RETRACTED");
        says(&text, "leaks the window title");
        assert!(!sheet.actions().contains(&Action::Run));
        assert_eq!(sheet.act(Action::Run), Effect::None);
        sheet.act(Action::Toggle(Toggle::Acknowledge));
        sheet.act(Action::Toggle(Toggle::Remember));
        assert!(matches!(sheet.act(Action::Run), Effect::Run(_)));
    }

    // A terminal is no way around it.
    let tool = dir.bundle(&[("tool", TOOL)]);
    let retraction = Retraction {
        target_hash: dir.look(&tool).roots[0].hash.clone(),
        ..retraction
    };
    let envelope = sign_payload(&retraction, &SigningKey::from_key_file(&key).unwrap()).unwrap();
    fs::write(
        messages.join("two.bmsg.json"),
        serde_json::to_vec(&envelope).unwrap(),
    )
    .unwrap();
    let mut sheet = dir.sheet(&tool);
    shown(&mut sheet, "retracted-tool");
    assert_eq!(sheet.act(Action::Terminal), Effect::None);
    sheet.act(Action::Toggle(Toggle::Acknowledge));
    assert_eq!(sheet.act(Action::Terminal), Effect::Terminal);

    // A message that cannot be read is not passed over in silence, and neither is a cache.
    fs::write(messages.join("one.bmsg.json"), "{").unwrap();
    assert_eq!(dir.look(&path).advisories_ignored.len(), 1);
    says(&shown(&mut dir.sheet(&path), "ignored"), "1 left out");
    for i in 0..=binaric::advisory::MAX_ADVISORY_FILES {
        fs::write(messages.join(format!("{i}.bmsg.json")), "").unwrap();
    }
    let pre = dir.look(&path);
    assert!(pre.notices.iter().any(|n| n.blocking), "{:?}", pre.notices);
}

#[test]
fn nothing_is_granted_until_it_is_chosen() {
    let dir = Dir::new("grants");
    let path = dir.bundle(&[("app", &greedy())]);
    let mut sheet = dir.sheet(&path);
    assert_eq!(*sheet.choices(), Choices::default());
    shown(&mut sheet, "asks");
    assert!(!sheet.actions().contains(&Action::Run), "Run is clickable");
    let root = sheet.root().unwrap().clone();
    assert_eq!(sheet.choices().missing(&root).len(), EVERY_CAP.len());

    for t in [
        Toggle::Dns,
        Toggle::Clipboard,
        Toggle::Trust,
        Toggle::Sched,
        Toggle::Mono,
    ] {
        assert_eq!(sheet.act(Action::Run), Effect::None);
        sheet.act(Action::Toggle(t));
    }
    sheet.act(Action::Net(Net::Custom));
    assert!(sheet.editing());
    sheet.type_text("10.0.0.0/8\n");
    says(&shown(&mut sheet, "typing"), "Limit: cidr:10.0.0.0/8");
    assert_eq!(sheet.held_back().unwrap(), "Still needed: folder.");
    sheet.act(Action::Edit(Field::Folder));
    sheet.type_text("relative");
    assert!(sheet.held_back().is_some());
    sheet.erase(true);
    fs::create_dir(dir.join("shared")).unwrap();
    sheet.act(Action::BrowseTo(dir.0.clone()));
    says(&shown(&mut sheet, "browse"), "shared");
    sheet.act(Action::BrowseTo(dir.join("shared")));
    sheet.act(Action::BrowsePick);
    assert_eq!(sheet.held_back(), None);
    shown(&mut sheet, "ready");
    assert!(sheet.actions().contains(&Action::Run));

    let Effect::Run(args) = sheet.act(Action::Run) else {
        panic!("did not run");
    };
    let folder = dir.join("shared");
    let hash = sheet.preflight().unwrap().file_hash.clone();
    let want = [
        "run",
        path.to_str().unwrap(),
        "--root",
        "app",
        "--expect-blake3",
        &hash,
        "--allow-net",
        "cidr:10.0.0.0/8",
        "--fs-root",
        folder.to_str().unwrap(),
        "--allow-dns",
        "--allow-sched",
        "--allow-mono",
        "--allow-clipboard",
        "--allow-trust",
    ];
    assert_eq!(args, os(&want));

    // The real command line takes them, and only for these bytes.
    let headless = os(&["--screenshot", "out.png", "--width", "8", "--height", "8"]);
    let args = [args, headless].concat();
    let o = dir.cli(&args);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(dir.join("out.png").exists());
    dir.bundle(&[("app", WINDOW)]);
    let o = dir.cli(&args);
    assert!(!o.status.success());
    says(&stderr(&o), "is not the file that was approved");
}

#[test]
fn choices_the_app_does_not_ask_for_are_not_passed() {
    let dir = Dir::new("extra");
    let path = dir.bundle(&[("app", WINDOW)]);
    let pre = dir.look(&path);
    let args = all_on(&dir.0).run_args(&pre, &pre.roots[0]).unwrap();
    assert_eq!(args.len(), 6, "{args:?}");
}

#[test]
fn remembered_choices_fill_in_but_do_not_run_and_belong_to_one_program() {
    let dir = Dir::new("remember");
    let path = dir.bundle(&[("app", &asking("clipboard", &["clipboard"]))]);
    let mut sheet = dir.sheet(&path);
    sheet.act(Action::Toggle(Toggle::Clipboard));
    assert!(matches!(sheet.act(Action::Run), Effect::Run(_)));
    let mut sheet = dir.sheet(&path);
    assert!(!sheet.choices().clipboard, "remembered without asking");
    sheet.act(Action::Toggle(Toggle::Clipboard));
    sheet.act(Action::Toggle(Toggle::Remember));
    assert!(matches!(sheet.act(Action::Run), Effect::Run(_)));

    let mut sheet = dir.sheet(&path);
    assert!(sheet.choices().clipboard);
    says(
        &shown(&mut sheet, "recalled"),
        "Filled in from the last time",
    );
    // Unticked: forgotten at the next run.
    sheet.act(Action::Toggle(Toggle::Remember));
    assert!(matches!(sheet.act(Action::Run), Effect::Run(_)));
    assert!(!dir.sheet(&path).choices().clipboard);

    // Same name and capability, other program.
    let saved = dir.join("saved");
    let root = dir.look(&path).roots[0].clone();
    let all = all_on(&dir.0);
    grants::save(&saved, &root, &all).unwrap();
    assert_eq!(grants::load(&saved, &root), Some(all));
    let other = asking("clipboard", &["clipboard"]).replace("0000ff\"", "00ff00\"");
    let path = dir.bundle(&[("app", &other)]);
    let changed = dir.look(&path).roots[0].clone();
    assert_ne!(changed.hash, root.hash);
    assert_eq!(grants::load(&saved, &changed), None);
    // Nor can one program's file be passed off as another's.
    fs::copy(
        saved.join(format!("{}.json", root.hash)),
        saved.join(format!("{}.json", changed.hash)),
    )
    .unwrap();
    assert_eq!(grants::load(&saved, &changed), None);
}

#[test]
fn typed_network_limits_become_policies() {
    let policy = |text: &str| {
        let c = Choices {
            net: Net::Custom,
            net_text: text.to_string(),
            ..Choices::default()
        };
        c.policy().map(|p| p.unwrap().text().to_string())
    };
    for (typed, want) in [
        ("example.com", "host:example.com"),
        (" example.com:443 ", "host:example.com;port:443"),
        ("192.168.1.7", "host:192.168.1.7"),
        ("10.0.0.0/8", "cidr:10.0.0.0/8"),
        ("lan", "lan"),
    ] {
        assert_eq!(policy(typed).as_deref(), Ok(want), "{typed}");
    }
    for typed in ["", "any", "https://example.com", "a b", "example.com:http"] {
        assert!(policy(typed).is_err(), "{typed}");
    }
}

#[test]
fn a_command_line_app_offers_its_command_and_no_run() {
    let dir = Dir::new("tool");
    let path = dir.bundle(&[("tool", TOOL)]);
    let mut sheet = dir.sheet(&path);
    let text = shown(&mut sheet, "tool");
    says(&text, "runs in a terminal");
    says(&text, "stdout");
    assert!(!sheet.actions().contains(&Action::Run));
    assert_eq!(sheet.act(Action::Run), Effect::None);
    let Effect::Copy(command) = sheet.act(Action::Copy) else {
        panic!("nothing to copy");
    };
    says(&command, " run ");
    says(&command, path.to_str().unwrap());

    let path = dir.bundle(&[("lib", LIBRARY)]);
    let mut sheet = dir.sheet(&path);
    says(
        &shown(&mut sheet, "library"),
        "for other Binaric programs to call",
    );
    assert!(!sheet.actions().contains(&Action::Copy));
}

#[test]
fn hostile_names_are_shown_and_quoted_safely() {
    assert_eq!(
        clean("a\u{202e}b\nc\u{200b}", 10),
        "a\u{fffd}b\u{fffd}c\u{fffd}"
    );
    assert_eq!(clean("abcdef", 3), "abc…");
    assert_eq!(quote("/a/b-1.bnr", false).unwrap(), "/a/b-1.bnr");
    assert_eq!(quote("a'; rm x", false).unwrap(), r"'a'\''; rm x'");
    assert_eq!(quote("$(x)", false).unwrap(), "'$(x)'");
    assert_eq!(quote("-x", false).unwrap(), "'-x'");
    assert_eq!(
        quote(r"C:\my apps\a.bnr", true).unwrap(),
        r#""C:\my apps\a.bnr""#
    );
    for bad in ["%PATH%", "a\"b", "$x", "`x", "a\nb"] {
        assert!(quote(bad, true).is_err(), "{bad}");
    }
    assert!(quote("a\nb", false).is_err());
}

#[test]
fn clicks_land_on_what_is_visible_and_long_pages_scroll() {
    let dir = Dir::new("clicks");
    let path = dir.bundle(&[("app", &greedy())]);
    let mut sheet = dir.sheet(&path);
    let mut renderer = Renderer::new(FontMode::BuiltinOnly);
    let mut seen = Vec::new();
    for _ in 0..40 {
        sheet.frame(&mut renderer, (480, 360));
        // Between the bars only the page answers; in the footer only the footer does.
        for y in 0..360 {
            for x in (0..480).step_by(8) {
                let hit = sheet.hit((x, y));
                if (64..296).contains(&y) {
                    assert_ne!(hit, Some(Action::Close));
                    seen.extend(hit);
                } else {
                    assert!(matches!(hit, None | Some(Action::Close)), "{hit:?}");
                }
            }
        }
        seen.dedup();
        sheet.scroll_by(60);
    }
    for want in [
        Action::Net(Net::Lan),
        Action::Browse,
        Action::Toggle(Toggle::Mono),
        Action::Toggle(Toggle::Remember),
        Action::Page(Page::Contents),
    ] {
        assert!(seen.contains(&want), "{want:?} cannot be reached");
    }
    // The keyboard reaches the same things.
    sheet.scroll_by(-10_000);
    sheet.frame(&mut renderer, (480, 360));
    sheet.move_focus(false);
    let first = sheet.focused();
    assert!(first.is_some());
    sheet.move_focus(false);
    assert_ne!(sheet.focused(), first);
    sheet.move_focus(true);
    assert_eq!(sheet.focused(), first);
}

#[test]
fn the_sheet_can_be_drawn_without_a_display() {
    let dir = Dir::new("shot");
    let path = dir.bundle(&[("app", WINDOW)]);
    let o = dir.cli(&os(&[
        "open",
        path.to_str().unwrap(),
        "--screenshot",
        "sheet.png",
    ]));
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(fs::read(dir.join("sheet.png")).unwrap().len() > 1000);
    assert!(!dir.join("saved").exists(), "looking saved something");
    let o = dir.cli(&os(&["open", "--frobnicate"]));
    assert!(!o.status.success());
    says(&stderr(&o), "unknown option");
}
