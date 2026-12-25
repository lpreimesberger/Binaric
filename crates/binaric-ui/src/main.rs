//! The `binaric-ui` command.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process;

use binaric_ui::app::{App, Engine, Fullscreen, LoadOptions};
use binaric_ui::render::{to_png, FontMode, MAX_CANVAS};
use binaric_ui::{events, headless, live};

const USAGE: &str = "usage: binaric-ui run <app.bnr|app.sexpr> [options]

options:
  --root <name>            Root name when the bundle has multiple roots
  --store <dir>            Store resolving a .sexpr's calls (default: ./.binaric if present)
  --title <str>            Window title (default: the file name)
  --width <px>             Window width in logical pixels (default: 960)
  --height <px>            Window height in logical pixels (default: 640)
  --engine birc|interp     Execution backend (default: birc)
  --fuel <n|unlimited>     Step budget (default: unlimited; 10000000 with --screenshot)
  --trust <key.bpub.json>  Require a signature by a trusted key (repeatable, .bnr only)
  --require-signed         Reject unsigned or unverified bundles (.bnr only)
  --screenshot <out.png>   Run without a display and write the last presented frame
  --events <events.json>   Scripted window events (with --screenshot)
  --fs-root <dir>          Grant (cap fs_root) rooted at this directory
  --allow-clipboard        Grant (cap clipboard)
  --clipboard <text>       Initial headless clipboard text (with --screenshot and --allow-clipboard)
  --allow-trust            Grant (cap trust) loaded from the default user trust directory
  --trust-dir <dir>        Grant (cap trust) loaded from this directory (implies --allow-trust)
  --fullscreen             Start fullscreen and let the app switch (not with --screenshot)
  --allow-fullscreen       Start windowed and let the app switch to fullscreen

The app is granted (cap window). --fs-root also grants (cap fs_root). --allow-clipboard grants (cap clipboard). --allow-trust or --trust-dir grants (cap trust). Keyless crypto (hashes and signature verify) needs no extra flag. Alt+F11 or Super+Escape always leaves fullscreen.";

struct RunArgs {
    app: PathBuf,
    load: LoadOptions,
    title: Option<String>,
    size: (u32, u32),
    engine: Engine,
    fuel: Option<u64>,
    screenshot: Option<PathBuf>,
    events: Option<PathBuf>,
    fs_root: Option<PathBuf>,
    allow_clipboard: bool,
    clipboard: Option<String>,
    allow_trust: bool,
    trust_dir: Option<PathBuf>,
    fullscreen: Fullscreen,
}

fn main() {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if let Err(msg) = run_cli(&args) {
        eprintln!("error: {msg}");
        // Also ends a VM thread that outlived its window.
        process::exit(1);
    }
}

fn run_cli(args: &[OsString]) -> Result<(), String> {
    match args.first().and_then(|a| a.to_str()) {
        None | Some("help" | "--help" | "-h") => {
            println!("{USAGE}");
            Ok(())
        }
        Some("version" | "--version" | "-V") => {
            println!("binaric-ui {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("run") if args[1..].iter().any(|a| a == "--help" || a == "-h") => {
            println!("{USAGE}");
            Ok(())
        }
        Some("run") => cmd_run(parse_run_args(&args[1..])?),
        Some(other) => Err(format!("unknown command '{other}'\n\n{USAGE}")),
    }
}

fn parse_run_args(args: &[OsString]) -> Result<RunArgs, String> {
    let mut app = None;
    let mut out = RunArgs {
        app: PathBuf::new(),
        load: LoadOptions::default(),
        title: None,
        size: (960, 640),
        engine: Engine::default(),
        fuel: None,
        screenshot: None,
        events: None,
        fs_root: None,
        allow_clipboard: false,
        clipboard: None,
        allow_trust: false,
        trust_dir: None,
        fullscreen: Fullscreen::Denied,
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let flag = arg.to_str().unwrap_or_default();
        if !flag.starts_with("--") {
            if app.replace(PathBuf::from(arg)).is_some() {
                return Err(format!("unexpected argument '{}'", arg.to_string_lossy()));
            }
            continue;
        }
        if flag == "--require-signed" {
            out.load.require_signed = true;
            continue;
        }
        if flag == "--allow-clipboard" {
            out.allow_clipboard = true;
            continue;
        }
        if flag == "--allow-trust" {
            out.allow_trust = true;
            continue;
        }
        if flag == "--fullscreen" {
            out.fullscreen = Fullscreen::Start;
            continue;
        }
        if flag == "--allow-fullscreen" {
            if out.fullscreen == Fullscreen::Denied {
                out.fullscreen = Fullscreen::Allowed;
            }
            continue;
        }
        if !matches!(
            flag,
            "--root"
                | "--store"
                | "--title"
                | "--width"
                | "--height"
                | "--engine"
                | "--fuel"
                | "--trust"
                | "--screenshot"
                | "--events"
                | "--fs-root"
                | "--clipboard"
                | "--trust-dir"
        ) {
            return Err(format!("unknown option '{flag}'\n\n{USAGE}"));
        }
        let value = it
            .next()
            .ok_or_else(|| format!("{flag} requires a value"))?;
        let text = || {
            value
                .to_str()
                .ok_or_else(|| format!("value for {flag} is not valid UTF-8"))
        };
        let side = || {
            text()?
                .parse::<u32>()
                .ok()
                .filter(|v| (1..=MAX_CANVAS).contains(v))
                .ok_or_else(|| format!("invalid {flag} (expected 1..={MAX_CANVAS})"))
        };
        match flag {
            "--root" => out.load.root = Some(text()?.to_string()),
            "--store" => out.load.store = Some(PathBuf::from(value)),
            "--trust" => out.load.trust.push(PathBuf::from(value)),
            "--title" => out.title = Some(text()?.to_string()),
            "--width" => out.size.0 = side()?,
            "--height" => out.size.1 = side()?,
            "--screenshot" => out.screenshot = Some(PathBuf::from(value)),
            "--events" => out.events = Some(PathBuf::from(value)),
            "--fs-root" => out.fs_root = Some(PathBuf::from(value)),
            "--clipboard" => out.clipboard = Some(text()?.to_string()),
            "--trust-dir" => {
                out.trust_dir = Some(PathBuf::from(value));
                out.allow_trust = true;
            }
            "--engine" => {
                out.engine = match text()? {
                    "birc" => Engine::Birc,
                    "interp" => Engine::Interp,
                    other => return Err(format!("invalid --engine '{other}' (birc or interp)")),
                }
            }
            _ => out.fuel = Some(parse_fuel(text()?)?),
        }
    }
    out.app = app.ok_or_else(|| format!("missing app file\n\n{USAGE}"))?;
    if out.events.is_some() && out.screenshot.is_none() {
        return Err("--events applies only with --screenshot".to_string());
    }
    if out.fullscreen == Fullscreen::Start && out.screenshot.is_some() {
        return Err(
            "--fullscreen needs a display and cannot be combined with --screenshot (use --allow-fullscreen to let the app call ui_set_fullscreen headless)"
                .to_string(),
        );
    }
    if out.clipboard.is_some() && (!out.allow_clipboard || out.screenshot.is_none()) {
        return Err("--clipboard applies only with --screenshot and --allow-clipboard".to_string());
    }
    Ok(out)
}

fn parse_fuel(raw: &str) -> Result<u64, String> {
    if matches!(raw, "unlimited" | "none" | "inf") {
        return Ok(u64::MAX);
    }
    match raw.parse::<u64>() {
        Ok(0) | Err(_) => Err(format!(
            "invalid --fuel '{raw}' (expected positive integer or 'unlimited')"
        )),
        Ok(n) => Ok(n),
    }
}

fn cmd_run(args: RunArgs) -> Result<(), String> {
    let script = match &args.events {
        Some(path) => {
            let json = std::fs::read_to_string(path)
                .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
            events::parse_events(&json)?
        }
        None => headless::default_events(),
    };
    if let Some(root) = &args.fs_root {
        let meta =
            std::fs::metadata(root).map_err(|e| format!("--fs-root '{}': {e}", root.display()))?;
        if !meta.is_dir() {
            return Err(format!("--fs-root '{}' is not a directory", root.display()));
        }
    }
    let trust = load_trust_ring(&args)?;
    let app = App::load_granted(
        &args.app,
        &args.load,
        args.fs_root.clone(),
        args.allow_clipboard,
        trust,
    )?
    .with_fullscreen(args.fullscreen);
    eprintln!("{}", app.banner());
    match args.screenshot {
        Some(out) => {
            let pixmap = headless::screenshot(
                &app,
                args.engine,
                args.fuel.unwrap_or(headless::DEFAULT_FUEL),
                args.size,
                script,
                FontMode::System,
                args.clipboard.clone(),
            )?;
            std::fs::write(&out, to_png(&pixmap)?)
                .map_err(|e| format!("failed to write '{}': {e}", out.display()))
        }
        None => {
            let title = args.title.unwrap_or_else(|| {
                args.app
                    .file_name()
                    .unwrap_or(args.app.as_os_str())
                    .to_string_lossy()
                    .into_owned()
            });
            live::run(
                app,
                args.engine,
                args.fuel.unwrap_or(u64::MAX),
                title,
                args.size,
            )
        }
    }
}

fn load_trust_ring(args: &RunArgs) -> Result<Option<binaric::trust::TrustRing>, String> {
    if !args.allow_trust {
        return Ok(None);
    }
    let ring = if let Some(dir) = &args.trust_dir {
        binaric::trust::load_trust_dir(dir)?
    } else {
        let dir = binaric::trust::default_trust_dir()?;
        binaric::trust::load_trust_dir_or_empty(&dir)?
    };
    let ring = binaric::trust::merge_bpub_files(ring, &args.load.trust)?;
    Ok(Some(ring))
}
