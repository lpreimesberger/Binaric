//! The `binaric-ui` command line, and the entry of `binaric-launcher`.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process;

use crate::app::{
    load_trust_ring, parse_blake3, parse_fuel, parse_side, read_script, App, Engine, Fullscreen,
    Launch, LoadOptions, NetGrant, Offer,
};
use crate::{launcher, pack};

const USAGE: &str = "usage: binaric-ui run <app.bnr|app.sexpr> [options] [-- <app args>...]
       binaric-ui open [app.bnr]                         choose what an app may do, then run it
       binaric-ui pack <app.bnr> -o <output> [options]   (see binaric-ui pack --help)

options:
  --root <name>            Root name when the bundle has multiple roots
  --store <dir>            Store resolving a .sexpr's calls (default: ./.binaric if present)
  --title <str>            Window title (default: the file name)
  --width <px>             Window width in logical pixels (default: 960)
  --height <px>            Window height in logical pixels (default: 640)
  --engine birc|interp     Execution backend (default: birc)
  --fuel <n|unlimited>     Step budget (default: unlimited; 10000000 with --screenshot)
  --trust <key.bpub.json>  Require a signature by a trusted key (repeatable, .bnr only)
  --expect-blake3 <hex>    Refuse the app unless the file has this BLAKE3 hash
  --require-signed         Reject unsigned or unverified bundles (.bnr only)
  --advisories <dir>       Warn on cell advisories matching this .bnr (non-blocking)
  --use-advisory-cache     Warn from the local GHSA advisory cache (non-blocking)
  --offline                Skip automatic runtime advisory refresh
  --screenshot <out.png>   Run without a display and write the last presented frame
  --events <events.json>   Scripted window events (with --screenshot)
  --trace <out.json>       Record polls, events, frames, titles, fullscreen, image and font
                           loads as JSON (with --screenshot)
  --frames <dir>           Write every presented frame as frame_0001.png, ... (with --screenshot)
  --fs-root <dir>          Grant (cap fs_root) rooted at this directory
  --allow-clipboard        Grant (cap clipboard)
  --clipboard <text>       Initial headless clipboard text (with --screenshot and --allow-clipboard)
  --allow-trust            Grant (cap trust) loaded from the default user trust directory
  --trust-dir <dir>        Grant (cap trust) loaded from this directory (implies --allow-trust)
  --allow-mono             Grant (cap mono); with --screenshot the clock is scripted (delay_ms)
  --allow-args             Grant (cap args): the arguments after --
  --allow-net <policy|any> Grant (cap net), limited to a host:, cidr: or lan policy, or 'any'
  --allow-dns              Grant (cap dns): name lookup
  --allow-sched            Grant (cap sched): spawn and channels
  --fullscreen             Start fullscreen and let the app switch (not with --screenshot)
  --allow-fullscreen       Start windowed and let the app switch to fullscreen

The app is granted (cap window). --fs-root also grants (cap fs_root). --allow-clipboard grants (cap clipboard). --allow-trust or --trust-dir grants (cap trust). --allow-mono grants (cap mono). --allow-args grants (cap args). --allow-net grants (cap net), --allow-dns grants (cap dns) and --allow-sched grants (cap sched). Keyless crypto (hashes and signature verify) needs no extra flag. Alt+F11 or Super+Escape always leaves fullscreen.";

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
    trace: Option<PathBuf>,
    frames: Option<PathBuf>,
    allow_mono: bool,
    allow_args: bool,
    allow_net: Option<NetGrant>,
    allow_dns: bool,
    allow_sched: bool,
    advisories: Option<PathBuf>,
    use_advisory_cache: bool,
    offline: bool,
    /// Everything after `--`.
    app_args: Vec<Vec<u8>>,
}

pub fn main() {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    // A packed app never reaches the normal command line, whatever its arguments.
    let result = match pack::open_self() {
        Ok(Some(packed)) => packed.run(&args),
        Ok(None) => run_cli(&args),
        Err(e) => Err(e),
    };
    finish(result);
}

/// `binaric-launcher [app.bnr]`. It starts apps as `binaric-launcher run ...`, which is
/// `binaric-ui run ...` without a console window on Windows.
pub fn launcher_main() {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    finish(match args.first() {
        Some(first) if first == "run" => run_cli(&args),
        _ => launcher::cmd_open(&args),
    });
}

fn finish(result: Result<u8, String>) {
    match result {
        Ok(0) => {}
        // The app's own `exit_set` status, once it has returned.
        Ok(code) => process::exit(i32::from(code)),
        Err(msg) => {
            eprintln!("error: {msg}");
            // Also ends a VM thread that outlived its window.
            process::exit(1);
        }
    }
}

fn run_cli(args: &[OsString]) -> Result<u8, String> {
    match args.first().and_then(|a| a.to_str()) {
        None => {
            println!("{USAGE}");
            binaric::console::pause_if_launched_alone();
            Ok(0)
        }
        Some("help" | "--help" | "-h") => {
            println!("{USAGE}");
            Ok(0)
        }
        Some("version" | "--version" | "-V") => {
            println!("binaric-ui {}", binaric::VERSION);
            Ok(0)
        }
        Some("run")
            if args[1..]
                .iter()
                .take_while(|a| *a != "--")
                .any(|a| a == "--help" || a == "-h") =>
        {
            println!("{USAGE}");
            Ok(0)
        }
        Some("run") => cmd_run(parse_run_args(&args[1..])?),
        Some("open") => launcher::cmd_open(&args[1..]),
        Some(launcher::terminal::HELPER) => launcher::terminal::helper(&args[1..]),
        Some("pack") => pack::cmd_pack(&args[1..]).map(|()| 0),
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
        trace: None,
        frames: None,
        allow_mono: false,
        allow_args: false,
        allow_net: None,
        allow_dns: false,
        allow_sched: false,
        advisories: None,
        use_advisory_cache: false,
        offline: false,
        app_args: Vec::new(),
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let flag = arg.to_str().unwrap_or_default();
        if flag == "--" {
            out.app_args = it.by_ref().map(|a| a.as_encoded_bytes().to_vec()).collect();
            break;
        }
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
        if flag == "--allow-mono" {
            out.allow_mono = true;
            continue;
        }
        if flag == "--allow-args" {
            out.allow_args = true;
            continue;
        }
        if flag == "--allow-dns" {
            out.allow_dns = true;
            continue;
        }
        if flag == "--allow-sched" {
            out.allow_sched = true;
            continue;
        }
        if flag == "--use-advisory-cache" {
            out.use_advisory_cache = true;
            continue;
        }
        if flag == "--offline" {
            out.offline = true;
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
                | "--expect-blake3"
                | "--fuel"
                | "--trust"
                | "--screenshot"
                | "--events"
                | "--fs-root"
                | "--allow-net"
                | "--clipboard"
                | "--trust-dir"
                | "--advisories"
                | "--trace"
                | "--frames"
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
        let side = || parse_side(flag, text()?);
        match flag {
            "--root" => out.load.root = Some(text()?.to_string()),
            "--store" => out.load.store = Some(PathBuf::from(value)),
            "--trust" => out.load.trust.push(PathBuf::from(value)),
            "--expect-blake3" => out.load.expect_blake3 = Some(parse_blake3(text()?)?),
            "--title" => out.title = Some(text()?.to_string()),
            "--width" => out.size.0 = side()?,
            "--height" => out.size.1 = side()?,
            "--screenshot" => out.screenshot = Some(PathBuf::from(value)),
            "--events" => out.events = Some(PathBuf::from(value)),
            "--fs-root" => out.fs_root = Some(PathBuf::from(value)),
            "--allow-net" => out.allow_net = Some(NetGrant::parse(text()?)?),
            "--clipboard" => out.clipboard = Some(text()?.to_string()),
            "--trace" => out.trace = Some(PathBuf::from(value)),
            "--frames" => out.frames = Some(PathBuf::from(value)),
            "--trust-dir" => {
                out.trust_dir = Some(PathBuf::from(value));
                out.allow_trust = true;
            }
            "--advisories" => out.advisories = Some(PathBuf::from(value)),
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
    if (out.trace.is_some() || out.frames.is_some()) && out.screenshot.is_none() {
        return Err("--trace and --frames apply only with --screenshot".to_string());
    }
    if !out.app_args.is_empty() && !out.allow_args {
        return Err("arguments after -- need --allow-args (which grants (cap args))".to_string());
    }
    if out.clipboard.is_some() && (!out.allow_clipboard || out.screenshot.is_none()) {
        return Err("--clipboard applies only with --screenshot and --allow-clipboard".to_string());
    }
    Ok(out)
}

fn cmd_run(args: RunArgs) -> Result<u8, String> {
    let script = read_script(args.events.as_deref())?;
    if let Some(root) = &args.fs_root {
        let meta =
            std::fs::metadata(root).map_err(|e| format!("--fs-root '{}': {e}", root.display()))?;
        if !meta.is_dir() {
            return Err(format!("--fs-root '{}' is not a directory", root.display()));
        }
    }
    let trust = if args.allow_trust {
        let ring = load_trust_ring(args.trust_dir.as_deref())?;
        Some(binaric::trust::merge_bpub_files(ring, &args.load.trust)?)
    } else {
        None
    };
    let app = App::load_granted(
        &args.app,
        &args.load,
        Offer {
            net: args.allow_net,
            dns: args.allow_dns,
            sched: args.allow_sched,
            fs_root: args.fs_root.clone(),
            clipboard: args.allow_clipboard,
            trust,
            mono: args.allow_mono,
            args: args.allow_args.then_some(args.app_args),
        },
    )?
    .with_fullscreen(args.fullscreen);
    if args.advisories.is_some() || args.use_advisory_cache {
        let adv_trust = binaric::advisory::TrustOpts {
            trust: args.load.trust.clone(),
            trust_auditor: Vec::new(),
            trust_dir: args.trust_dir.clone(),
            use_store: args.allow_trust && args.trust_dir.is_none(),
        };
        app.warn_advisories(
            args.advisories.as_deref(),
            args.use_advisory_cache,
            &adv_trust,
        );
    }
    binaric::advisory_sync::maybe_refresh_and_warn_runtime(
        binaric::advisory::RuntimeComponent::BinaricUi,
        binaric::VERSION,
        Some(app.effects()),
        args.offline || args.screenshot.is_some(),
    );
    let title = args.title.unwrap_or_else(|| {
        args.app
            .file_name()
            .unwrap_or(args.app.as_os_str())
            .to_string_lossy()
            .into_owned()
    });
    app.launch(Launch {
        engine: args.engine,
        fuel: args.fuel,
        title,
        size: args.size,
        screenshot: args.screenshot,
        script,
        clipboard: args.clipboard,
        trace: args.trace,
        frames: args.frames,
    })
}
