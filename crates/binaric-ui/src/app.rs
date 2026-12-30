//! Loading, verifying and running a UI app. Verification is the `binaric` library's own:
//! bundle decoding and trust (`Bundle::enforce_trust`) for `.bnr`, parse and check for
//! `.sexpr`. This module adds the shell's grant policy: `(cap window)`, plus `(cap fs_root)`
//! with `--fs-root`, `(cap clipboard)` with `--allow-clipboard`, `(cap trust)` with
//! `--allow-trust`, `(cap mono)` with `--allow-mono`, `(cap args)` with `--allow-args`,
//! `(cap net)` with `--allow-net`, `(cap dns)` with `--allow-dns` and `(cap sched)` with
//! `--allow-sched`.
//! Keyless `crypto` (hashes and public-key verify) is allowed; crypto caps are not.

use std::path::{Path, PathBuf};

use binaric::bundle::{
    derive_root_imports, is_bundle_bytes, load_pubkey_file, Bundle, RootImports, TrustedPubKey,
};
use binaric::bytecode::{compile_to_bytecode, vm_exec};
use binaric::hash::{canonicalize_and_hash, CommittedProgram, HashError};
use binaric::interp::{
    exec_with_resolver, EmptyResolver, HostArg, HostEnv, InterpError, NetPolicy, SubgraphResolver,
};
use binaric::ir::{EffectMask, ResourceId, SubgraphHash, Type};
use binaric::os_host::OsHost;
use binaric::sexpr::{parse_program_with_debug_info, CallTargetResolver};
use binaric::store::Store;
use binaric::trust::TrustRing;
use binaric::ui::{ClipboardHost, UiHost};

use crate::events::ScriptEvent;
use crate::render::{to_png, FontMode, MAX_CANVAS};
use crate::{events, headless, live};

/// Effect names by bit, for the banner and refusals.
const EFFECT_NAMES: [(EffectMask, &str); 16] = [
    (EffectMask::IO, "io"),
    (EffectMask::KV, "kv"),
    (EffectMask::SECRET, "secret"),
    (EffectMask::CLOCK, "clock"),
    (EffectMask::HTTP, "http"),
    (EffectMask::FS, "fs"),
    (EffectMask::NET, "net"),
    (EffectMask::CRYPTO, "crypto"),
    (EffectMask::HW, "hw"),
    (EffectMask::RAW, "raw"),
    (EffectMask::SCHED, "sched"),
    (EffectMask::PROC, "proc"),
    (EffectMask::ENV, "env"),
    (EffectMask::UI, "ui"),
    (EffectMask::CLIPBOARD, "clipboard"),
    (EffectMask::TRUST, "trust"),
];

/// The key chords the shell keeps for itself in fullscreen.
pub const EXIT_CHORDS: &str = "Alt+F11 or Super+Escape";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Engine {
    #[default]
    Birc,
    Interp,
}

/// Whether the app's window may cover the whole screen, title bar notice included.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Fullscreen {
    /// `ui_set_fullscreen(true)` is `EACCES`.
    #[default]
    Denied,
    /// `--allow-fullscreen`: starts windowed; the app may switch.
    Allowed,
    /// `--fullscreen`: starts fullscreen; the app may switch.
    Start,
}

/// Longest `--allow-net` policy, so that the notice stays readable.
const MAX_NET_POLICY: usize = 128;

/// `--allow-net <policy|any>`. Built only by [`NetGrant::parse`], so its text is safe to show
/// inside the notice's `net(...)`.
#[derive(Debug, Clone)]
pub struct NetGrant {
    text: String,
    /// `None`: `any`, no restriction.
    policy: Option<NetPolicy>,
}

impl NetGrant {
    /// `any`, or a policy [`NetPolicy::parse`] accepts, made of characters that cannot close or
    /// imitate the notice around it.
    pub fn parse(raw: &str) -> Result<NetGrant, String> {
        let invalid = |why: &str| {
            let shown: String = raw.chars().take(MAX_NET_POLICY).collect();
            format!(
                "invalid --allow-net policy '{}': {why}",
                shown.escape_default()
            )
        };
        let plain = |c: char| c.is_ascii_alphanumeric() || ".-_:;/,*".contains(c);
        if raw.len() > MAX_NET_POLICY || !raw.chars().all(plain) {
            return Err(invalid(&format!(
                "only ASCII letters, digits and . - _ : ; / , * are accepted, at most {MAX_NET_POLICY} characters"
            )));
        }
        let policy = if raw == "any" {
            None
        } else {
            Some(NetPolicy::parse(raw.as_bytes()).map_err(|_| {
                invalid("expected 'any' or a policy such as 'host:<name>;ports:<lo>-<hi>'")
            })?)
        };
        Ok(NetGrant {
            text: raw.to_string(),
            policy,
        })
    }

    /// The policy as it was given.
    pub fn text(&self) -> &str {
        &self.text
    }
}

/// How the notice names a network grant: `net`, or `net(<policy>)` when restricted.
pub(crate) fn net_label(text: &str) -> String {
    if text == "any" {
        "net".to_string()
    } else {
        format!("net({text})")
    }
}

/// What the shell granted beyond the window, as the title bar names it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Grants {
    /// The `--allow-net` text ([`NetGrant::text`]).
    pub net: Option<String>,
    pub dns: bool,
    pub sched: bool,
    pub fs_root: bool,
    pub clipboard: bool,
    pub trust: bool,
    pub fullscreen: bool,
    pub mono: bool,
    pub args: bool,
}

/// The capabilities a launch offers beyond `(cap window)`. An app may take any subset.
#[derive(Debug, Clone, Default)]
pub struct Offer {
    /// `--allow-net`: `(cap net)`, restricted to this policy.
    pub net: Option<NetGrant>,
    /// `--allow-dns`: `(cap dns)`.
    pub dns: bool,
    /// `--allow-sched`: `(cap sched)`, tasks and channels.
    pub sched: bool,
    /// `--fs-root`: `(cap fs_root)` rooted here.
    pub fs_root: Option<PathBuf>,
    /// `--allow-clipboard`: `(cap clipboard)`.
    pub clipboard: bool,
    /// `--allow-trust` / `--trust-dir`: `(cap trust)` with this ring.
    pub trust: Option<TrustRing>,
    /// `--allow-mono`: `(cap mono)`, the monotonic clock (scripted under `--screenshot`).
    pub mono: bool,
    /// `--allow-args`: `(cap args)` with these arguments (those after `--`).
    pub args: Option<Vec<Vec<u8>>>,
}

#[derive(Debug, Clone, Default)]
pub struct LoadOptions {
    /// Root of a multi-root bundle.
    pub root: Option<String>,
    /// Store that resolves the calls of a `.sexpr`; `./.binaric` is used if it exists.
    pub store: Option<PathBuf>,
    /// `.bpub.json` keys a bundle must be signed by.
    pub trust: Vec<PathBuf>,
    pub require_signed: bool,
    /// Refuse a file with any other BLAKE3 hash. The launcher pins the bytes it showed.
    pub expect_blake3: Option<String>,
}

enum Resolver {
    Empty,
    Store(Store),
    Bundle(Box<Bundle>),
}

impl SubgraphResolver for Resolver {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
        match self {
            Resolver::Empty => EmptyResolver.resolve(hash),
            Resolver::Store(s) => s.resolve(hash),
            Resolver::Bundle(b) => b.resolve(hash),
        }
    }
}

/// A verified program that asks for nothing but `(cap window)`.
pub struct App {
    program: CommittedProgram,
    resolver: Resolver,
    effects: EffectMask,
    entry_caps: Vec<String>,
    /// `--allow-net` granted `(cap net)`.
    net: Option<NetGrant>,
    /// `--allow-dns` granted `(cap dns)`.
    dns: bool,
    /// `--allow-sched` granted `(cap sched)`.
    sched: bool,
    /// Present only when `--fs-root` granted `(cap fs_root)`.
    fs_root: Option<PathBuf>,
    /// `--allow-clipboard` granted `(cap clipboard)`.
    clipboard: bool,
    /// `--allow-trust` / `--trust-dir` granted `(cap trust)`.
    trust: Option<TrustRing>,
    /// `--allow-mono` granted `(cap mono)`.
    mono: bool,
    /// `--allow-args` granted `(cap args)` with these arguments.
    args: Option<Vec<Vec<u8>>>,
    fullscreen: Fullscreen,
}

impl App {
    /// Loads and verifies `path` and applies the grant policy. Nothing has run when this
    /// returns, and an app that wants more than a window is refused here.
    pub fn load(path: &Path, opts: &LoadOptions) -> Result<App, String> {
        Self::load_granted(path, opts, Offer::default())
    }

    /// As [`App::load`], granting what `offer` offers.
    pub fn load_granted(path: &Path, opts: &LoadOptions, offer: Offer) -> Result<App, String> {
        let raw =
            std::fs::read(path).map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
        if opts
            .expect_blake3
            .as_ref()
            .is_some_and(|want| *want != binaric::ui::blake3_hex(&raw))
        {
            return Err(format!(
                "'{}' is not the file that was approved: its BLAKE3 hash differs",
                path.display()
            ));
        }
        let loaded = if is_bundle_bytes(&raw) {
            load_bundle(&raw, opts)?
        } else {
            load_sexpr(path, &raw, opts)?
        };
        Self::grant(loaded, offer)
    }

    /// As [`App::load_granted`] for a `.bnr` already in memory, with its trusted keys decoded:
    /// the same trust gate and grant policy, for bytes that are not a file (`pack`).
    pub fn load_bundle_bytes(
        raw: &[u8],
        root: Option<&str>,
        require_signed: bool,
        trusted: &[TrustedPubKey],
        offer: Offer,
    ) -> Result<App, String> {
        let loaded = verify_bundle(raw, root, trusted, require_signed)?;
        Self::grant(loaded, offer)
    }

    fn grant((program, resolver, imports): Loaded, offer: Offer) -> Result<App, String> {
        let effects = imports.effects.union(program.program.declared_effects);
        let granted = Grants {
            net: offer.net.as_ref().map(|n| n.text().to_string()),
            dns: offer.dns,
            sched: offer.sched,
            fs_root: offer.fs_root.is_some(),
            clipboard: offer.clipboard,
            trust: offer.trust.is_some(),
            fullscreen: false,
            mono: offer.mono,
            args: offer.args.is_some(),
        };
        check_grants(&program, &imports.entry_caps, effects, granted)?;
        Ok(App {
            program,
            resolver,
            effects,
            entry_caps: imports.entry_caps,
            net: offer.net,
            dns: offer.dns,
            sched: offer.sched,
            fs_root: offer.fs_root,
            clipboard: offer.clipboard,
            trust: offer.trust,
            mono: offer.mono,
            args: offer.args,
            fullscreen: Fullscreen::Denied,
        })
    }

    /// Sets the fullscreen grant; it is denied until then.
    pub fn with_fullscreen(mut self, fullscreen: Fullscreen) -> App {
        self.fullscreen = fullscreen;
        self
    }

    pub fn fullscreen(&self) -> Fullscreen {
        self.fullscreen
    }

    pub fn clipboard_granted(&self) -> bool {
        self.clipboard
    }

    pub fn effects(&self) -> EffectMask {
        self.effects
    }

    /// Checks a loaded `.bnr` bundle against advisory directories/cache and warns on stderr.
    /// Never blocks execution.
    pub fn warn_advisories(
        &self,
        advisories_dir: Option<&Path>,
        use_cache: bool,
        trust: &binaric::advisory::TrustOpts,
    ) {
        if let Resolver::Bundle(bundle) = &self.resolver {
            binaric::advisory_sync::warn_bundle_advisories(
                bundle,
                advisories_dir,
                use_cache,
                trust,
            );
        }
    }

    pub fn grants(&self) -> Grants {
        Grants {
            net: self.net.as_ref().map(|n| n.text().to_string()),
            dns: self.dns,
            sched: self.sched,
            fs_root: self.fs_root.is_some(),
            clipboard: self.clipboard,
            trust: self.trust.is_some(),
            fullscreen: self.fullscreen != Fullscreen::Denied,
            mono: self.mono,
            args: self.args.is_some(),
        }
    }

    /// What the app was granted, from its verified effects and entry capabilities, and how to
    /// leave fullscreen if it may use it.
    pub fn banner(&self) -> String {
        let absent: Vec<String> = [
            (EffectMask::FS, "fs"),
            (EffectMask::NET, "net"),
            (EffectMask::ENV, "env"),
            (EffectMask::PROC, "proc"),
        ]
        .iter()
        .filter(|(mask, _)| !self.effects.contains(*mask))
        .map(|(_, name)| format!("no {name}"))
        .collect();
        let grants = self.grants();
        let mut names = self.entry_caps.clone();
        // With a network or scheduler grant, those caps follow the window, in a fixed order.
        if grants.net.is_some() || grants.dns || grants.sched {
            names.sort_by_key(|cap| match cap.as_str() {
                "window" => 0,
                "net" => 1,
                "dns" => 2,
                "sched" => 3,
                _ => 4,
            });
        }
        if let Some(text) = &grants.net {
            for cap in names.iter_mut().filter(|c| *c == "net") {
                *cap = net_label(text);
            }
        }
        let mut caps = names.join(" ");
        let mut exit = String::new();
        if grants.fullscreen {
            caps.push_str(" fullscreen");
            exit = format!("\n[binaric-ui] fullscreen: {EXIT_CHORDS} always returns to the window");
        }
        format!(
            "[binaric-ui] effects=[{}] caps=[{caps}] ({}){exit}",
            effect_names(self.effects).join(" "),
            absent.join(", ")
        )
    }

    /// Prints the banner, then runs the app headless into a screenshot or in a window. Returns
    /// the app's `exit_set` status, 0 if it set none.
    pub fn launch(self, launch: Launch) -> Result<u8, String> {
        eprintln!("{}", self.banner());
        match launch.screenshot {
            Some(out) => {
                let shot = headless::screenshot(
                    &self,
                    launch.engine,
                    launch.fuel.unwrap_or(headless::DEFAULT_FUEL),
                    launch.size,
                    launch.script,
                    FontMode::System,
                    launch.clipboard,
                    headless::Record {
                        trace: launch.trace.is_some(),
                        frames: launch.frames,
                    },
                )?;
                if let (Some(path), Some(trace)) = (&launch.trace, &shot.trace) {
                    let mut text = serde_json::to_string_pretty(trace)
                        .map_err(|e| format!("cannot encode the trace: {e}"))?;
                    text.push('\n');
                    std::fs::write(path, text)
                        .map_err(|e| format!("failed to write '{}': {e}", path.display()))?;
                }
                std::fs::write(&out, to_png(&shot.pixmap)?)
                    .map_err(|e| format!("failed to write '{}': {e}", out.display()))?;
                Ok(shot.exit_code)
            }
            None => live::run(
                self,
                launch.engine,
                launch.fuel.unwrap_or(u64::MAX),
                launch.title,
                launch.size,
            ),
        }
    }

    /// Runs the app to completion against `ui` on the calling thread. Returns its `exit_set`
    /// status, 0 if it set none.
    pub fn run(
        &self,
        engine: Engine,
        fuel: u64,
        ui: Box<dyn UiHost + Send>,
        clipboard: Option<Box<dyn ClipboardHost>>,
    ) -> Result<u8, String> {
        let mut host = match &self.fs_root {
            Some(root) => OsHost::with_fs_root(root),
            None => OsHost::new(),
        }
        .with_ui(ui);
        host.root_net_policy = self.net.as_ref().and_then(|n| n.policy.clone());
        if let Some(clip) = clipboard {
            host = host.with_clipboard(clip);
        }
        if let Some(ring) = &self.trust {
            host = host.with_trust(ring.clone());
        }
        if let Some(argv) = &self.args {
            host = host.with_args(argv.iter().cloned());
        }
        let params = &self
            .program
            .program
            .regions
            .get(&self.program.program.body)
            .ok_or_else(|| "missing body region".to_string())?
            .args;
        let mut args = Vec::with_capacity(params.len());
        for ty in params {
            match ty {
                Type::Cap(res @ (ResourceId::Window | ResourceId::Exit)) => {
                    args.push(HostArg::Cap(res.clone()));
                }
                Type::Cap(ResourceId::Net) if self.net.is_some() => {
                    args.push(HostArg::Cap(ResourceId::Net));
                }
                Type::Cap(ResourceId::Dns) if self.dns => {
                    args.push(HostArg::Cap(ResourceId::Dns));
                }
                Type::Cap(ResourceId::Sched) if self.sched => {
                    args.push(HostArg::Cap(ResourceId::Sched));
                }
                Type::Cap(ResourceId::FsRoot) if self.fs_root.is_some() => {
                    args.push(HostArg::Cap(ResourceId::FsRoot));
                }
                Type::Cap(ResourceId::Clipboard) if self.clipboard => {
                    args.push(HostArg::Cap(ResourceId::Clipboard));
                }
                Type::Cap(ResourceId::Trust) if self.trust.is_some() => {
                    args.push(HostArg::Cap(ResourceId::Trust));
                }
                Type::Cap(ResourceId::Mono) if self.mono => {
                    args.push(HostArg::Cap(ResourceId::Mono));
                }
                Type::Cap(ResourceId::Args) if self.args.is_some() => {
                    args.push(HostArg::Cap(ResourceId::Args));
                }
                other => {
                    return Err(format!(
                        "not a UI app: the entry argument {} is not granted by this shell",
                        binaric::sexpr::format_type(other)
                    ));
                }
            }
        }
        match engine {
            Engine::Birc => {
                let image = compile_to_bytecode(&self.program);
                vm_exec(&image, args, &mut host, &self.resolver, fuel)
                    .map_err(|e| e.to_string())?;
            }
            Engine::Interp => {
                exec_with_resolver(&self.program, args, &mut host, &self.resolver, fuel)
                    .map_err(|e| e.to_string())?;
            }
        }
        Ok(host.exit_code())
    }
}

/// How [`App::launch`] runs a loaded app.
pub struct Launch {
    pub engine: Engine,
    /// `None`: unlimited in a window, [`headless::DEFAULT_FUEL`] for a screenshot.
    pub fuel: Option<u64>,
    /// Window title; unused for a screenshot.
    pub title: String,
    pub size: (u32, u32),
    pub screenshot: Option<PathBuf>,
    /// Scripted events of a screenshot run, from [`read_script`].
    pub script: Vec<ScriptEvent>,
    /// Initial clipboard text of a screenshot run.
    pub clipboard: Option<String>,
    /// `--trace`: write the screenshot run's trace here.
    pub trace: Option<PathBuf>,
    /// `--frames`: write every presented frame of a screenshot run into this directory.
    pub frames: Option<PathBuf>,
}

/// The `--events` file, or the default script without one.
pub fn read_script(path: Option<&Path>) -> Result<Vec<ScriptEvent>, String> {
    match path {
        Some(path) => {
            let json = std::fs::read_to_string(path)
                .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
            events::parse_script(&json)
        }
        None => Ok(headless::default_events()),
    }
}

/// The `(cap trust)` keyring: `--trust-dir`, or the default user directory if it exists.
pub fn load_trust_ring(trust_dir: Option<&Path>) -> Result<TrustRing, String> {
    match trust_dir {
        Some(dir) => binaric::trust::load_trust_dir(dir),
        None => {
            let dir = binaric::trust::default_trust_dir()?;
            binaric::trust::load_trust_dir_or_empty(&dir)
        }
    }
}

/// A `--width` or `--height` value.
pub fn parse_side(flag: &str, raw: &str) -> Result<u32, String> {
    raw.parse::<u32>()
        .ok()
        .filter(|v| (1..=MAX_CANVAS).contains(v))
        .ok_or_else(|| format!("invalid {flag} (expected 1..={MAX_CANVAS})"))
}

/// An `--expect-blake3` value: 64 hex digits.
pub fn parse_blake3(raw: &str) -> Result<String, String> {
    if raw.len() != 64 || !raw.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("invalid --expect-blake3 (expected 64 hex digits)".to_string());
    }
    Ok(raw.to_ascii_lowercase())
}

/// A `--fuel` value.
pub fn parse_fuel(raw: &str) -> Result<u64, String> {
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

pub(crate) fn effect_names(effects: EffectMask) -> Vec<&'static str> {
    EFFECT_NAMES
        .iter()
        .filter(|(mask, _)| effects.contains(*mask))
        .map(|(_, name)| *name)
        .collect()
}

/// Why no combination of flags lets the shell run this entry; `Ok` if some does.
pub(crate) fn check_grantable(
    program: &CommittedProgram,
    imports: &RootImports,
) -> Result<(), String> {
    let all = Grants {
        net: Some("any".to_string()),
        dns: true,
        sched: true,
        fs_root: true,
        clipboard: true,
        trust: true,
        fullscreen: true,
        mono: true,
        args: true,
    };
    let effects = imports.effects.union(program.program.declared_effects);
    check_grants(program, &imports.entry_caps, effects, all)
}

fn check_grants(
    program: &CommittedProgram,
    entry_caps: &[String],
    effects: EffectMask,
    granted: Grants,
) -> Result<(), String> {
    let Grants {
        net,
        dns,
        sched,
        fs_root,
        clipboard,
        trust,
        mono,
        args: argv,
        ..
    } = granted;
    let net = net.is_some();
    let policy = "binaric-ui grants (cap window) and (cap exit), plus (cap net), (cap dns), (cap sched), (cap fs_root), (cap clipboard), (cap trust), (cap mono) and (cap args) when those flags are passed";
    // Names the flag that would have granted what was refused.
    let hint = |refused: &[&str]| {
        let flags: Vec<&str> = [
            ("net", "--allow-net <policy|any>"),
            ("dns", "--allow-dns"),
            ("sched", "--allow-sched"),
        ]
        .iter()
        .filter(|(name, _)| refused.contains(name))
        .map(|(_, flag)| *flag)
        .collect();
        if flags.is_empty() {
            String::new()
        } else {
            format!(" (pass {})", flags.join(", "))
        }
    };
    let allowed = |cap: &str| {
        cap == "window"
            || cap == "exit"
            || (net && cap == "net")
            || (dns && cap == "dns")
            || (sched && cap == "sched")
            || (fs_root && cap == "fs_root")
            || (clipboard && cap == "clipboard")
            || (trust && cap == "trust")
            || (mono && cap == "mono")
            || (argv && cap == "args")
    };
    let crypto_cap = |cap: &str| cap == "key_rng" || cap == "keystore" || cap.starts_with("key:");
    let extra_caps: Vec<&str> = entry_caps
        .iter()
        .map(String::as_str)
        .filter(|c| !allowed(c))
        .collect();
    if !extra_caps.is_empty() {
        let named: Vec<String> = extra_caps.iter().map(|c| format!("(cap {c})")).collect();
        return Err(format!(
            "permission denied: this app requires {}; {policy}{}",
            named.join(", "),
            hint(&extra_caps)
        ));
    }
    let has_crypto_cap = entry_caps.iter().any(|c| crypto_cap(c));
    // `mono_now_ns` is a `clock` effect, `args_*` and `exit_set` are `io` ones; none reaches
    // anything else without a capability the shell does not grant (stdin, stdout and stderr
    // were refused above).
    let exit = entry_caps.iter().any(|c| c == "exit");
    let extra_effects: Vec<&str> = effect_names(effects)
        .into_iter()
        .filter(|name| {
            *name != "ui"
                && !((net || dns) && *name == "net")
                && !(sched && *name == "sched")
                && !(fs_root && *name == "fs")
                && !(clipboard && *name == "clipboard")
                && !(trust && *name == "trust")
                && !(mono && *name == "clock")
                && !((argv || exit) && *name == "io")
                && !(*name == "crypto" && !has_crypto_cap)
        })
        .collect();
    if !extra_effects.is_empty() {
        return Err(format!(
            "permission denied: this app declares effect(s) {}; {policy}{}",
            extra_effects.join(", "),
            hint(&extra_effects)
        ));
    }
    let args = &program
        .program
        .regions
        .get(&program.program.body)
        .ok_or_else(|| "missing body region".to_string())?
        .args;
    let count = |res: ResourceId| {
        args.iter()
            .filter(|t| **t == Type::Cap(res.clone()))
            .count()
    };
    let windows = count(ResourceId::Window);
    let nets = count(ResourceId::Net);
    let dnses = count(ResourceId::Dns);
    let scheds = count(ResourceId::Sched);
    let roots = count(ResourceId::FsRoot);
    let clips = count(ResourceId::Clipboard);
    let trusts = count(ResourceId::Trust);
    let monos = count(ResourceId::Mono);
    let argses = count(ResourceId::Args);
    let exits = count(ResourceId::Exit);
    let counts = [
        windows, nets, dnses, scheds, roots, clips, trusts, monos, argses, exits,
    ];
    let ok_shape = counts.iter().all(|n| *n <= 1)
        && args.len() == counts.iter().sum::<usize>()
        && (nets == 0 || net)
        && (dnses == 0 || dns)
        && (scheds == 0 || sched)
        && (roots == 0 || fs_root)
        && (clips == 0 || clipboard)
        && (trusts == 0 || trust)
        && (monos == 0 || mono)
        && (argses == 0 || argv);
    if !ok_shape {
        return Err(format!(
            "not a UI app: the entry may take (cap window), (cap exit), (cap net), (cap dns), (cap sched), (cap fs_root), (cap clipboard), (cap trust), (cap mono) and (cap args), it takes {} argument(s)",
            args.len()
        ));
    }
    Ok(())
}

type Loaded = (CommittedProgram, Resolver, RootImports);

fn load_bundle(raw: &[u8], opts: &LoadOptions) -> Result<Loaded, String> {
    if opts.store.is_some() {
        return Err(
            "--store cannot be combined with a .bnr bundle (bundles are self-contained)"
                .to_string(),
        );
    }
    let mut trusted = Vec::with_capacity(opts.trust.len());
    for path in &opts.trust {
        let key = load_pubkey_file(path).map_err(|e| e.to_string())?;
        trusted.push(key.to_trusted().map_err(|e| e.to_string())?);
    }
    verify_bundle(raw, opts.root.as_deref(), &trusted, opts.require_signed)
}

fn verify_bundle(
    raw: &[u8],
    root: Option<&str>,
    trusted: &[TrustedPubKey],
    require_signed: bool,
) -> Result<Loaded, String> {
    let bundle = Bundle::from_bytes(raw).map_err(|e| e.to_string())?;
    bundle.enforce_trust(trusted, require_signed, false)?;
    let (_, program, imports) = bundle.select_root(root).map_err(|e| e.to_string())?;
    let (program, imports) = (program.clone(), imports.clone());
    Ok((program, Resolver::Bundle(Box::new(bundle)), imports))
}

fn load_sexpr(path: &Path, raw: &[u8], opts: &LoadOptions) -> Result<Loaded, String> {
    if opts.root.is_some() {
        return Err("--root applies only to .bnr bundles, not .sexpr files".to_string());
    }
    // A source file carries no signature: never let a trust requirement pass silently.
    if opts.require_signed || !opts.trust.is_empty() {
        return Err("--trust and --require-signed apply only to .bnr bundles".to_string());
    }
    let src = std::str::from_utf8(raw).map_err(|e| {
        format!(
            "failed to read '{}' as UTF-8 S-expression: {e}",
            path.display()
        )
    })?;
    let store_dir = opts.store.clone().or_else(|| {
        let default = Path::new(".binaric");
        default.exists().then(|| default.to_path_buf())
    });
    let store = match store_dir {
        Some(dir) => Some(Store::open(&dir).map_err(|e| e.to_string())?),
        None => None,
    };
    let (program, names, locations) =
        parse_program_with_debug_info(src, store.as_ref().map(|s| s as &dyn CallTargetResolver))
            .map_err(|e| e.to_string())?;
    let committed = canonicalize_and_hash(&program).map_err(|e| match e {
        HashError::Check(ref ce) => binaric::check::format_check_error_with_debug(
            &program,
            ce,
            Some(&names),
            Some(&locations),
        ),
        other => other.to_string(),
    })?;
    let resolver = match store {
        Some(store) => Resolver::Store(store),
        None => Resolver::Empty,
    };
    let imports = derive_root_imports(&committed, &resolver)?;
    Ok((committed, resolver, imports))
}
