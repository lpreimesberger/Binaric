//! What the user lets an app do: the choices, the `binaric-ui run` flags they stand for, and
//! the file that remembers them for one exact program.

use std::ffi::OsString;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use super::inspect::{Preflight, Root};
use crate::app::NetGrant;

const FORMAT: &str = "binaric-launcher-grants-v1";
/// A larger grants file was not written by us.
const MAX_SAVED: u64 = 64 << 10;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Net {
    #[default]
    None,
    Lan,
    /// The host, address range or policy in [`Choices::net_text`].
    Custom,
    Any,
}

/// Everything starts off. An app that needs something that is still off does not run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Choices {
    pub net: Net,
    pub net_text: String,
    /// `--fs-root`.
    pub folder: String,
    pub dns: bool,
    pub sched: bool,
    pub mono: bool,
    pub clipboard: bool,
    pub trust: bool,
    /// Optional: an app runs without it.
    pub fullscreen: bool,
}

impl Choices {
    /// The `--allow-net` policy, `None` when the network is off.
    pub fn policy(&self) -> Result<Option<NetGrant>, String> {
        let text = match self.net {
            Net::None => return Ok(None),
            Net::Lan => "lan".to_string(),
            Net::Any => "any".to_string(),
            Net::Custom => policy_text(&self.net_text)?,
        };
        NetGrant::parse(&text).map(Some)
    }

    fn folder_ok(&self) -> bool {
        let path = Path::new(&self.folder);
        path.is_absolute() && path.is_dir()
    }

    /// What the app needs and has not been given, in words. Empty when it can run.
    pub fn missing(&self, root: &Root) -> Vec<&'static str> {
        let given = |cap: &str| match cap {
            "net" => matches!(self.policy(), Ok(Some(_))),
            "dns" => self.dns,
            "sched" => self.sched,
            "fs_root" => self.folder_ok(),
            "clipboard" => self.clipboard,
            "trust" => self.trust,
            "mono" => self.mono,
            _ => true,
        };
        [
            ("net", "network"),
            ("dns", "name lookup"),
            ("fs_root", "folder"),
            ("clipboard", "clipboard"),
            ("trust", "trusted keys"),
            ("sched", "background tasks"),
            ("mono", "timer"),
        ]
        .into_iter()
        .filter(|(cap, _)| root.caps.iter().any(|c| c == cap) && !given(cap))
        .map(|(_, words)| words)
        .collect()
    }

    /// `run <file> ...`: exactly what was chosen among what the app asks for, pinned to the
    /// bytes that were shown.
    pub fn run_args(&self, pre: &Preflight, root: &Root) -> Result<Vec<OsString>, String> {
        let has = |cap: &str| root.caps.iter().any(|c| c == cap);
        let mut args: Vec<OsString> = vec!["run".into(), pre.path.clone().into()];
        let mut flag = |name: &str, value: Option<OsString>| {
            args.push(name.into());
            args.extend(value);
        };
        flag("--root", Some(root.name.clone().into()));
        flag("--expect-blake3", Some(pre.file_hash.clone().into()));
        if has("net") {
            if let Some(net) = self.policy()? {
                flag("--allow-net", Some(net.text().into()));
            }
        }
        if has("fs_root") && self.folder_ok() {
            flag("--fs-root", Some(self.folder.clone().into()));
        }
        for (on, name) in [
            (has("dns") && self.dns, "--allow-dns"),
            (has("sched") && self.sched, "--allow-sched"),
            (has("mono") && self.mono, "--allow-mono"),
            (has("clipboard") && self.clipboard, "--allow-clipboard"),
            (has("trust") && self.trust, "--allow-trust"),
            // There are none to see: nothing follows `--`.
            (has("args"), "--allow-args"),
            (root.fullscreen && self.fullscreen, "--allow-fullscreen"),
        ] {
            if on {
                flag(name, None);
            }
        }
        Ok(args)
    }
}

/// The policy for what was typed: a policy as it is, otherwise a host name, an address or an
/// address range, optionally with `:port`.
fn policy_text(typed: &str) -> Result<String, String> {
    let typed = typed.trim();
    if typed.is_empty() {
        return Err("enter a host or an address range".to_string());
    }
    if typed == "any" {
        return Err("choose Anywhere for that".to_string());
    }
    let first = typed.split(';').next().unwrap_or_default().trim();
    if first == "lan" || first.starts_with("host:") || first.starts_with("cidr:") {
        return Ok(typed.to_string());
    }
    if typed.parse::<IpAddr>().is_ok() {
        return Ok(format!("host:{typed}"));
    }
    let (host, port) = match typed.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => (host, format!(";port:{port}")),
        _ => (typed, String::new()),
    };
    if host.contains('/') {
        return Ok(format!("cidr:{host}{port}"));
    }
    let name = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_';
    if !host.chars().all(name) {
        return Err("enter a host such as example.com or a range such as 10.0.0.0/8".to_string());
    }
    Ok(format!("host:{host}{port}"))
}

/// Where remembered choices live: `$BINARIC_LAUNCHER_DIR`, or `launcher` in Binaric's
/// configuration directory.
pub fn default_dir() -> Option<PathBuf> {
    match std::env::var_os("BINARIC_LAUNCHER_DIR") {
        Some(dir) if !dir.is_empty() => Some(PathBuf::from(dir)),
        _ => binaric::trust::default_config_dir()
            .ok()
            .map(|d| d.join("launcher")),
    }
}

/// One file per `core_hash`, so that a changed program is a new program.
fn saved_path(dir: &Path, root: &Root) -> PathBuf {
    dir.join(format!("{}.json", root.hash))
}

/// The choices remembered for exactly this program. A file that is not as we write it counts
/// as none.
pub fn load(dir: &Path, root: &Root) -> Option<Choices> {
    let path = saved_path(dir, root);
    let meta = fs::symlink_metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > MAX_SAVED {
        return None;
    }
    let v: Value = serde_json::from_slice(&fs::read(&path).ok()?).ok()?;
    let text = |key: &str| v[key].as_str().map(str::to_string);
    if text("format")? != FORMAT || text("core_hash")? != root.hash {
        return None;
    }
    let on = |key: &str| v[key].as_bool();
    Some(Choices {
        net: match v["net"].as_str()? {
            "none" => Net::None,
            "lan" => Net::Lan,
            "custom" => Net::Custom,
            "any" => Net::Any,
            _ => return None,
        },
        net_text: text("net_text")?,
        folder: text("folder")?,
        dns: on("dns")?,
        sched: on("sched")?,
        mono: on("mono")?,
        clipboard: on("clipboard")?,
        trust: on("trust")?,
        fullscreen: on("fullscreen")?,
    })
}

pub fn save(dir: &Path, root: &Root, c: &Choices) -> Result<(), String> {
    let value = json!({
        "format": FORMAT,
        "core_hash": root.hash,
        "net": match c.net {
            Net::None => "none",
            Net::Lan => "lan",
            Net::Custom => "custom",
            Net::Any => "any",
        },
        "net_text": c.net_text,
        "folder": c.folder,
        "dns": c.dns,
        "sched": c.sched,
        "mono": c.mono,
        "clipboard": c.clipboard,
        "trust": c.trust,
        "fullscreen": c.fullscreen,
    });
    // Only this user may write here: a file in it grants access.
    binaric::trust::ensure_trust_dir(dir)?;
    let path = saved_path(dir, root);
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, format!("{value:#}\n"))
        .and_then(|()| fs::rename(&tmp, &path))
        .map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("'{}': {e}", path.display())
        })
}

pub fn forget(dir: &Path, root: &Root) -> Result<(), String> {
    match fs::remove_file(saved_path(dir, root)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
        _ => Ok(()),
    }
}
