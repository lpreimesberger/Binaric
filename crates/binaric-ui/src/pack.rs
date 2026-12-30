//! `binaric-ui pack`: one executable holding this shell, a verified `.bnr` and the grants it
//! was packed with.
//!
//! # File layout (trailer format `BNRUIPK1`)
//!
//! ```text
//! host executable | payload | footer (60 bytes)
//! payload = u32 LE manifest length | manifest JSON | bundle | trust keys ... | font license
//! footer  = payload_offset u64 | payload_len u64 | BLAKE3(payload) 32 | version u32 = 1
//!           | b"BNRUIPK1"                                               (all little-endian)
//! ```
//!
//! Offsets in the manifest are relative to the start of the payload. A file ending in the magic
//! is a packed app and nothing else: any fault in it is an error, never the normal command line.
//! The hash detects damage, not tampering: whoever can rewrite the file can rewrite the hash,
//! the embedded keys and the host code.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use binaric::bundle::{is_bundle_bytes, Bundle, BundlePubKeyFile, TrustedPubKey};
use binaric::fastpath::{eval_fastpath_bytes, FastPathKind};
use binaric::trust::TrustRing;
use serde_json::{json, Map, Value};

use crate::app::{
    load_trust_ring, net_label, parse_fuel, parse_side, read_script, App, Engine, Fullscreen,
    Launch, NetGrant, Offer,
};

const MAGIC: [u8; 8] = *b"BNRUIPK1";
const VERSION: u32 = 1;
const FOOTER_LEN: usize = 60;
/// The license of the embedded fonts, which every copy of them has to carry.
const FONT_LICENSE: &[u8] = include_bytes!("../fonts/LICENSE-DejaVu.txt");

const PACK_USAGE: &str = "usage: binaric-ui pack <app.bnr> -o <output> [options]

options (all fixed in the packed app):
  --root <name>            Root name when the bundle has multiple roots
  --title <str>            Window title (default: the input file stem)
  --width <px>             Window width in logical pixels (default: 960)
  --height <px>            Window height in logical pixels (default: 640)
  --engine birc|interp     Execution backend (default: birc)
  --fuel <n|unlimited>     Step budget (default: as for run)
  --trust <key.bpub.json>  Require a signature by a trusted key (repeatable); embedded
  --require-signed         Reject unsigned or unverified bundles
  --allow-clipboard        Grant (cap clipboard)
  --allow-trust            Grant (cap trust)
  --allow-mono             Grant (cap mono), the monotonic clock
  --allow-args             Grant (cap args): the arguments after -- on the packed app's command line
  --allow-net <policy|any> Grant (cap net), limited to a host:, cidr: or lan policy, or 'any'
  --allow-dns              Grant (cap dns): name lookup
  --allow-sched            Grant (cap sched): spawn and channels
  --fullscreen             Start fullscreen and let the app switch
  --allow-fullscreen       Start windowed and let the app switch to fullscreen
  --fs-policy <policy>     none (default): no filesystem
                           arg-dir: (cap fs_root) on the directory given to the packed app
                           arg-file: (cap fs_root) on a private copy of the file given to it";

/// What filesystem access the packed app has, and what its command line must name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FsPolicy {
    None,
    ArgDir,
    ArgFile,
}

impl FsPolicy {
    fn parse(raw: &str) -> Result<FsPolicy, String> {
        match raw {
            "none" => Ok(FsPolicy::None),
            "arg-dir" => Ok(FsPolicy::ArgDir),
            "arg-file" => Ok(FsPolicy::ArgFile),
            other => Err(format!(
                "invalid fs policy '{other}' (none, arg-dir or arg-file)"
            )),
        }
    }

    fn name(self) -> &'static str {
        match self {
            FsPolicy::None => "none",
            FsPolicy::ArgDir => "arg-dir",
            FsPolicy::ArgFile => "arg-file",
        }
    }
}

fn parse_engine(raw: &str) -> Result<Engine, String> {
    match raw {
        "birc" => Ok(Engine::Birc),
        "interp" => Ok(Engine::Interp),
        other => Err(format!("invalid engine '{other}' (birc or interp)")),
    }
}

fn engine_name(engine: Engine) -> &'static str {
    match engine {
        Engine::Birc => "birc",
        Engine::Interp => "interp",
    }
}

fn parse_fullscreen(raw: &str) -> Result<Fullscreen, String> {
    match raw {
        "none" => Ok(Fullscreen::Denied),
        "start" => Ok(Fullscreen::Start),
        "allow" => Ok(Fullscreen::Allowed),
        other => Err(format!("invalid fullscreen mode '{other}'")),
    }
}

fn fullscreen_name(mode: Fullscreen) -> &'static str {
    match mode {
        Fullscreen::Denied => "none",
        Fullscreen::Start => "start",
        Fullscreen::Allowed => "allow",
    }
}

/// Everything fixed at pack time.
#[derive(Debug, Clone)]
struct Config {
    root: String,
    title: String,
    size: (u32, u32),
    engine: Engine,
    fuel: Option<u64>,
    require_signed: bool,
    allow_clipboard: bool,
    allow_trust: bool,
    allow_mono: bool,
    allow_args: bool,
    allow_net: Option<NetGrant>,
    allow_dns: bool,
    allow_sched: bool,
    fullscreen: Fullscreen,
    fs_policy: FsPolicy,
}

/// A trusted public key: its `.bpub.json` bytes and the label `run --trust` would give it.
struct TrustKey {
    label: String,
    json: Vec<u8>,
}

impl TrustKey {
    fn file(&self) -> Result<BundlePubKeyFile, String> {
        serde_json::from_slice(&self.json)
            .map_err(|e| format!("invalid public key file '{}': {e}", self.label))
    }
}

fn trusted_keys(keys: &[TrustKey]) -> Result<Vec<TrustedPubKey>, String> {
    keys.iter()
        .map(|k| k.file()?.to_trusted().map_err(|e| e.to_string()))
        .collect()
}

fn blake3(bytes: &[u8]) -> Vec<u8> {
    eval_fastpath_bytes(FastPathKind::Blake3Hash, bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The image of the running executable.
fn open_exe() -> Result<File, String> {
    // On Linux this is the running file itself, even if its path has since been replaced.
    let path = if cfg!(target_os = "linux") {
        PathBuf::from("/proc/self/exe")
    } else {
        std::env::current_exe().map_err(|e| format!("cannot find this executable: {e}"))?
    };
    File::open(path).map_err(|e| format!("cannot read this executable: {e}"))
}

/// Where the Authenticode signature of a signed Windows executable starts. Signing appends it,
/// so in a signed packed app it follows the footer.
fn signature_start(file: &mut File, len: u64) -> Option<u64> {
    let mut at = |pos: u64, buf: &mut [u8]| {
        file.seek(SeekFrom::Start(pos)).ok()?;
        file.read_exact(buf).ok()
    };
    let (mut b2, mut b4) = ([0; 2], [0; 4]);
    at(0, &mut b2)?;
    if &b2 != b"MZ" {
        return None;
    }
    at(0x3c, &mut b4)?;
    let pe = u64::from(u32::from_le_bytes(b4));
    at(pe, &mut b4)?;
    if &b4 != b"PE\0\0" {
        return None;
    }
    // The optional header follows; entry 4 of its data directories is the certificate table,
    // the one entry that holds a file offset.
    at(pe + 24, &mut b2)?;
    let dirs = match u16::from_le_bytes(b2) {
        0x10b => 96,
        0x20b => 112,
        _ => return None,
    };
    at(pe + 24 + dirs - 4, &mut b4)?;
    if u32::from_le_bytes(b4) <= 4 {
        return None;
    }
    at(pe + 24 + dirs + 4 * 8, &mut b4)?;
    let start = u64::from(u32::from_le_bytes(b4));
    at(pe + 24 + dirs + 4 * 8 + 4, &mut b4)?;
    let size = u64::from(u32::from_le_bytes(b4));
    (start != 0 && size != 0 && start + size == len).then_some(start)
}

/// The last [`FOOTER_LEN`] bytes of `file`, if they end in the magic, and the offset they end
/// at: the file length, or the start of a code signature added after packing.
fn read_footer(file: &mut File) -> io::Result<Option<([u8; FOOTER_LEN], u64)>> {
    let mut len = file.seek(SeekFrom::End(0))?;
    if let Some(start) = signature_start(file, len) {
        // The signature is 8-byte aligned, behind up to 7 zeros.
        let mut tail = [0; 15];
        if start >= tail.len() as u64 {
            file.seek(SeekFrom::Start(start - tail.len() as u64))?;
            file.read_exact(&mut tail)?;
            let zeros = tail.iter().rev().take(7).take_while(|b| **b == 0).count();
            if tail[..tail.len() - zeros].ends_with(&MAGIC) {
                len = start - zeros as u64;
            }
        }
    }
    if len < MAGIC.len() as u64 {
        return Ok(None);
    }
    let mut magic = [0; 8];
    file.seek(SeekFrom::Start(len - MAGIC.len() as u64))?;
    file.read_exact(&mut magic)?;
    if magic != MAGIC {
        return Ok(None);
    }
    // A file too short for a footer keeps the magic and zeros, which fail validation.
    let mut footer = [0; FOOTER_LEN];
    let have = len.min(FOOTER_LEN as u64);
    file.seek(SeekFrom::Start(len - have))?;
    file.read_exact(&mut footer[FOOTER_LEN - have as usize..])?;
    Ok(Some((footer, len)))
}

/// A packed app whose container has been checked and decoded.
pub struct Packed {
    config: Config,
    bundle: Vec<u8>,
    keys: Vec<TrustKey>,
    license: Vec<u8>,
}

/// `None` if the running executable is not packed; an error if it is but is damaged.
pub fn open_self() -> Result<Option<Packed>, String> {
    // An executable that cannot open itself (no /proc, odd sandbox) cannot carry an app
    // either, so it is the plain shell; a trailer that is present but bad still fails below.
    let Ok(mut file) = open_exe() else {
        return Ok(None);
    };
    let fail = |e: io::Error| format!("cannot read this executable: {e}");
    let Some((footer, file_len)) = read_footer(&mut file).map_err(fail)? else {
        return Ok(None);
    };
    let damaged = |why: &str| format!("damaged packed app: integrity check failed ({why})");
    let u64_at = |at: usize| u64::from_le_bytes(footer[at..at + 8].try_into().expect("8 bytes"));
    let offset = u64_at(0);
    let len = u64_at(8);
    let version = u32::from_le_bytes(footer[48..52].try_into().expect("4 bytes"));
    if version != VERSION {
        return Err(damaged(&format!("unsupported trailer version {version}")));
    }
    let end = offset
        .checked_add(len)
        .and_then(|v| v.checked_add(FOOTER_LEN as u64));
    if offset == 0 || end != Some(file_len) {
        return Err(damaged("payload bounds do not match the file length"));
    }
    let len = usize::try_from(len).map_err(|_| damaged("payload too large"))?;
    let mut payload = vec![0; len];
    file.seek(SeekFrom::Start(offset)).map_err(fail)?;
    file.read_exact(&mut payload).map_err(fail)?;
    if blake3(&payload) != footer[16..48] {
        return Err(damaged("payload hash mismatch"));
    }
    decode_payload(&payload)
        .map(Some)
        .map_err(|why| damaged(&why))
}

fn decode_payload(payload: &[u8]) -> Result<Packed, String> {
    let head = payload.get(..4).ok_or("payload too short")?;
    let manifest_len = u32::from_le_bytes(head.try_into().expect("4 bytes"));
    let data_start = usize::try_from(manifest_len)
        .ok()
        .and_then(|n| n.checked_add(4))
        .filter(|end| *end <= payload.len())
        .ok_or("manifest length out of bounds")?;
    let manifest: Value = serde_json::from_slice(&payload[4..data_start])
        .map_err(|e| format!("invalid manifest: {e}"))?;
    let map = manifest
        .as_object()
        .ok_or("invalid manifest: not an object")?;
    if map.get("version").and_then(Value::as_u64) != Some(VERSION.into()) {
        return Err("unsupported manifest version".to_string());
    }
    let bad = |key: &str| format!("invalid manifest field '{key}'");
    let text = |key: &str| map.get(key).and_then(Value::as_str).ok_or_else(|| bad(key));
    let flag = |key: &str| {
        map.get(key)
            .and_then(Value::as_bool)
            .ok_or_else(|| bad(key))
    };
    // Added after version 1 shipped: absent in older packed apps, which did not grant them.
    let optional_flag = |key: &str| match map.get(key) {
        None => Ok(false),
        Some(v) => v.as_bool().ok_or_else(|| bad(key)),
    };
    let side = |key: &str| {
        let value = map
            .get(key)
            .and_then(Value::as_u64)
            .ok_or_else(|| bad(key))?;
        parse_side(key, &value.to_string()).map_err(|_| bad(key))
    };
    let fuel = match map.get("fuel") {
        Some(Value::Null) => None,
        Some(v) => Some(v.as_u64().filter(|n| *n > 0).ok_or_else(|| bad("fuel"))?),
        None => return Err(bad("fuel")),
    };
    let slice = |value: Option<&Value>, key: &str| {
        let field = |name: &str| {
            value
                .and_then(|v| v.get(name))
                .and_then(Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(|| bad(key))
        };
        let (offset, len) = (field("offset")?, field("len")?);
        offset
            .checked_add(len)
            .filter(|_| offset >= data_start)
            .and_then(|end| payload.get(offset..end))
            .map(<[u8]>::to_vec)
            .ok_or_else(|| format!("manifest range '{key}' is outside the payload"))
    };
    let keys = map
        .get("trust_keys")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("trust_keys"))?
        .iter()
        .map(|entry| {
            let label = entry
                .get("label")
                .and_then(Value::as_str)
                .filter(|l| is_label(l))
                .ok_or_else(|| bad("trust_keys"))?;
            Ok(TrustKey {
                label: label.to_string(),
                json: slice(Some(entry), "trust_keys")?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok(Packed {
        config: Config {
            root: text("root")?.to_string(),
            title: text("title")?.to_string(),
            size: (side("width")?, side("height")?),
            engine: parse_engine(text("engine")?)?,
            fuel,
            require_signed: flag("require_signed")?,
            allow_clipboard: flag("allow_clipboard")?,
            allow_trust: flag("allow_trust")?,
            allow_mono: optional_flag("allow_mono")?,
            allow_args: optional_flag("allow_args")?,
            // A policy that does not parse is a damaged app, never an unrestricted one.
            allow_net: match map.get("allow_net") {
                None | Some(Value::Null) => None,
                Some(v) => Some(
                    NetGrant::parse(v.as_str().ok_or_else(|| bad("allow_net"))?)
                        .map_err(|why| format!("{}: {why}", bad("allow_net")))?,
                ),
            },
            allow_dns: optional_flag("allow_dns")?,
            allow_sched: optional_flag("allow_sched")?,
            fullscreen: parse_fullscreen(text("fullscreen")?)?,
            fs_policy: FsPolicy::parse(text("fs_policy")?)?,
        },
        bundle: slice(map.get("bundle"), "bundle")?,
        keys,
        license: slice(map.get("license"), "license")?,
    })
}

/// A key label is used as a file name.
fn is_label(label: &str) -> bool {
    !label.is_empty() && !label.contains(['/', '\\', '\0']) && label != "." && label != ".."
}

fn encode_payload(config: &Config, bundle: &[u8], keys: &[TrustKey]) -> Vec<u8> {
    let manifest = |data_start: usize| {
        let mut at = data_start;
        let mut range = |len: usize| {
            let mut map = Map::new();
            map.insert("offset".into(), at.into());
            map.insert("len".into(), len.into());
            at += len;
            map
        };
        let bundle = range(bundle.len());
        let trust_keys: Vec<Value> = keys
            .iter()
            .map(|k| {
                let mut entry = range(k.json.len());
                entry.insert("label".into(), k.label.clone().into());
                Value::Object(entry)
            })
            .collect();
        let license = range(FONT_LICENSE.len());
        json!({
            "version": VERSION,
            "root": config.root,
            "title": config.title,
            "width": config.size.0,
            "height": config.size.1,
            "engine": engine_name(config.engine),
            "fuel": config.fuel,
            "require_signed": config.require_signed,
            "allow_clipboard": config.allow_clipboard,
            "allow_trust": config.allow_trust,
            "allow_mono": config.allow_mono,
            "allow_args": config.allow_args,
            "allow_net": config.allow_net.as_ref().map(NetGrant::text),
            "allow_dns": config.allow_dns,
            "allow_sched": config.allow_sched,
            "fullscreen": fullscreen_name(config.fullscreen),
            "fs_policy": config.fs_policy.name(),
            "bundle": bundle,
            "trust_keys": trust_keys,
            "license": license,
        })
        .to_string()
    };
    // The offsets depend on the manifest's own length, which only grows with them.
    let mut len = 0;
    let text = loop {
        let text = manifest(4 + len);
        if text.len() == len {
            break text;
        }
        len = text.len();
    };
    let mut payload = u32::try_from(len)
        .expect("manifest under 4 GiB")
        .to_le_bytes()
        .to_vec();
    payload.extend_from_slice(text.as_bytes());
    payload.extend_from_slice(bundle);
    for key in keys {
        payload.extend_from_slice(&key.json);
    }
    payload.extend_from_slice(FONT_LICENSE);
    payload
}

struct PackArgs {
    input: PathBuf,
    output: PathBuf,
    root: Option<String>,
    title: Option<String>,
    trust: Vec<PathBuf>,
    /// `root` and `title` are filled in once the bundle has been read.
    config: Config,
}

fn parse_pack_args(args: &[OsString]) -> Result<PackArgs, String> {
    let mut input = None;
    let mut output = None;
    let mut root = None;
    let mut title = None;
    let mut trust = Vec::new();
    let mut config = Config {
        root: String::new(),
        title: String::new(),
        size: (960, 640),
        engine: Engine::default(),
        fuel: None,
        require_signed: false,
        allow_clipboard: false,
        allow_trust: false,
        allow_mono: false,
        allow_args: false,
        allow_net: None,
        allow_dns: false,
        allow_sched: false,
        fullscreen: Fullscreen::Denied,
        fs_policy: FsPolicy::None,
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let flag = arg.to_str().unwrap_or_default();
        if !arg.as_encoded_bytes().starts_with(b"-") {
            if input.replace(PathBuf::from(arg)).is_some() {
                return Err(format!("unexpected argument '{}'", arg.to_string_lossy()));
            }
            continue;
        }
        match flag {
            "--require-signed" => config.require_signed = true,
            "--allow-clipboard" => config.allow_clipboard = true,
            "--allow-trust" => config.allow_trust = true,
            "--allow-mono" => config.allow_mono = true,
            "--allow-args" => config.allow_args = true,
            "--allow-dns" => config.allow_dns = true,
            "--allow-sched" => config.allow_sched = true,
            "--fullscreen" => config.fullscreen = Fullscreen::Start,
            "--allow-fullscreen" => {
                if config.fullscreen == Fullscreen::Denied {
                    config.fullscreen = Fullscreen::Allowed;
                }
            }
            "-o" | "--root" | "--title" | "--width" | "--height" | "--engine" | "--fuel"
            | "--trust" | "--fs-policy" | "--allow-net" => {
                let value = it
                    .next()
                    .ok_or_else(|| format!("{flag} requires a value"))?;
                let text = || {
                    value
                        .to_str()
                        .ok_or_else(|| format!("value for {flag} is not valid UTF-8"))
                };
                match flag {
                    "-o" => output = Some(PathBuf::from(value)),
                    "--trust" => trust.push(PathBuf::from(value)),
                    "--allow-net" => config.allow_net = Some(NetGrant::parse(text()?)?),
                    "--root" => root = Some(text()?.to_string()),
                    "--title" => title = Some(text()?.to_string()),
                    "--width" => config.size.0 = parse_side(flag, text()?)?,
                    "--height" => config.size.1 = parse_side(flag, text()?)?,
                    "--engine" => config.engine = parse_engine(text()?)?,
                    "--fuel" => config.fuel = Some(parse_fuel(text()?)?),
                    _ => config.fs_policy = FsPolicy::parse(text()?)?,
                }
            }
            _ => return Err(format!("unknown option '{flag}'\n\n{PACK_USAGE}")),
        }
    }
    Ok(PackArgs {
        input: input.ok_or_else(|| format!("missing app file\n\n{PACK_USAGE}"))?,
        output: output.ok_or_else(|| format!("missing -o <output>\n\n{PACK_USAGE}"))?,
        root,
        title,
        trust,
        config,
    })
}

/// `binaric-ui pack`: verifies the app under the declared grants, then writes the executable.
pub fn cmd_pack(args: &[OsString]) -> Result<(), String> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{PACK_USAGE}");
        return Ok(());
    }
    let PackArgs {
        input,
        output,
        root,
        title,
        trust,
        mut config,
    } = parse_pack_args(args)?;
    let read = |path: &Path| {
        fs::read(path).map_err(|e| format!("failed to read '{}': {e}", path.display()))
    };
    if input.extension().is_some_and(|e| e == "sexpr") {
        return Err("pack takes a .bnr bundle, not a .sexpr source file".to_string());
    }
    let raw = read(&input)?;
    if !is_bundle_bytes(&raw) {
        return Err(format!("'{}' is not a .bnr bundle", input.display()));
    }
    let keys = trust
        .iter()
        .map(|path| {
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .ok_or_else(|| format!("'{}': file name is not UTF-8", path.display()))?;
            let label = stem.strip_suffix(".bpub").unwrap_or(stem).to_string();
            if !is_label(&label) {
                return Err(format!("'{}': unusable file name", path.display()));
            }
            Ok(TrustKey {
                label,
                json: read(path)?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let trusted = trusted_keys(&keys)?;
    let ring = if config.allow_trust {
        Some(binaric::trust::merge_bpub_files(
            TrustRing::empty(),
            &trust,
        )?)
    } else {
        None
    };
    // Load exactly as the packed app will, so a missing grant fails here and not on start.
    App::load_bundle_bytes(
        &raw,
        root.as_deref(),
        config.require_signed,
        &trusted,
        Offer {
            net: config.allow_net.clone(),
            dns: config.allow_dns,
            sched: config.allow_sched,
            fs_root: (config.fs_policy != FsPolicy::None).then(|| PathBuf::from(".")),
            clipboard: config.allow_clipboard,
            trust: ring,
            mono: config.allow_mono,
            args: config.allow_args.then(Vec::new),
        },
    )?;
    let bundle = Bundle::from_bytes(&raw).map_err(|e| e.to_string())?;
    let (chosen, _, _) = bundle
        .select_root(root.as_deref())
        .map_err(|e| e.to_string())?;
    config.root = chosen.name.clone();
    config.title = title.unwrap_or_else(|| {
        input
            .file_stem()
            .unwrap_or(input.as_os_str())
            .to_string_lossy()
            .into_owned()
    });

    // Windows starts a program by its extension.
    let mut output = output;
    if cfg!(windows) && output.extension().is_none() {
        output.set_extension("exe");
    }

    let exe = std::env::current_exe().map_err(|e| format!("cannot find this executable: {e}"))?;
    for keep in [&exe, &input].into_iter().chain(&trust) {
        if same_file(&output, keep) {
            return Err(format!(
                "refusing to overwrite '{}' with the packed app",
                keep.display()
            ));
        }
    }
    let mut host_file = open_exe()?;
    let fail = |e: io::Error| format!("cannot read this executable: {e}");
    if read_footer(&mut host_file).map_err(fail)?.is_some() {
        return Err("packing from a packed executable is refused".to_string());
    }
    let mut image = Vec::new();
    host_file.seek(SeekFrom::Start(0)).map_err(fail)?;
    host_file.read_to_end(&mut image).map_err(fail)?;

    let payload = encode_payload(&config, &raw, &keys);
    let offset = image.len() as u64;
    image.extend_from_slice(&payload);
    image.extend_from_slice(&offset.to_le_bytes());
    image.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    image.extend_from_slice(&blake3(&payload));
    image.extend_from_slice(&VERSION.to_le_bytes());
    image.extend_from_slice(&MAGIC);
    write_executable(&output, &image)
        .map_err(|e| format!("failed to write '{}': {e}", output.display()))
}

fn same_file(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(a), Ok(b)) = (fs::metadata(a), fs::metadata(b)) {
            return (a.dev(), a.ino()) == (b.dev(), b.ino());
        }
    }
    matches!((fs::canonicalize(a), fs::canonicalize(b)), (Ok(a), Ok(b)) if a == b)
}

/// Writes through a new file beside `path` and renames it into place.
fn write_executable(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let temp = dir.join(format!(".binaric-ui-pack-{}", random_hex()?));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)?;
    let written = file
        .write_all(bytes)
        .and_then(|()| set_mode(&temp, 0o755))
        .and_then(|()| file.sync_all());
    drop(file);
    let result = written.and_then(|()| fs::rename(&temp, path));
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> io::Result<()> {
    Ok(())
}

/// 128 bits for a name nobody else can guess.
fn random_hex() -> io::Result<String> {
    let mut bytes = [0; 16];
    if cfg!(unix) {
        File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    } else {
        // Each `RandomState` is keyed from the operating system's generator.
        use std::hash::{BuildHasher, RandomState};
        for half in bytes.chunks_mut(8) {
            half.copy_from_slice(&RandomState::new().hash_one(0u8).to_le_bytes());
        }
    }
    Ok(hex(&bytes))
}

/// A new directory only this user can enter, removed with its contents on drop.
struct PrivateDir(PathBuf);

impl PrivateDir {
    fn new(kind: &str) -> Result<PrivateDir, String> {
        let create = || -> io::Result<PathBuf> {
            let path = std::env::temp_dir().join(format!("binaric-ui-{kind}-{}", random_hex()?));
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(&path)?;
            #[cfg(windows)]
            if let Err(e) = binaric_crypto_rt::os_private::restrict_to_user(&path) {
                let _ = fs::remove_dir(&path);
                return Err(e);
            }
            Ok(path)
        };
        create()
            .map(PrivateDir)
            .map_err(|e| format!("cannot create a private temporary directory: {e}"))
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        // Windows will not delete a read-only file.
        #[cfg(not(unix))]
        if let Ok(entries) = fs::read_dir(&self.0) {
            for entry in entries.flatten() {
                if let Ok(meta) = entry.metadata() {
                    let mut perms = meta.permissions();
                    #[allow(clippy::permissions_set_readonly_false)] // Not Unix.
                    perms.set_readonly(false);
                    let _ = fs::set_permissions(entry.path(), perms);
                }
            }
        }
        if let Err(e) = fs::remove_dir_all(&self.0) {
            eprintln!(
                "[binaric-ui] warning: cannot remove '{}': {e}",
                self.0.display()
            );
        }
    }
}

/// `arg-file`: a private directory holding only a read-only copy of `path`, under its name.
/// A symlink is followed; what it leads to has to be a regular file.
fn isolate_file(path: &Path) -> Result<PrivateDir, String> {
    let fail = |e: io::Error| format!("'{}': {e}", path.display());
    let real = fs::canonicalize(path).map_err(fail)?;
    let not_regular = || format!("'{}' is not a regular file", path.display());
    // Checked before opening, which would block on a FIFO, and again on what was opened.
    if !fs::metadata(&real).map_err(fail)?.is_file() {
        return Err(not_regular());
    }
    let mut source = File::open(&real).map_err(fail)?;
    if !source.metadata().map_err(fail)?.is_file() {
        return Err(not_regular());
    }
    let name = path
        .file_name()
        .or_else(|| real.file_name())
        .ok_or_else(not_regular)?;
    let dir = PrivateDir::new("doc")?;
    let copy = dir.0.join(name);
    let mut dest = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&copy)
        .map_err(fail)?;
    io::copy(&mut source, &mut dest).map_err(fail)?;
    drop(dest);
    let mut perms = fs::metadata(&copy).map_err(fail)?.permissions();
    perms.set_readonly(true);
    fs::set_permissions(&copy, perms).map_err(fail)?;
    set_mode(&copy, 0o400).map_err(fail)?;
    Ok(dir)
}

#[derive(Default)]
struct RuntimeArgs {
    info: bool,
    license: bool,
    screenshot: Option<PathBuf>,
    events: Option<PathBuf>,
    width: Option<u32>,
    height: Option<u32>,
    clipboard: Option<String>,
    trust_dir: Option<PathBuf>,
    trace: Option<PathBuf>,
    frames: Option<PathBuf>,
    /// The `arg-dir` directory or the `arg-file` file.
    path: Option<PathBuf>,
    /// The arguments after `--`, for `(cap args)`.
    app_args: Vec<Vec<u8>>,
}

impl Packed {
    fn usage(&self) -> String {
        let c = &self.config;
        let path = match c.fs_policy {
            FsPolicy::None => "",
            FsPolicy::ArgDir => " <dir>",
            FsPolicy::ArgFile => " <file>",
        };
        let rest = if c.allow_args { " [-- <args>...]" } else { "" };
        let mut out = format!(
            "usage: <app>{path} [--width <px>] [--height <px>] [--screenshot <out.png> [--events <events.json>] [--trace <out.json>] [--frames <dir>]]{rest}\n       <app> --info | --license"
        );
        if c.fs_policy == FsPolicy::ArgDir {
            out.push_str("\n       --fs-root <dir> is the same as <dir>");
        }
        if c.allow_clipboard {
            out.push_str(
                "\n       --clipboard <text>   initial clipboard text (with --screenshot)",
            );
        }
        if c.allow_trust {
            out.push_str("\n       --trust-dir <dir>    trust keyring for (cap trust)");
        }
        out
    }

    /// Accepts only what the manifest declared; nothing here can widen a grant.
    fn parse_args(&self, args: &[OsString]) -> Result<RuntimeArgs, String> {
        let c = &self.config;
        if let Some(cmd @ ("run" | "pack")) = args.first().and_then(|a| a.to_str()) {
            return Err(format!(
                "'{cmd}' is not available in a packed app (packing from a packed executable is refused)"
            ));
        }
        let mut out = RuntimeArgs::default();
        let set_path = |slot: &mut Option<PathBuf>, value: &OsString| {
            if c.fs_policy == FsPolicy::None {
                return Err(format!(
                    "unexpected argument '{}': this app was packed without filesystem access",
                    value.to_string_lossy()
                ));
            }
            match slot.replace(PathBuf::from(value)) {
                None => Ok(()),
                Some(_) => Err("only one path may be given".to_string()),
            }
        };
        let mut it = args.iter();
        while let Some(arg) = it.next() {
            let flag = arg.to_str().unwrap_or_default();
            if !arg.as_encoded_bytes().starts_with(b"-") {
                set_path(&mut out.path, arg)?;
                continue;
            }
            match flag {
                "--" => {
                    out.app_args = it.by_ref().map(|a| a.as_encoded_bytes().to_vec()).collect();
                    if !c.allow_args && !out.app_args.is_empty() {
                        return Err(
                            "arguments after -- are refused: this app was packed without (cap args)"
                                .to_string(),
                        );
                    }
                }
                "--info" => out.info = true,
                "--license" => out.license = true,
                "--allow-clipboard" | "--allow-trust" | "--allow-mono" | "--allow-args"
                | "--allow-net" | "--allow-dns" | "--allow-sched" | "--fullscreen"
                | "--allow-fullscreen" => {
                    return Err(format!(
                        "{flag} is refused: a packed app's grants are fixed when it is packed"
                    ));
                }
                "--trust" | "--require-signed" | "--root" | "--engine" | "--fuel" | "--store"
                | "--title" => {
                    return Err(format!(
                        "{flag} is refused: it is fixed when the app is packed"
                    ));
                }
                "--fs-root" if c.fs_policy != FsPolicy::ArgDir => {
                    return Err(format!(
                        "--fs-root is refused: this app was packed with fs policy {}",
                        c.fs_policy.name()
                    ));
                }
                "--clipboard" if !c.allow_clipboard => {
                    return Err(
                        "--clipboard is refused: this app was packed without the clipboard"
                            .to_string(),
                    );
                }
                "--trust-dir" if !c.allow_trust => {
                    return Err(
                        "--trust-dir is refused: this app was packed without (cap trust)"
                            .to_string(),
                    );
                }
                "--screenshot" | "--events" | "--width" | "--height" | "--clipboard"
                | "--trust-dir" | "--fs-root" | "--trace" | "--frames" => {
                    let value = it
                        .next()
                        .ok_or_else(|| format!("{flag} requires a value"))?;
                    let text = || {
                        value
                            .to_str()
                            .ok_or_else(|| format!("value for {flag} is not valid UTF-8"))
                    };
                    match flag {
                        "--screenshot" => out.screenshot = Some(PathBuf::from(value)),
                        "--events" => out.events = Some(PathBuf::from(value)),
                        "--width" => out.width = Some(parse_side(flag, text()?)?),
                        "--height" => out.height = Some(parse_side(flag, text()?)?),
                        "--clipboard" => out.clipboard = Some(text()?.to_string()),
                        "--trust-dir" => out.trust_dir = Some(PathBuf::from(value)),
                        "--trace" => out.trace = Some(PathBuf::from(value)),
                        "--frames" => out.frames = Some(PathBuf::from(value)),
                        _ => set_path(&mut out.path, value)?,
                    }
                }
                _ => return Err(format!("unknown option '{flag}'\n\n{}", self.usage())),
            }
        }
        if (out.info || out.license) && args.len() != 1 {
            return Err("--info and --license take no other arguments".to_string());
        }
        if out.events.is_some() && out.screenshot.is_none() {
            return Err("--events applies only with --screenshot".to_string());
        }
        if out.clipboard.is_some() && out.screenshot.is_none() {
            return Err("--clipboard applies only with --screenshot".to_string());
        }
        if (out.trace.is_some() || out.frames.is_some()) && out.screenshot.is_none() {
            return Err("--trace and --frames apply only with --screenshot".to_string());
        }
        Ok(out)
    }

    /// Re-verifies the embedded bundle and applies the declared grants.
    fn load(
        &self,
        fs_root: Option<PathBuf>,
        trust: Option<TrustRing>,
        app_args: Vec<Vec<u8>>,
    ) -> Result<(App, Bundle), String> {
        let c = &self.config;
        let app = App::load_bundle_bytes(
            &self.bundle,
            Some(&c.root),
            c.require_signed,
            &trusted_keys(&self.keys)?,
            Offer {
                net: c.allow_net.clone(),
                dns: c.allow_dns,
                sched: c.allow_sched,
                fs_root,
                clipboard: c.allow_clipboard,
                trust,
                mono: c.allow_mono,
                args: c.allow_args.then_some(app_args),
            },
        )?;
        let bundle = Bundle::from_bytes(&self.bundle).map_err(|e| e.to_string())?;
        Ok((app, bundle))
    }

    fn grants(&self) -> String {
        let c = &self.config;
        let mut out = "window".to_string();
        if let Some(net) = &c.allow_net {
            out.push(' ');
            out.push_str(&net_label(net.text()));
        }
        if c.allow_dns {
            out.push_str(" dns");
        }
        if c.allow_sched {
            out.push_str(" sched");
        }
        if c.fs_policy != FsPolicy::None {
            out.push_str(&format!(" fs_root({})", c.fs_policy.name()));
        }
        if c.allow_clipboard {
            out.push_str(" clipboard");
        }
        if c.allow_trust {
            out.push_str(" trust");
        }
        if c.allow_mono {
            out.push_str(" mono");
        }
        if c.allow_args {
            out.push_str(" args");
        }
        if c.fullscreen != Fullscreen::Denied {
            out.push_str(&format!(" fullscreen({})", fullscreen_name(c.fullscreen)));
        }
        out
    }

    fn signer(bundle: &Bundle) -> String {
        let mut out = bundle.signature_status();
        for signer in bundle.verified_signers() {
            out.push_str(&format!(" sha256:{}", signer.pubkey_sha256));
        }
        out
    }

    fn info(&self) -> Result<String, String> {
        let c = &self.config;
        let placeholder = (c.fs_policy != FsPolicy::None).then(|| PathBuf::from("."));
        let (_, bundle) = self.load(
            placeholder,
            c.allow_trust.then(TrustRing::empty),
            Vec::new(),
        )?;
        let (root, _, _) = bundle
            .select_root(Some(&c.root))
            .map_err(|e| e.to_string())?;
        let mut required = Vec::new();
        for key in &self.keys {
            required.push(format!(
                "{} sha256:{}",
                key.label,
                key.file()?.pubkey_sha256
            ));
        }
        let title: String = c.title.chars().filter(|ch| !ch.is_control()).collect();
        Ok(format!(
            "title: {title}\nroot: {}\nroot hash: {}\nbundle id: {}\nsigner: {}\n\
             require signed: {}\ntrusted keys: {}\ngrants: {}\nfs_policy: {}\n\
             engine: {}\nfuel: {}\nsize: {}x{}\n",
            root.name.escape_debug(),
            hex(&root.hash.0),
            hex(&bundle.bundle_id),
            Self::signer(&bundle),
            if c.require_signed { "yes" } else { "no" },
            if required.is_empty() {
                "none".to_string()
            } else {
                required.join(", ")
            },
            self.grants(),
            c.fs_policy.name(),
            engine_name(c.engine),
            c.fuel.map_or("default".to_string(), |n| if n == u64::MAX {
                "unlimited".to_string()
            } else {
                n.to_string()
            }),
            c.size.0,
            c.size.1,
        ))
    }

    /// The embedded keys, merged into a ring the way `run --trust` merges them.
    fn trust_ring(&self, trust_dir: Option<&Path>) -> Result<TrustRing, String> {
        let mut ring = load_trust_ring(trust_dir)?;
        if self.keys.is_empty() {
            return Ok(ring);
        }
        let dir = PrivateDir::new("keys")?;
        for (i, key) in self.keys.iter().enumerate() {
            let sub = dir.0.join(i.to_string());
            let path = sub.join(format!("{}.bpub.json", key.label));
            fs::create_dir(&sub)
                .and_then(|()| fs::write(&path, &key.json))
                .map_err(|e| format!("cannot stage trusted key '{}': {e}", key.label))?;
            ring = binaric::trust::merge_bpub_files(ring, &[path])?;
        }
        Ok(ring)
    }

    /// Runs the packed app with its runtime arguments (without the program name). Returns the
    /// app's `exit_set` status.
    ///
    /// A failure before the app starts (a bad or missing path, a failed signature check) is
    /// also shown in a small window when nobody would see stderr (#35); see
    /// [`startup_error_window_wanted`].
    pub fn run(&self, args: &[OsString]) -> Result<u8, String> {
        if args
            .iter()
            .take_while(|a| *a != "--")
            .any(|a| a == "--help" || a == "-h")
        {
            println!("{}", self.usage());
            return Ok(0);
        }
        // Held until the app is done; dropping it removes the copy on every way out.
        let mut private = None;
        let started = match self.start(args, &mut private) {
            Ok(Some(started)) => started,
            Ok(None) => return Ok(0),
            Err(e) => {
                let screenshot = args
                    .iter()
                    .take_while(|a| *a != "--")
                    .any(|a| a == "--screenshot");
                if startup_error_window_wanted(
                    std::io::IsTerminal::is_terminal(&io::stderr()),
                    binaric::console::launched_into_own_console(),
                    screenshot,
                    std::env::var_os(NO_ERROR_WINDOW_ENV).is_some(),
                ) {
                    eprintln!("error: {e}");
                    // No display, or no window system: stderr already has it.
                    let _ = crate::live::show_error_window(&self.config.title, &e);
                    drop(private);
                    std::process::exit(1);
                }
                return Err(e);
            }
        };
        let (app, launch) = started;
        app.launch(launch)
    }

    /// Everything up to the app's first instruction: arguments, the path the fs policy names,
    /// the trust ring and the bundle's verification. `None` for `--info` and `--license`.
    fn start(
        &self,
        args: &[OsString],
        private: &mut Option<PrivateDir>,
    ) -> Result<Option<(App, Launch)>, String> {
        let args = self.parse_args(args)?;
        let print = |bytes: &[u8]| {
            io::stdout()
                .write_all(bytes)
                .map_err(|e| format!("cannot write to stdout: {e}"))
        };
        if args.license {
            print(&self.license)?;
            return Ok(None);
        }
        if args.info {
            print(self.info()?.as_bytes())?;
            return Ok(None);
        }
        let c = &self.config;
        let script = read_script(args.events.as_deref())?;
        let trust = c
            .allow_trust
            .then(|| self.trust_ring(args.trust_dir.as_deref()))
            .transpose()?;
        let missing = || format!("missing path\n\n{}", self.usage());
        let fs_root = match c.fs_policy {
            FsPolicy::None => None,
            FsPolicy::ArgDir => {
                let path = args.path.as_deref().ok_or_else(missing)?;
                let real =
                    fs::canonicalize(path).map_err(|e| format!("'{}': {e}", path.display()))?;
                if !real.is_dir() {
                    return Err(format!("'{}' is not a directory", path.display()));
                }
                Some(real)
            }
            FsPolicy::ArgFile => {
                let path = args.path.as_deref().ok_or_else(missing)?;
                let dir = private.insert(isolate_file(path)?);
                eprintln!(
                    "[binaric-ui] private copy in {} (removed on exit)",
                    dir.0.display()
                );
                Some(dir.0.clone())
            }
        };
        let (app, bundle) = self.load(fs_root, trust, args.app_args)?;
        // A screenshot has no screen to fill, so starting fullscreen is only the permission.
        let fullscreen = match c.fullscreen {
            Fullscreen::Start if args.screenshot.is_some() => Fullscreen::Allowed,
            mode => mode,
        };
        eprintln!(
            "[binaric-ui] packed app: grants=[{}] signer={}",
            self.grants(),
            Self::signer(&bundle)
        );
        // Started from Explorer, a packed app needs only its own window. Closing the console
        // that came with it would also kill the app before it removes a private copy.
        if args.screenshot.is_none() {
            binaric::console::close_own_console();
        }
        let launch = Launch {
            engine: c.engine,
            fuel: c.fuel,
            title: c.title.clone(),
            size: (
                args.width.unwrap_or(c.size.0),
                args.height.unwrap_or(c.size.1),
            ),
            screenshot: args.screenshot,
            script,
            clipboard: args.clipboard,
            trace: args.trace,
            frames: args.frames,
        };
        Ok(Some((app.with_fullscreen(fullscreen), launch)))
    }
}

/// Set (to anything) to keep startup errors on stderr only, for scripts and tests.
pub const NO_ERROR_WINDOW_ENV: &str = "BINARIC_UI_NO_ERROR_WINDOW";

/// Whether a packed app that failed to start should also show the error in a window: when
/// nobody is reading stderr (not a terminal, or a console that exists only for this process,
/// as when Windows starts it from Explorer), unless it is a `--screenshot` run or
/// [`NO_ERROR_WINDOW_ENV`] is set. Stderr and the exit status are the same either way.
pub fn startup_error_window_wanted(
    stderr_is_terminal: bool,
    own_console: bool,
    screenshot: bool,
    disabled: bool,
) -> bool {
    !screenshot && !disabled && (!stderr_is_terminal || own_console)
}
