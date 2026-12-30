//! What a `.bnr` is and wants, found without running any of it.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use binaric::advisory::{self, RuntimeComponent, TargetOs, TrustOpts};
use binaric::advisory_sync;
use binaric::bundle::{is_bundle_bytes, Bundle, RootImports, SignatureVerdict};
use binaric::hash::CommittedProgram;
use binaric::ir::{EffectMask, ResourceId, Type};
use binaric::sexpr::format_type;
use binaric::trust::TrustRing;

use crate::app::{check_grantable, effect_names};

/// Larger files are refused: a double-click should not fill the memory.
const MAX_FILE: u64 = 256 << 20;

/// Who signed the bundle, as far as this user's trust ring knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signer {
    /// Never runs.
    Invalid(String),
    Unsigned,
    /// Correctly signed, by a key that is not in the ring.
    Unknown {
        fingerprint: String,
    },
    Trusted {
        label: String,
        fingerprint: String,
    },
}

/// A cached advisory about this bundle or about binaric-ui itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// `RETRACTED`, `UPDATE REQUIRED`, ...
    pub kind: &'static str,
    pub text: String,
    /// The user has to acknowledge it before the app can run.
    pub blocking: bool,
    /// Roots it concerns; empty for all.
    pub roots: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Takes `(cap window)`.
    Gui,
    /// No window, but it takes capabilities or has effects.
    Cli,
    /// Pure: something other programs call.
    Library,
}

#[derive(Debug, Clone)]
pub struct Root {
    /// As stored in the bundle; show it through [`clean`].
    pub name: String,
    /// The `core_hash`, in hex. It covers everything the root calls.
    pub hash: String,
    pub kind: Kind,
    /// `(inputs) -> (outputs)`.
    pub signature: String,
    pub caps: Vec<String>,
    pub effects: Vec<&'static str>,
    pub effect_mask: EffectMask,
    /// It can accept connections or datagrams, which no network policy limits.
    pub listens: bool,
    /// It can ask for the whole screen.
    pub fullscreen: bool,
    /// Why `binaric-ui` cannot run it whatever is granted.
    pub refusal: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Cell {
    pub name: Option<String>,
    pub hash: String,
    pub effects: Vec<&'static str>,
}

#[derive(Debug, Clone)]
pub struct Preflight {
    /// Absolute.
    pub path: PathBuf,
    /// BLAKE3 of the file, in hex: what a run is pinned to.
    pub file_hash: String,
    pub signer: Signer,
    pub roots: Vec<Root>,
    pub cells: Vec<Cell>,
    pub notices: Vec<Notice>,
    /// Whether there was an advisory cache to check.
    pub advisories_checked: bool,
    /// Cached messages that were left out, and why: unreadable, or from a key not in the ring.
    pub advisories_ignored: Vec<String>,
}

/// Where the user's own data lives. Tests point it elsewhere.
#[derive(Debug, Clone)]
pub struct Places {
    pub trust_dir: Option<PathBuf>,
    pub advisory_cache: Option<PathBuf>,
}

impl Places {
    pub fn user() -> Places {
        Places {
            trust_dir: binaric::trust::default_trust_dir().ok(),
            advisory_cache: advisory_sync::default_advisory_cache_dir().ok(),
        }
    }
}

/// Reads and checks the bundle at `path`. Nothing in it runs and nothing goes over the network.
pub fn preflight(path: &Path, places: &Places) -> Result<Preflight, String> {
    let path = std::path::absolute(path).map_err(|e| format!("cannot open the file: {e}"))?;
    let raw = read_file(&path).map_err(|e| format!("cannot read '{}': {e}", path.display()))?;
    if !is_bundle_bytes(&raw) {
        return Err(format!("'{}' is not a Binaric bundle", path.display()));
    }
    let bundle = Bundle::from_bytes(&raw)
        .map_err(|e| format!("'{}' is damaged or unsupported: {e}", path.display()))?;

    let mut notices = Vec::new();
    let ring = match &places.trust_dir {
        Some(dir) => binaric::trust::load_trust_dir_or_empty(dir).unwrap_or_else(|e| {
            notices.push(Notice {
                kind: "TRUSTED KEYS NOT READ",
                text: e,
                blocking: false,
                roots: Vec::new(),
            });
            TrustRing::empty()
        }),
        None => TrustRing::empty(),
    };
    let names = bundle.known_names_map();
    let roots = bundle
        .roots
        .iter()
        .map(|r| {
            let (_, program, imports) = bundle
                .select_root(Some(&r.name))
                .map_err(|e| e.to_string())?;
            describe_root(&r.name, r.hash.to_hex(), program, imports)
        })
        .collect::<Result<Vec<_>, String>>()?;
    let effects = roots
        .iter()
        .fold(EffectMask::PURE, |all, r| all.union(r.effect_mask));
    let mut advisories_ignored = Vec::new();
    let advisories_checked = match &places.advisory_cache {
        Some(cache) if cache.is_dir() => {
            advisories_ignored =
                check_advisories(&bundle, cache, places, &ring, effects, &mut notices);
            true
        }
        _ => false,
    };
    Ok(Preflight {
        file_hash: binaric::ui::blake3_hex(&raw),
        signer: signer(&bundle, &ring),
        cells: bundle
            .objects
            .iter()
            .map(|(hash, program)| Cell {
                name: names.get(hash).cloned(),
                hash: hash.to_hex(),
                effects: effect_names(program.program.declared_effects),
            })
            .collect(),
        path,
        roots,
        notices,
        advisories_checked,
        advisories_ignored,
    })
}

fn read_file(path: &Path) -> std::io::Result<Vec<u8>> {
    // Checked before opening: opening a FIFO would wait for its other end.
    if !std::fs::metadata(path)?.is_file() {
        return Err(std::io::Error::other("it is not a file"));
    }
    let mut raw = Vec::new();
    File::open(path)?.take(MAX_FILE + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_FILE {
        return Err(std::io::Error::other("it is larger than 256 MiB"));
    }
    Ok(raw)
}

fn signer(bundle: &Bundle, ring: &TrustRing) -> Signer {
    if bundle.has_invalid_signature() {
        return Signer::Invalid("The signature does not match the contents.".to_string());
    }
    if bundle.has_invalid_provenance() {
        return Signer::Invalid(
            "A package inside has a signature that does not match its contents.".to_string(),
        );
    }
    let valid: Vec<_> = bundle
        .signature_verifications
        .iter()
        .filter(|v| v.verdict == SignatureVerdict::Valid)
        .collect();
    let known = valid.iter().find_map(|v| {
        ring.entries()
            .iter()
            .find(|e| e.alg == v.alg && e.pubkey == v.pubkey)
    });
    match (known, valid.first()) {
        (Some(e), _) => Signer::Trusted {
            label: e.label.clone(),
            fingerprint: e.fingerprint_hex(),
        },
        (None, Some(v)) => Signer::Unknown {
            fingerprint: v.pubkey_sha256.clone(),
        },
        (None, None) => Signer::Unsigned,
    }
}

fn check_advisories(
    bundle: &Bundle,
    cache: &Path,
    places: &Places,
    ring: &TrustRing,
    effects: EffectMask,
    notices: &mut Vec<Notice>,
) -> Vec<String> {
    let mut ignored = Vec::new();
    let trust = TrustOpts {
        trust_dir: places.trust_dir.clone().filter(|d| d.is_dir()),
        ..TrustOpts::default()
    };
    let messages = advisory_sync::messages_dir(cache);
    if messages.is_dir() {
        let report = advisory::Enforcement::load_dirs(&[messages], None, &trust)
            .and_then(|e| e.map(|e| advisory::evaluate_bundle(&e, bundle)).transpose());
        match report {
            Ok(report) => {
                let (warnings, findings) =
                    report.map_or_else(Default::default, |r| (r.warnings, r.findings));
                ignored = warnings;
                for f in findings {
                    notices.push(Notice {
                        kind: if f.source == "retraction" {
                            "RETRACTED"
                        } else {
                            "ADVISORY"
                        },
                        text: format!("{} ({})", f.reason, f.severity.as_str()),
                        blocking: f.blocking,
                        roots: f.entry_roots.into_iter().map(|r| r.name).collect(),
                    });
                }
            }
            // Fail closed: a cache that cannot be read may be hiding a retraction.
            Err(e) => notices.push(Notice {
                kind: "ADVISORIES NOT CHECKED",
                text: e,
                blocking: true,
                roots: Vec::new(),
            }),
        }
    }
    for f in advisory_sync::check_runtime_in_cache(
        cache,
        RuntimeComponent::BinaricUi,
        binaric::VERSION,
        TargetOs::current(),
        Some(effects),
        Some(ring),
    ) {
        notices.push(Notice {
            kind: "UPDATE REQUIRED",
            text: format!(
                "This version of binaric-ui has a known problem, fixed in {}: {}",
                f.affected_before, f.title
            ),
            blocking: f.severity.blocks(),
            roots: Vec::new(),
        });
    }
    ignored
}

fn describe_root(
    name: &str,
    hash: String,
    program: &CommittedProgram,
    imports: &RootImports,
) -> Result<Root, String> {
    let body = program
        .program
        .regions
        .get(&program.program.body)
        .ok_or_else(|| "missing body region".to_string())?;
    let effect_mask = imports.effects.union(program.program.declared_effects);
    let kind = if body.args.contains(&Type::Cap(ResourceId::Window)) {
        Kind::Gui
    } else if effect_mask == EffectMask::PURE && imports.entry_caps.is_empty() {
        Kind::Library
    } else {
        Kind::Cli
    };
    let uses = |op: &str| imports.contracts.iter().any(|c| c.starts_with(op));
    let types = |list: &[Type]| {
        let list: Vec<String> = list.iter().map(format_type).collect();
        format!("({})", list.join(" "))
    };
    Ok(Root {
        name: name.to_string(),
        hash,
        kind,
        signature: format!("{} -> {}", types(&body.args), types(&body.results)),
        caps: imports.entry_caps.clone(),
        effects: effect_names(effect_mask),
        effect_mask,
        listens: uses(binaric::ir::BedrockId::NetListen.contract_id())
            || uses(binaric::ir::BedrockId::UdpRecv.contract_id()),
        fullscreen: uses(binaric::ir::BedrockId::UiSetFullscreen.contract_id()),
        refusal: match kind {
            Kind::Gui => check_grantable(program, imports).err(),
            _ => None,
        },
    })
}

/// Text from a file or its name, fit to show: no control characters, and none of the invisible
/// or direction-changing ones that make text read as something it is not.
pub fn clean(text: &str, max_chars: usize) -> String {
    let deceptive = |c: char| {
        c.is_control()
            || matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{feff}'
                | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}')
    };
    let mut out: String = text
        .chars()
        .take(max_chars)
        .map(|c| if deceptive(c) { '\u{fffd}' } else { c })
        .collect();
    if text.chars().nth(max_chars).is_some() {
        out.push('…');
    }
    out
}
