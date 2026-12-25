// Copyright (c) 2026 Creative Artistic Technology Camp

//! Device policy and board files (v0.7b hardware tier).
//!
//! A **board file** describes the silicon: which GPIOs exist and which must never be granted
//! (flash/PSRAM lines, strapping pins, USB, console). A **device policy** describes what this
//! particular device permits: effect bits, entry caps, exact pins, and signing requirements.
//!
//! [`DevicePolicy::check_bundle`] decides whether a `.bnr` may load. It reads the bundle's
//! `IMPORTS`, which `Bundle::from_bytes` recomputes from the graph (so authors cannot under-claim),
//! and it runs **policy before signatures**: a valid signature never overrides policy.

use crate::bundle::{load_pubkey_file, Bundle, TrustedPubKey};
use crate::cloud::format_effect_names;
use crate::ir::{EffectMask, ResourceId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const POLICY_FORMAT: &str = "binaric-device-policy/1";
pub const BOARD_FORMAT: &str = "binaric-board/1";

/// `ota_apply` / `device check` error codes (the `I64` in `ota_apply`'s triple).
pub const OTA_ERR_MALFORMED: i64 = 1;
pub const OTA_ERR_EFFECT_DENIED: i64 = 2;
pub const OTA_ERR_CAP_DENIED: i64 = 3;
pub const OTA_ERR_SIGNATURE: i64 = 4;
/// No device policy is configured, so nothing may be applied (default-deny).
pub const OTA_ERR_NO_POLICY: i64 = 5;

#[derive(Debug, thiserror::Error)]
pub enum DeviceError {
    #[error("I/O error reading '{path}': {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid {what} '{path}': {msg}")]
    Invalid {
        what: &'static str,
        path: PathBuf,
        msg: String,
    },
}

fn invalid(what: &'static str, path: &Path, msg: impl Into<String>) -> DeviceError {
    DeviceError::Invalid {
        what,
        path: path.to_path_buf(),
        msg: msg.into(),
    }
}

fn read(path: &Path) -> Result<String, DeviceError> {
    std::fs::read_to_string(path).map_err(|source| DeviceError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BoardFileJson {
    format: String,
    board: String,
    #[serde(default)]
    note: Option<String>,
    /// Inclusive GPIO ranges that exist on this board, e.g. `[[0, 21], [26, 48]]`.
    gpio: Vec<[u16; 2]>,
    #[serde(default)]
    reserved: Vec<ReservedJson>,
    /// Number of PWM channels / I2C buses / SPI device slots (0 if absent).
    #[serde(default)]
    pwm_channels: u16,
    #[serde(default)]
    i2c_buses: u16,
    #[serde(default)]
    spi_devices: u16,
    /// Number of audio outputs (speaker / line out).
    #[serde(default)]
    audio_outputs: u16,
    /// Number of addressable-LED strips.
    #[serde(default)]
    led_strips: u16,
    /// Number of touch controllers.
    #[serde(default)]
    touch_panels: u16,
    /// Number of display panels.
    #[serde(default)]
    displays: u16,
    /// Number of storage directories the host can map (e.g. folders on an SD card).
    #[serde(default)]
    dirs: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReservedJson {
    /// Inclusive range; `[n, n]` for a single pin.
    pins: [u16; 2],
    reason: String,
}

/// The silicon: which pins exist and which may never be granted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Board {
    pub name: String,
    pub gpio: BTreeSet<u16>,
    pub reserved: BTreeMap<u16, String>,
    pub pwm_channels: u16,
    pub i2c_buses: u16,
    pub spi_devices: u16,
    pub audio_outputs: u16,
    pub led_strips: u16,
    pub touch_panels: u16,
    pub displays: u16,
    pub dirs: u16,
}

impl Board {
    pub fn load(path: &Path) -> Result<Self, DeviceError> {
        Self::from_json(&read(path)?, path)
    }

    pub fn from_json(raw: &str, path: &Path) -> Result<Self, DeviceError> {
        let f: BoardFileJson =
            serde_json::from_str(raw).map_err(|e| invalid("board file", path, e.to_string()))?;
        let _ = f.note;
        if f.format != BOARD_FORMAT {
            return Err(invalid(
                "board file",
                path,
                format!("format must be '{BOARD_FORMAT}', got '{}'", f.format),
            ));
        }
        let mut gpio = BTreeSet::new();
        for [lo, hi] in f.gpio {
            if lo > hi {
                return Err(invalid(
                    "board file",
                    path,
                    format!("bad gpio range [{lo}, {hi}]"),
                ));
            }
            gpio.extend(lo..=hi);
        }
        let mut reserved = BTreeMap::new();
        for r in f.reserved {
            let [lo, hi] = r.pins;
            if lo > hi {
                return Err(invalid(
                    "board file",
                    path,
                    format!("bad reserved range [{lo}, {hi}]"),
                ));
            }
            for p in lo..=hi {
                reserved.insert(p, r.reason.clone());
            }
        }
        Ok(Self {
            name: f.board,
            gpio,
            reserved,
            pwm_channels: f.pwm_channels,
            i2c_buses: f.i2c_buses,
            spi_devices: f.spi_devices,
            audio_outputs: f.audio_outputs,
            led_strips: f.led_strips,
            touch_panels: f.touch_panels,
            displays: f.displays,
            dirs: f.dirs,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFileJson {
    format: String,
    device: String,
    #[serde(default)]
    note: Option<String>,
    /// Board file path, relative to the policy file.
    #[serde(default)]
    board: Option<String>,
    allow_effects: Vec<String>,
    /// Non-hardware entry caps this device grants, e.g. `["stdout", "log", "ota"]`.
    #[serde(default)]
    caps: Vec<String>,
    #[serde(default)]
    pins: Vec<u16>,
    #[serde(default)]
    require_signed: bool,
    /// `.bpub.json` paths, relative to the policy file.
    #[serde(default)]
    trust: Vec<String>,
    /// Board id this device accepts signed images (`BOTA`) for, e.g. `"fnk0104"`.
    #[serde(default)]
    target: Option<String>,
}

/// What one device permits.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DevicePolicy {
    pub device: String,
    pub allow_effects: EffectMask,
    pub caps: BTreeSet<String>,
    pub pins: BTreeSet<u16>,
    pub require_signed: bool,
    pub trust: Vec<TrustedPubKey>,
    pub board: Option<Board>,
    /// Board id for signed device images (`BOTA`). Without it every `BOTA` is refused.
    pub target: Option<String>,
}

fn parse_effect(name: &str) -> Option<EffectMask> {
    Some(match name {
        "io" => EffectMask::IO,
        "kv" => EffectMask::KV,
        "secret" => EffectMask::SECRET,
        "clock" => EffectMask::CLOCK,
        "http" => EffectMask::HTTP,
        "fs" => EffectMask::FS,
        "net" => EffectMask::NET,
        "crypto" => EffectMask::CRYPTO,
        "hw" => EffectMask::HW,
        "raw" => EffectMask::RAW,
        "sched" => EffectMask::SCHED,
        "proc" => EffectMask::PROC,
        "env" => EffectMask::ENV,
        "ui" => EffectMask::UI,
        "clipboard" => EffectMask::CLIPBOARD,
        "trust" => EffectMask::TRUST,
        _ => return None,
    })
}

impl DevicePolicy {
    /// Loads a policy, resolving `board` and `trust` paths relative to the policy file, and
    /// rejects policies that could not be enforced safely (see [`DevicePolicy::validate`]).
    pub fn load(path: &Path) -> Result<Self, DeviceError> {
        let f: PolicyFileJson = serde_json::from_str(&read(path)?)
            .map_err(|e| invalid("device policy", path, e.to_string()))?;
        if f.format != POLICY_FORMAT {
            return Err(invalid(
                "device policy",
                path,
                format!("format must be '{POLICY_FORMAT}', got '{}'", f.format),
            ));
        }
        let _ = f.note;
        let base = path.parent().unwrap_or(Path::new("."));
        let mut allow_effects = EffectMask::PURE;
        for e in &f.allow_effects {
            let bit = parse_effect(e)
                .ok_or_else(|| invalid("device policy", path, format!("unknown effect '{e}'")))?;
            allow_effects = allow_effects.union(bit);
        }
        let board = match &f.board {
            Some(b) => Some(Board::load(&base.join(b))?),
            None => None,
        };
        let mut trust = Vec::with_capacity(f.trust.len());
        for t in &f.trust {
            let p = base.join(t);
            let pk = load_pubkey_file(&p)
                .and_then(|k| k.to_trusted())
                .map_err(|e| invalid("device policy", path, format!("trust key '{t}': {e}")))?;
            trust.push(pk);
        }
        let policy = Self {
            device: f.device,
            allow_effects,
            caps: f.caps.into_iter().collect(),
            pins: f.pins.into_iter().collect(),
            require_signed: f.require_signed,
            trust,
            board,
            target: f.target,
        };
        policy
            .validate()
            .map_err(|msg| invalid("device policy", path, msg))?;
        Ok(policy)
    }

    /// Structural rules, so a policy typo cannot brick the board or open a hole:
    /// pins must exist on the board and must not be reserved; pins go in `pins`, never in
    /// `caps`; `require_signed` needs at least one trust key (an empty list would accept any
    /// self-signed bundle).
    pub fn validate(&self) -> Result<(), String> {
        if let Some(cap) = self.caps.iter().find(|c| c.starts_with("pin:")) {
            return Err(format!("'{cap}' belongs in \"pins\", not \"caps\""));
        }
        if let Some(cap) = self
            .caps
            .iter()
            .find(|c| ResourceId::from_name(c).is_none())
        {
            return Err(format!("unknown cap '{cap}'"));
        }
        if self.require_signed && self.trust.is_empty() {
            return Err("require_signed needs at least one \"trust\" key".to_string());
        }
        let hw_caps: Vec<ResourceId> = self
            .caps
            .iter()
            .filter_map(|c| ResourceId::from_name(c))
            .filter(ResourceId::is_hw)
            .collect();
        if (!self.pins.is_empty() || !hw_caps.is_empty())
            && !self.allow_effects.contains(EffectMask::HW)
        {
            return Err(
                "granting pins or hardware caps requires \"hw\" in allow_effects".to_string(),
            );
        }
        if let Some(board) = &self.board {
            for cap in &hw_caps {
                let (n, have, what) = match cap {
                    ResourceId::Pwm(n) => (*n, board.pwm_channels, "PWM channel"),
                    ResourceId::I2c(n) => (*n, board.i2c_buses, "I2C bus"),
                    ResourceId::Spi(n) => (*n, board.spi_devices, "SPI device slot"),
                    ResourceId::Audio(n) => (*n, board.audio_outputs, "audio output"),
                    ResourceId::Led(n) => (*n, board.led_strips, "LED strip"),
                    ResourceId::Touch(n) => (*n, board.touch_panels, "touch panel"),
                    ResourceId::Display(n) => (*n, board.displays, "display"),
                    ResourceId::Dir(n) => (*n, board.dirs, "storage directory"),
                    _ => continue,
                };
                if n >= have {
                    return Err(format!(
                        "{what} {n} does not exist on board '{}' (it has {have})",
                        board.name
                    ));
                }
            }
        }
        if let Some(board) = &self.board {
            for pin in &self.pins {
                if !board.gpio.contains(pin) {
                    return Err(format!(
                        "pin {pin} does not exist on board '{}'",
                        board.name
                    ));
                }
                if let Some(reason) = board.reserved.get(pin) {
                    return Err(format!(
                        "pin {pin} is reserved on board '{}' ({reason})",
                        board.name
                    ));
                }
            }
        }
        Ok(())
    }

    /// Entry-cap names this policy grants (`caps` plus `pin:<n>` for each pin).
    pub fn granted_cap_names(&self) -> BTreeSet<String> {
        let mut out = self.caps.clone();
        for p in &self.pins {
            out.insert(ResourceId::Pin(*p).name().into_owned());
        }
        out
    }

    /// Parses `raw` as a signed device image (`BOTA`, by its magic) or a `.bnr` and checks
    /// it. A parse failure is reported as [`Violation::Malformed`].
    pub fn check_bytes(&self, raw: &[u8]) -> PolicyReport {
        if raw.starts_with(binaric_embed::BOTA_MAGIC) {
            return self.check_bota(raw);
        }
        match Bundle::from_bytes(raw) {
            Ok(bundle) => self.check_bundle(&bundle),
            Err(e) => PolicyReport::from_violations(
                &self.device,
                Vec::new(),
                vec![Violation::Malformed {
                    reason: e.to_string(),
                }],
            ),
        }
    }

    /// Checks every root of `bundle`: policy first (effects, entry caps, pins), then
    /// signatures. Every violation is reported; any violation rejects.
    pub fn check_bundle(&self, bundle: &Bundle) -> PolicyReport {
        let granted = self.granted_cap_names();
        let mut violations = Vec::new();
        let mut roots = Vec::new();
        for (root, imports) in &bundle.imports {
            roots.push(root.clone());
            let extra = EffectMask(imports.effects.0 & !self.allow_effects.0);
            if !extra.is_pure() {
                violations.push(Violation::EffectDenied {
                    root: root.clone(),
                    effects: format_effect_names(extra),
                });
            }
            for cap in &imports.entry_caps {
                if granted.contains(cap) {
                    continue;
                }
                match ResourceId::from_name(cap) {
                    Some(ResourceId::Pin(pin)) => violations.push(Violation::PinDenied {
                        root: root.clone(),
                        pin,
                    }),
                    _ => violations.push(Violation::CapDenied {
                        root: root.clone(),
                        cap: cap.clone(),
                    }),
                }
            }
        }

        // Signatures run after policy and can only add violations, never remove them.
        let mut signers = Vec::new();
        if self.require_signed {
            match bundle.verify_against_trusted(&self.trust) {
                Ok(v) => signers = v.iter().map(|s| s.pubkey_sha256.clone()).collect(),
                Err(e) => violations.push(Violation::Signature {
                    reason: e.to_string(),
                }),
            }
        } else if bundle.has_invalid_signature() {
            violations.push(Violation::Signature {
                reason: "bundle contains an invalid signature".to_string(),
            });
        }
        if bundle.has_invalid_provenance() {
            violations.push(Violation::Signature {
                reason: "bundle contains an invalid package provenance signature".to_string(),
            });
        }
        PolicyReport::from_violations(&self.device, roots, violations).with_signers(signers)
    }

    /// Checks a signed device image (`BOTA`): the BIRC inside against policy (effects, entry
    /// caps, pins), then target and signature against `trust`. A `BOTA` is always checked
    /// against trust, whatever `require_signed` says. The host does not track sequence
    /// numbers; the device does (`OtaTrust::last_seq`).
    pub fn check_bota(&self, raw: &[u8]) -> PolicyReport {
        let malformed = |reason: String| {
            PolicyReport::from_violations(
                &self.device,
                Vec::new(),
                vec![Violation::Malformed { reason }],
            )
        };
        let env = match binaric_embed::parse_bota(raw) {
            Ok(env) => env,
            Err(e) => return malformed(format!("BOTA envelope: {e:?}")),
        };
        let image = match crate::bytecode::BytecodeImage::from_bytes(env.birc) {
            Ok(img) => img,
            Err(e) => return malformed(format!("BOTA image: {e}")),
        };
        let root = "birc".to_string();
        let granted = self.granted_cap_names();
        let mut violations = Vec::new();
        let extra = EffectMask(image.declared_effects.0 & !self.allow_effects.0);
        if !extra.is_pure() {
            violations.push(Violation::EffectDenied {
                root: root.clone(),
                effects: format_effect_names(extra),
            });
        }
        for ty in &image.arg_types {
            let crate::ir::Type::Cap(res) = ty else {
                continue;
            };
            let cap = res.name().into_owned();
            if granted.contains(&cap) {
                continue;
            }
            violations.push(match res {
                ResourceId::Pin(pin) => Violation::PinDenied {
                    root: root.clone(),
                    pin: *pin,
                },
                _ => Violation::CapDenied {
                    root: root.clone(),
                    cap,
                },
            });
        }
        // Signatures run after policy and can only add violations, never remove them.
        let mut signers = Vec::new();
        match &self.target {
            None => violations.push(Violation::Signature {
                reason: "this policy has no \"target\", so it accepts no BOTA image".to_string(),
            }),
            Some(target) => match crate::bota::verify_bota(raw, &self.trust, Some(target)) {
                Ok(r) if r.verdict == "trusted" => signers.push(r.key_id),
                Ok(r) => violations.push(Violation::Signature {
                    reason: format!("BOTA: {}", r.verdict),
                }),
                Err(e) => violations.push(Violation::Signature { reason: e }),
            },
        }
        PolicyReport::from_violations(&self.device, vec![root], violations).with_signers(signers)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Violation {
    Malformed { reason: String },
    EffectDenied { root: String, effects: Vec<String> },
    CapDenied { root: String, cap: String },
    PinDenied { root: String, pin: u16 },
    Signature { reason: String },
}

impl Violation {
    pub fn code(&self) -> i64 {
        match self {
            Violation::Malformed { .. } => OTA_ERR_MALFORMED,
            Violation::EffectDenied { .. } => OTA_ERR_EFFECT_DENIED,
            Violation::CapDenied { .. } | Violation::PinDenied { .. } => OTA_ERR_CAP_DENIED,
            Violation::Signature { .. } => OTA_ERR_SIGNATURE,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyReport {
    pub device: String,
    pub status: String,
    pub roots: Vec<String>,
    pub violations: Vec<Violation>,
    pub trusted_signers: Vec<String>,
}

impl PolicyReport {
    fn from_violations(device: &str, roots: Vec<String>, violations: Vec<Violation>) -> Self {
        Self {
            device: device.to_string(),
            status: if violations.is_empty() {
                "ACCEPT"
            } else {
                "REJECT"
            }
            .to_string(),
            roots,
            violations,
            trusted_signers: Vec::new(),
        }
    }

    fn with_signers(mut self, signers: Vec<String>) -> Self {
        self.trusted_signers = signers;
        self
    }

    pub fn accepted(&self) -> bool {
        self.violations.is_empty()
    }

    /// The `ota_apply` error code: 0 when accepted, else the first violation's code
    /// (policy violations are listed before signature violations).
    pub fn code(&self) -> i64 {
        self.violations.first().map_or(0, Violation::code)
    }
}
