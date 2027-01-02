use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubgraphHash(pub [u8; 32]);

impl SubgraphHash {
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn from_hex(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if s.len() != 64 {
            return Err(format!("expected 64 hex chars, got {}", s.len()));
        }
        let mut bytes = [0u8; 32];
        for (i, chunk) in s.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let hi = (chunk[0] as char)
                .to_digit(16)
                .ok_or_else(|| format!("invalid hex digit at byte {i}"))?;
            let lo = (chunk[1] as char)
                .to_digit(16)
                .ok_or_else(|| format!("invalid hex digit at byte {i}"))?;
            bytes[i] = ((hi << 4) | lo) as u8;
        }
        Ok(Self(bytes))
    }
}

impl Serialize for SubgraphHash {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for SubgraphHash {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RegionId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NodeId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum KeyAlg {
    MlDsa87,
    Ed25519,
    Aes256Gcm,
    HmacSha256,
    /// v0.19a: HMAC-SHA384 (48-byte key and tag).
    HmacSha384,
    /// v0.19a: HMAC-SHA512 (64-byte key and tag).
    HmacSha512,
    /// v0.19a: ML-KEM-1024 decapsulation key (FIPS 203).
    MlKem1024,
    /// v0.19a: opaque sealed IKM / PRK (ML-KEM shared secret or HKDF output).
    KdfSecret,
    /// v0.20a: ECDSA over NIST P-384 with SHA-384 (`ES384`), WebPKI / ACME interop only.
    /// 48 B private scalar, 97 B uncompressed SEC1 public key, 96 B raw `r || s` signature.
    EcdsaP384,
}

impl KeyAlg {
    pub const ALL: &'static [KeyAlg] = &[
        KeyAlg::MlDsa87,
        KeyAlg::Ed25519,
        KeyAlg::Aes256Gcm,
        KeyAlg::HmacSha256,
        KeyAlg::HmacSha384,
        KeyAlg::HmacSha512,
        KeyAlg::MlKem1024,
        KeyAlg::KdfSecret,
        KeyAlg::EcdsaP384,
    ];

    pub const fn wire_param(&self) -> u16 {
        match self {
            KeyAlg::MlDsa87 => 0,
            KeyAlg::Ed25519 => 1,
            KeyAlg::Aes256Gcm => 2,
            KeyAlg::HmacSha256 => 3,
            KeyAlg::HmacSha384 => 4,
            KeyAlg::HmacSha512 => 5,
            KeyAlg::MlKem1024 => 6,
            KeyAlg::KdfSecret => 7,
            KeyAlg::EcdsaP384 => 8,
        }
    }

    pub const fn from_wire_param(param: u16) -> Option<Self> {
        match param {
            0 => Some(KeyAlg::MlDsa87),
            1 => Some(KeyAlg::Ed25519),
            2 => Some(KeyAlg::Aes256Gcm),
            3 => Some(KeyAlg::HmacSha256),
            4 => Some(KeyAlg::HmacSha384),
            5 => Some(KeyAlg::HmacSha512),
            6 => Some(KeyAlg::MlKem1024),
            7 => Some(KeyAlg::KdfSecret),
            8 => Some(KeyAlg::EcdsaP384),
            _ => None,
        }
    }

    /// `true` for the algorithms whose `key_open_*` also returns the public key
    /// (`ml_dsa_87`, `ed25519`, `ml_kem_1024`, `ecdsa_p384`).
    pub const fn is_asymmetric(&self) -> bool {
        matches!(
            self,
            KeyAlg::MlDsa87 | KeyAlg::Ed25519 | KeyAlg::MlKem1024 | KeyAlg::EcdsaP384
        )
    }

    pub const fn name(&self) -> &'static str {
        match self {
            KeyAlg::MlDsa87 => "ml_dsa_87",
            KeyAlg::Ed25519 => "ed25519",
            KeyAlg::Aes256Gcm => "aes_256_gcm",
            KeyAlg::HmacSha256 => "hmac_sha256",
            KeyAlg::HmacSha384 => "hmac_sha384",
            KeyAlg::HmacSha512 => "hmac_sha512",
            KeyAlg::MlKem1024 => "ml_kem_1024",
            KeyAlg::KdfSecret => "kdf_secret",
            KeyAlg::EcdsaP384 => "ecdsa_p384",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapWire {
    Simple(u8),
    Parameterized {
        family: u8,
        param: u16,
    },
    /// v0.13 typed channel end: the cap's `param` is a full message `Type`, not a `u16`.
    Typed {
        family: u8,
        ty: Box<Type>,
    },
}

/// Upper bound on `NodeKind::Par` branches (v0.9a). A `par` has 1..=64 branches.
pub const MAX_PAR_BRANCHES: usize = 64;

pub const CAP_FAMILY_KEY: u8 = 1;
/// v0.7b hardware tier: one GPIO pin per cap; `param` = GPIO number.
pub const CAP_FAMILY_PIN: u8 = 2;
/// `param` = PWM channel.
pub const CAP_FAMILY_PWM: u8 = 3;
/// `param` = I2C bus. Granting a bus grants every address on it.
pub const CAP_FAMILY_I2C: u8 = 4;
/// `param` = SPI device slot (bus + chip-select, configured by the host / board).
pub const CAP_FAMILY_SPI: u8 = 5;
/// `param` = audio output (speaker / line out; the host owns codec, sample rate and DMA).
pub const CAP_FAMILY_AUDIO: u8 = 6;
/// `param` = addressable-LED strip (WS2812-style; pixel count and timing are the host's).
pub const CAP_FAMILY_LED: u8 = 7;
/// `param` = touch controller (panel geometry and orientation are the host's).
pub const CAP_FAMILY_TOUCH: u8 = 8;
/// `param` = display panel (resolution, orientation and colour order are the host's).
pub const CAP_FAMILY_DISPLAY: u8 = 9;
/// `param` = storage directory (which folder, on which medium, is the host's).
pub const CAP_FAMILY_DIR: u8 = 10;
/// v0.11 carrying channel, sending end `Cap<Tx:F>`; `param` = the carried cap's simple code.
pub const CAP_FAMILY_TX_OF: u8 = 11;
/// v0.11 carrying channel, receiving end `Cap<Rx:F>`; `param` = the carried cap's simple code.
pub const CAP_FAMILY_RX_OF: u8 = 12;
/// v0.13 typed channel, sending end `Cap<Tx:T>`; the payload is a full message `Type`.
pub const CAP_FAMILY_TX_T: u8 = 13;
/// v0.13 typed channel, receiving end `Cap<Rx:T>`; the payload is a full message `Type`.
pub const CAP_FAMILY_RX_T: u8 = 14;

/// v0.11: the kind of cap a carrying channel moves, fixed when the channel is made. Only caps
/// whose host state is per token (and already moves at `par_fork`) can travel; carrying ends
/// themselves cannot (no nesting, so no cycles).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Carry {
    Conn,
    Listener,
    File,
    Child,
    /// A `Bytes`-channel sending end, so a request can carry its reply `Tx`.
    Tx,
    /// A `Bytes`-channel receiving end.
    Rx,
}

impl Carry {
    /// Wire order: BIRC ops 67-102 are kind-major in this order.
    pub const ALL: [Carry; 6] = [
        Carry::Conn,
        Carry::Listener,
        Carry::File,
        Carry::Child,
        Carry::Tx,
        Carry::Rx,
    ];

    pub const fn index(self) -> usize {
        match self {
            Carry::Conn => 0,
            Carry::Listener => 1,
            Carry::File => 2,
            Carry::Child => 3,
            Carry::Tx => 4,
            Carry::Rx => 5,
        }
    }

    /// The carried cap.
    pub const fn resource(self) -> ResourceId {
        match self {
            Carry::Conn => ResourceId::Conn,
            Carry::Listener => ResourceId::Listener,
            Carry::File => ResourceId::File,
            Carry::Child => ResourceId::Child,
            Carry::Tx => ResourceId::Tx,
            Carry::Rx => ResourceId::Rx,
        }
    }

    /// The carried cap's simple wire code: the `param` of `Tx:F` / `Rx:F`.
    pub const fn wire_code(self) -> u8 {
        match self {
            Carry::Conn => 14,
            Carry::Listener => 15,
            Carry::File => 10,
            Carry::Child => 26,
            Carry::Tx => 22,
            Carry::Rx => 23,
        }
    }

    pub const fn from_wire_code(param: u16) -> Option<Self> {
        match param {
            14 => Some(Carry::Conn),
            15 => Some(Carry::Listener),
            10 => Some(Carry::File),
            26 => Some(Carry::Child),
            22 => Some(Carry::Tx),
            23 => Some(Carry::Rx),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Carry::Conn => "conn",
            Carry::Listener => "listener",
            Carry::File => "file",
            Carry::Child => "child",
            Carry::Tx => "tx",
            Carry::Rx => "rx",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.name() == name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ResourceId {
    Stdout,
    Kv,
    Secret,
    Clock,
    Http,
    Mono,
    Stdin,
    Stderr,
    Log,
    FsRoot,
    File,
    Dns,
    Net,
    NetScoped,
    Conn,
    Listener,
    PublicRng,
    KeyRng,
    NonceCounter,
    /// `Cap<Ota>`: may submit an update to `ota_apply` (HW tier). The device's policy still
    /// decides whether the update loads.
    Ota,
    /// `Cap<Tls>`: a TLS session riding on a `Cap<Conn>` (v0.8b, sealed). Minted by
    /// `tls_connect`/`tls_accept`; while it lives its `Conn` is busy.
    Tls,
    /// `Cap<Sched>`: authority to create channels and spawn tasks (v0.9b). A root cap,
    /// granted at entry like `Cap<Net>`; it cannot be destroyed.
    Sched,
    /// `Cap<Tx>`: the sending end of a channel (v0.9b). Minted by `chan_new`/`tx_dup`.
    Tx,
    /// `Cap<Rx>`: the receiving end of a channel (v0.9b). Minted by `chan_new`.
    Rx,
    /// `Cap<Env>`: read-only access to the host's allowlisted environment snapshot (v0.10).
    /// A root cap, granted at entry; it cannot be destroyed.
    Env,
    /// `Cap<Proc>`: authority to start allowlisted programs (v0.10). A root cap, granted at
    /// entry; it cannot be destroyed.
    Proc,
    /// `Cap<Child>`: one running child process and its stdin/stdout pipes (v0.10). Minted by
    /// `proc_spawn`; destroyed by `child_wait`.
    Child,
    /// `Cap<Args>`: read-only access to the invocation's program arguments (v0.18).
    /// A root cap, granted at entry; it cannot be destroyed.
    Args,
    /// `Cap<KeyStore>`: least-privilege handle to host-configured named key slots (v0.19b).
    /// A root cap, granted only by `--key-slot` / `--key-policy` / `--allow-keystore`; linear,
    /// single owner. Opens persistent keys (`key_open_*`); never creates or deletes slots.
    KeyStore,
    /// `Cap<Window>`: the one window the UI host shell opened for this program (v0.21a). A root
    /// cap, minted at entry; linear, and it cannot be destroyed or used to open another.
    Window,
    /// `Cap<Clipboard>`: host clipboard plain text (v0.21c). A root cap, separate from
    /// `Cap<Window>` because reading the clipboard can expose secrets. Linear; nothing destroys it.
    Clipboard,
    /// `Cap<Trust>`: read-only view of the user's trusted public keys (v0.22). A root cap;
    /// linear; no bedrock mints or destroys it. The host CLI is the only writer.
    Trust,
    /// `Cap<Exit>`: the status the process ends with (v0.27). A root cap; linear; no bedrock
    /// mints or destroys it. `exit_set` records a status and stops nothing.
    Exit,
    Key(KeyAlg),
    /// `Cap<Pin(n)>`: one GPIO pin, host-minted (HW tier). Distinct `n` are distinct types.
    Pin(u16),
    /// `Cap<Pwm(ch)>`: one PWM channel (HW tier).
    Pwm(u16),
    /// `Cap<I2c(bus)>`: one I2C bus (HW tier).
    I2c(u16),
    /// `Cap<Spi(dev)>`: one SPI device slot (HW tier).
    Spi(u16),
    /// `Cap<Audio(out)>`: one audio output (HW tier).
    Audio(u16),
    /// `Cap<Led(strip)>`: one addressable-LED strip (HW tier).
    Led(u16),
    /// `Cap<Touch(panel)>`: one touch controller (HW tier, input).
    Touch(u16),
    /// `Cap<Display(panel)>`: one display panel (HW tier, output).
    Display(u16),
    /// `Cap<Dir(n)>`: one directory of host storage, files by 8.3 name (HW tier).
    Dir(u16),
    /// `Cap<Tx:F>`: the sending end of a carrying channel (v0.11). Each message is
    /// `(Bytes, Cap<F>)`. Minted by `chan_new_F`/`tx_dup_F`.
    TxOf(Carry),
    /// `Cap<Rx:F>`: the receiving end of a carrying channel (v0.11). Minted by `chan_new_F`.
    RxOf(Carry),
    /// `Cap<Tx:T>`: the sending end of a typed channel (v0.13). Each message is one value of
    /// type `T` — copy or linear — so a `Sum` message fans several kinds into one queue.
    TxT(Box<Type>),
    /// `Cap<Rx:T>`: the receiving end of a typed channel (v0.13).
    RxT(Box<Type>),
}

impl ResourceId {
    pub const ALL: &'static [ResourceId] = &[
        ResourceId::Stdout,
        ResourceId::Kv,
        ResourceId::Secret,
        ResourceId::Clock,
        ResourceId::Http,
        ResourceId::Mono,
        ResourceId::Stdin,
        ResourceId::Stderr,
        ResourceId::Log,
        ResourceId::FsRoot,
        ResourceId::File,
        ResourceId::Dns,
        ResourceId::Net,
        ResourceId::NetScoped,
        ResourceId::Conn,
        ResourceId::Listener,
        ResourceId::PublicRng,
        ResourceId::KeyRng,
        ResourceId::NonceCounter,
        ResourceId::Ota,
        ResourceId::Tls,
        ResourceId::Sched,
        ResourceId::Tx,
        ResourceId::Rx,
        ResourceId::Env,
        ResourceId::Proc,
        ResourceId::Child,
        ResourceId::Args,
        ResourceId::KeyStore,
        ResourceId::Window,
        ResourceId::Clipboard,
        ResourceId::Trust,
        ResourceId::Exit,
        ResourceId::Key(KeyAlg::MlDsa87),
        ResourceId::Key(KeyAlg::Ed25519),
        ResourceId::Key(KeyAlg::Aes256Gcm),
        ResourceId::Key(KeyAlg::HmacSha256),
        ResourceId::Key(KeyAlg::HmacSha384),
        ResourceId::Key(KeyAlg::HmacSha512),
        ResourceId::Key(KeyAlg::MlKem1024),
        ResourceId::Key(KeyAlg::KdfSecret),
        ResourceId::Key(KeyAlg::EcdsaP384),
        ResourceId::TxOf(Carry::Conn),
        ResourceId::TxOf(Carry::Listener),
        ResourceId::TxOf(Carry::File),
        ResourceId::TxOf(Carry::Child),
        ResourceId::TxOf(Carry::Tx),
        ResourceId::TxOf(Carry::Rx),
        ResourceId::RxOf(Carry::Conn),
        ResourceId::RxOf(Carry::Listener),
        ResourceId::RxOf(Carry::File),
        ResourceId::RxOf(Carry::Child),
        ResourceId::RxOf(Carry::Tx),
        ResourceId::RxOf(Carry::Rx),
    ];

    pub fn wire_repr(&self) -> CapWire {
        match self {
            ResourceId::Stdout => CapWire::Simple(0),
            ResourceId::Kv => CapWire::Simple(1),
            ResourceId::Secret => CapWire::Simple(2),
            ResourceId::Clock => CapWire::Simple(3),
            ResourceId::Http => CapWire::Simple(4),
            ResourceId::Mono => CapWire::Simple(5),
            ResourceId::Stdin => CapWire::Simple(6),
            ResourceId::Stderr => CapWire::Simple(7),
            ResourceId::Log => CapWire::Simple(8),
            ResourceId::FsRoot => CapWire::Simple(9),
            ResourceId::File => CapWire::Simple(10),
            ResourceId::Dns => CapWire::Simple(11),
            ResourceId::Net => CapWire::Simple(12),
            ResourceId::NetScoped => CapWire::Simple(13),
            ResourceId::Conn => CapWire::Simple(14),
            ResourceId::Listener => CapWire::Simple(15),
            ResourceId::PublicRng => CapWire::Simple(16),
            ResourceId::KeyRng => CapWire::Simple(17),
            ResourceId::NonceCounter => CapWire::Simple(18),
            ResourceId::Ota => CapWire::Simple(19),
            ResourceId::Tls => CapWire::Simple(20),
            ResourceId::Sched => CapWire::Simple(21),
            ResourceId::Tx => CapWire::Simple(22),
            ResourceId::Rx => CapWire::Simple(23),
            ResourceId::Env => CapWire::Simple(24),
            ResourceId::Proc => CapWire::Simple(25),
            ResourceId::Child => CapWire::Simple(26),
            ResourceId::Args => CapWire::Simple(27),
            ResourceId::KeyStore => CapWire::Simple(28),
            ResourceId::Window => CapWire::Simple(29),
            ResourceId::Clipboard => CapWire::Simple(30),
            ResourceId::Trust => CapWire::Simple(31),
            ResourceId::Exit => CapWire::Simple(32),
            ResourceId::Key(alg) => CapWire::Parameterized {
                family: CAP_FAMILY_KEY,
                param: alg.wire_param(),
            },
            ResourceId::Pin(n) => CapWire::Parameterized {
                family: CAP_FAMILY_PIN,
                param: *n,
            },
            ResourceId::Pwm(n) => CapWire::Parameterized {
                family: CAP_FAMILY_PWM,
                param: *n,
            },
            ResourceId::I2c(n) => CapWire::Parameterized {
                family: CAP_FAMILY_I2C,
                param: *n,
            },
            ResourceId::Spi(n) => CapWire::Parameterized {
                family: CAP_FAMILY_SPI,
                param: *n,
            },
            ResourceId::Audio(n) => CapWire::Parameterized {
                family: CAP_FAMILY_AUDIO,
                param: *n,
            },
            ResourceId::Led(n) => CapWire::Parameterized {
                family: CAP_FAMILY_LED,
                param: *n,
            },
            ResourceId::Touch(n) => CapWire::Parameterized {
                family: CAP_FAMILY_TOUCH,
                param: *n,
            },
            ResourceId::Display(n) => CapWire::Parameterized {
                family: CAP_FAMILY_DISPLAY,
                param: *n,
            },
            ResourceId::Dir(n) => CapWire::Parameterized {
                family: CAP_FAMILY_DIR,
                param: *n,
            },
            ResourceId::TxOf(c) => CapWire::Parameterized {
                family: CAP_FAMILY_TX_OF,
                param: c.wire_code() as u16,
            },
            ResourceId::RxOf(c) => CapWire::Parameterized {
                family: CAP_FAMILY_RX_OF,
                param: c.wire_code() as u16,
            },
            ResourceId::TxT(ty) => CapWire::Typed {
                family: CAP_FAMILY_TX_T,
                ty: ty.clone(),
            },
            ResourceId::RxT(ty) => CapWire::Typed {
                family: CAP_FAMILY_RX_T,
                ty: ty.clone(),
            },
        }
    }

    /// Decodes a v0.13 typed channel end from a cap family plus its message `Type` payload.
    pub fn from_typed_wire(family: u8, ty: &Type) -> Option<Self> {
        match family {
            CAP_FAMILY_TX_T => Some(ResourceId::TxT(Box::new(ty.clone()))),
            CAP_FAMILY_RX_T => Some(ResourceId::RxT(Box::new(ty.clone()))),
            _ => None,
        }
    }

    pub const fn from_simple_wire(code: u8) -> Option<Self> {
        match code {
            0 => Some(ResourceId::Stdout),
            1 => Some(ResourceId::Kv),
            2 => Some(ResourceId::Secret),
            3 => Some(ResourceId::Clock),
            4 => Some(ResourceId::Http),
            5 => Some(ResourceId::Mono),
            6 => Some(ResourceId::Stdin),
            7 => Some(ResourceId::Stderr),
            8 => Some(ResourceId::Log),
            9 => Some(ResourceId::FsRoot),
            10 => Some(ResourceId::File),
            11 => Some(ResourceId::Dns),
            12 => Some(ResourceId::Net),
            13 => Some(ResourceId::NetScoped),
            14 => Some(ResourceId::Conn),
            15 => Some(ResourceId::Listener),
            16 => Some(ResourceId::PublicRng),
            17 => Some(ResourceId::KeyRng),
            18 => Some(ResourceId::NonceCounter),
            19 => Some(ResourceId::Ota),
            20 => Some(ResourceId::Tls),
            21 => Some(ResourceId::Sched),
            22 => Some(ResourceId::Tx),
            23 => Some(ResourceId::Rx),
            24 => Some(ResourceId::Env),
            25 => Some(ResourceId::Proc),
            26 => Some(ResourceId::Child),
            27 => Some(ResourceId::Args),
            28 => Some(ResourceId::KeyStore),
            29 => Some(ResourceId::Window),
            30 => Some(ResourceId::Clipboard),
            31 => Some(ResourceId::Trust),
            32 => Some(ResourceId::Exit),
            _ => None,
        }
    }

    pub const fn from_param_wire(family: u8, param: u16) -> Option<Self> {
        match family {
            CAP_FAMILY_KEY => match KeyAlg::from_wire_param(param) {
                Some(alg) => Some(ResourceId::Key(alg)),
                None => None,
            },
            CAP_FAMILY_PIN => Some(ResourceId::Pin(param)),
            CAP_FAMILY_PWM => Some(ResourceId::Pwm(param)),
            CAP_FAMILY_I2C => Some(ResourceId::I2c(param)),
            CAP_FAMILY_SPI => Some(ResourceId::Spi(param)),
            CAP_FAMILY_AUDIO => Some(ResourceId::Audio(param)),
            CAP_FAMILY_LED => Some(ResourceId::Led(param)),
            CAP_FAMILY_TOUCH => Some(ResourceId::Touch(param)),
            CAP_FAMILY_DISPLAY => Some(ResourceId::Display(param)),
            CAP_FAMILY_DIR => Some(ResourceId::Dir(param)),
            CAP_FAMILY_TX_OF => match Carry::from_wire_code(param) {
                Some(c) => Some(ResourceId::TxOf(c)),
                None => None,
            },
            CAP_FAMILY_RX_OF => match Carry::from_wire_code(param) {
                Some(c) => Some(ResourceId::RxOf(c)),
                None => None,
            },
            _ => None,
        }
    }

    /// The v0.11 `Carry` kind this cap corresponds to, when it can travel on a carrying or
    /// typed channel. Step 4 typed messages carry only these six kinds (`Conn`, `Listener`,
    /// `File`, `Child`, and `Bytes`-channel `Tx`/`Rx`); other cap kinds are `EINVAL` for now.
    pub const fn as_carry(&self) -> Option<Carry> {
        match self {
            ResourceId::Conn => Some(Carry::Conn),
            ResourceId::Listener => Some(Carry::Listener),
            ResourceId::File => Some(Carry::File),
            ResourceId::Child => Some(Carry::Child),
            ResourceId::Tx => Some(Carry::Tx),
            ResourceId::Rx => Some(Carry::Rx),
            _ => None,
        }
    }

    /// True for hardware-tier caps (`HW` effect family).
    pub const fn is_hw(&self) -> bool {
        matches!(
            self,
            ResourceId::Pin(_)
                | ResourceId::Pwm(_)
                | ResourceId::I2c(_)
                | ResourceId::Spi(_)
                | ResourceId::Audio(_)
                | ResourceId::Led(_)
                | ResourceId::Touch(_)
                | ResourceId::Display(_)
                | ResourceId::Dir(_)
                | ResourceId::Ota
        )
    }

    pub fn name(&self) -> std::borrow::Cow<'static, str> {
        match self {
            ResourceId::Pin(n) => return std::borrow::Cow::Owned(format!("pin:{n}")),
            ResourceId::Pwm(n) => return std::borrow::Cow::Owned(format!("pwm:{n}")),
            ResourceId::I2c(n) => return std::borrow::Cow::Owned(format!("i2c:{n}")),
            ResourceId::Spi(n) => return std::borrow::Cow::Owned(format!("spi:{n}")),
            ResourceId::Audio(n) => return std::borrow::Cow::Owned(format!("audio:{n}")),
            ResourceId::Led(n) => return std::borrow::Cow::Owned(format!("led:{n}")),
            ResourceId::Touch(n) => return std::borrow::Cow::Owned(format!("touch:{n}")),
            ResourceId::Display(n) => return std::borrow::Cow::Owned(format!("display:{n}")),
            ResourceId::Dir(n) => return std::borrow::Cow::Owned(format!("dir:{n}")),
            _ => {}
        }
        std::borrow::Cow::Borrowed(self.static_name())
    }

    const fn static_name(&self) -> &'static str {
        match self {
            ResourceId::Pin(_) => "pin",
            ResourceId::Pwm(_) => "pwm",
            ResourceId::I2c(_) => "i2c",
            ResourceId::Spi(_) => "spi",
            ResourceId::Audio(_) => "audio",
            ResourceId::Led(_) => "led",
            ResourceId::Touch(_) => "touch",
            ResourceId::Display(_) => "display",
            ResourceId::Dir(_) => "dir",
            ResourceId::Stdout => "stdout",
            ResourceId::Kv => "kv",
            ResourceId::Secret => "secret",
            ResourceId::Clock => "clock",
            ResourceId::Http => "http",
            ResourceId::Mono => "mono",
            ResourceId::Stdin => "stdin",
            ResourceId::Stderr => "stderr",
            ResourceId::Log => "log",
            ResourceId::FsRoot => "fs_root",
            ResourceId::File => "file",
            ResourceId::Dns => "dns",
            ResourceId::Net => "net",
            ResourceId::NetScoped => "net_scoped",
            ResourceId::Conn => "conn",
            ResourceId::Listener => "listener",
            ResourceId::PublicRng => "public_rng",
            ResourceId::KeyRng => "key_rng",
            ResourceId::NonceCounter => "nonce_counter",
            ResourceId::Ota => "ota",
            ResourceId::Tls => "tls",
            ResourceId::Sched => "sched",
            ResourceId::Tx => "tx",
            ResourceId::Rx => "rx",
            ResourceId::Env => "env",
            ResourceId::Proc => "proc",
            ResourceId::Child => "child",
            ResourceId::Args => "args",
            ResourceId::Exit => "exit",
            ResourceId::KeyStore => "keystore",
            ResourceId::Window => "window",
            ResourceId::Clipboard => "clipboard",
            ResourceId::Trust => "trust",
            ResourceId::Key(KeyAlg::MlDsa87) => "key:ml_dsa_87",
            ResourceId::Key(KeyAlg::Ed25519) => "key:ed25519",
            ResourceId::Key(KeyAlg::Aes256Gcm) => "key:aes_256_gcm",
            ResourceId::Key(KeyAlg::HmacSha256) => "key:hmac_sha256",
            ResourceId::Key(KeyAlg::HmacSha384) => "key:hmac_sha384",
            ResourceId::Key(KeyAlg::HmacSha512) => "key:hmac_sha512",
            ResourceId::Key(KeyAlg::MlKem1024) => "key:ml_kem_1024",
            ResourceId::Key(KeyAlg::KdfSecret) => "key:kdf_secret",
            ResourceId::Key(KeyAlg::EcdsaP384) => "key:ecdsa_p384",
            ResourceId::TxOf(Carry::Conn) => "tx:conn",
            ResourceId::TxOf(Carry::Listener) => "tx:listener",
            ResourceId::TxOf(Carry::File) => "tx:file",
            ResourceId::TxOf(Carry::Child) => "tx:child",
            ResourceId::TxOf(Carry::Tx) => "tx:tx",
            ResourceId::TxOf(Carry::Rx) => "tx:rx",
            ResourceId::RxOf(Carry::Conn) => "rx:conn",
            ResourceId::RxOf(Carry::Listener) => "rx:listener",
            ResourceId::RxOf(Carry::File) => "rx:file",
            ResourceId::RxOf(Carry::Child) => "rx:child",
            ResourceId::RxOf(Carry::Tx) => "rx:tx",
            ResourceId::RxOf(Carry::Rx) => "rx:rx",
            ResourceId::TxT(_) => "tx_t",
            ResourceId::RxT(_) => "rx_t",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "stdout" => Some(ResourceId::Stdout),
            "kv" => Some(ResourceId::Kv),
            "secret" => Some(ResourceId::Secret),
            "clock" => Some(ResourceId::Clock),
            "http" => Some(ResourceId::Http),
            "mono" => Some(ResourceId::Mono),
            "stdin" => Some(ResourceId::Stdin),
            "stderr" => Some(ResourceId::Stderr),
            "log" => Some(ResourceId::Log),
            "fs_root" | "fsroot" => Some(ResourceId::FsRoot),
            "file" => Some(ResourceId::File),
            "dns" => Some(ResourceId::Dns),
            "net" => Some(ResourceId::Net),
            "net_scoped" | "netscoped" => Some(ResourceId::NetScoped),
            "conn" => Some(ResourceId::Conn),
            "listener" => Some(ResourceId::Listener),
            "public_rng" | "publicrng" => Some(ResourceId::PublicRng),
            "key_rng" | "keyrng" => Some(ResourceId::KeyRng),
            "nonce_counter" | "noncecounter" => Some(ResourceId::NonceCounter),
            "ota" => Some(ResourceId::Ota),
            "tls" => Some(ResourceId::Tls),
            "sched" => Some(ResourceId::Sched),
            "tx" => Some(ResourceId::Tx),
            "rx" => Some(ResourceId::Rx),
            "env" => Some(ResourceId::Env),
            "proc" => Some(ResourceId::Proc),
            "child" => Some(ResourceId::Child),
            "args" => Some(ResourceId::Args),
            "exit" => Some(ResourceId::Exit),
            "keystore" | "key_store" => Some(ResourceId::KeyStore),
            "window" => Some(ResourceId::Window),
            "clipboard" => Some(ResourceId::Clipboard),
            "trust" => Some(ResourceId::Trust),
            "key:ml_dsa_87" | "key:ml-dsa-87" | "key:mldsa87" => {
                Some(ResourceId::Key(KeyAlg::MlDsa87))
            }
            "key:ed25519" => Some(ResourceId::Key(KeyAlg::Ed25519)),
            "key:aes_256_gcm" | "key:aes-256-gcm" | "key:aes256gcm" => {
                Some(ResourceId::Key(KeyAlg::Aes256Gcm))
            }
            "key:hmac_sha256" | "key:hmac-sha256" | "key:hmacsha256" => {
                Some(ResourceId::Key(KeyAlg::HmacSha256))
            }
            "key:hmac_sha384" | "key:hmac-sha384" | "key:hmacsha384" => {
                Some(ResourceId::Key(KeyAlg::HmacSha384))
            }
            "key:hmac_sha512" | "key:hmac-sha512" | "key:hmacsha512" => {
                Some(ResourceId::Key(KeyAlg::HmacSha512))
            }
            "key:ml_kem_1024" | "key:ml-kem-1024" | "key:mlkem1024" => {
                Some(ResourceId::Key(KeyAlg::MlKem1024))
            }
            "key:kdf_secret" | "key:kdf-secret" | "key:kdfsecret" => {
                Some(ResourceId::Key(KeyAlg::KdfSecret))
            }
            "key:ecdsa_p384" | "key:ecdsa-p384" | "key:ecdsap384" => {
                Some(ResourceId::Key(KeyAlg::EcdsaP384))
            }
            other => {
                let (fam, n) = other.split_once(':')?;
                match fam {
                    "tx" => return Carry::from_name(n).map(ResourceId::TxOf),
                    "rx" => return Carry::from_name(n).map(ResourceId::RxOf),
                    _ => {}
                }
                let n = n.parse::<u16>().ok()?;
                match fam {
                    "pin" => Some(ResourceId::Pin(n)),
                    "pwm" => Some(ResourceId::Pwm(n)),
                    "i2c" => Some(ResourceId::I2c(n)),
                    "spi" => Some(ResourceId::Spi(n)),
                    "audio" => Some(ResourceId::Audio(n)),
                    "led" => Some(ResourceId::Led(n)),
                    "touch" => Some(ResourceId::Touch(n)),
                    "display" => Some(ResourceId::Display(n)),
                    "dir" => Some(ResourceId::Dir(n)),
                    _ => None,
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Type {
    I64,
    Bool,
    Str,
    Cap(ResourceId),
    Bytes,
    Sum(Vec<Vec<Type>>),
    /// A linear, mutable byte buffer (v0.8a): data, not authority.
    Buf,
}

impl Type {
    pub fn is_linear(&self) -> bool {
        match self {
            Type::Cap(_) | Type::Buf => true,
            Type::Sum(variants) => variants
                .iter()
                .any(|fields| fields.iter().any(Type::is_linear)),
            Type::I64 | Type::Bool | Type::Str | Type::Bytes => false,
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct EffectMask(pub u64);

impl EffectMask {
    pub const PURE: Self = Self(0);
    pub const IO: Self = Self(1 << 0);
    pub const KV: Self = Self(1 << 1);
    pub const SECRET: Self = Self(1 << 2);
    pub const CLOCK: Self = Self(1 << 3);
    pub const HTTP: Self = Self(1 << 4);
    pub const FS: Self = Self(1 << 5);
    pub const NET: Self = Self(1 << 6);
    pub const CRYPTO: Self = Self(1 << 7);
    /// Bounded peripherals (GPIO, PWM, I2C, ...): can affect the physical world, not the model.
    pub const HW: Self = Self(1 << 8);
    /// Raw hardware (MMIO, port I/O, DMA): can break the capability model. Reserved; no
    /// contract emits it yet, and policies should deny it by default.
    pub const RAW: Self = Self(1 << 9);
    /// Channels and tasks (v0.9b): `Cap<Sched>`, `Cap<Tx>`, `Cap<Rx>` and `spawn`.
    pub const SCHED: Self = Self(1 << 10);
    /// Processes (v0.10): `Cap<Proc>` and `Cap<Child>`; start allowlisted programs.
    pub const PROC: Self = Self(1 << 11);
    /// Environment (v0.10): `Cap<Env>`; read allowlisted environment variables.
    pub const ENV: Self = Self(1 << 12);
    /// Window UI (v0.21a): `Cap<Window>`; draw to and read events from the host's one window.
    pub const UI: Self = Self(1 << 13);
    /// Clipboard (v0.21c): `Cap<Clipboard>`; read and replace host clipboard text.
    pub const CLIPBOARD: Self = Self(1 << 14);
    /// Trust keyring (v0.22): `Cap<Trust>`; read the user's trusted public keys.
    pub const TRUST: Self = Self(1 << 15);
    pub const ALL_KNOWN_BITS: u64 = Self::IO.0
        | Self::KV.0
        | Self::SECRET.0
        | Self::CLOCK.0
        | Self::HTTP.0
        | Self::FS.0
        | Self::NET.0
        | Self::CRYPTO.0
        | Self::HW.0
        | Self::RAW.0
        | Self::SCHED.0
        | Self::PROC.0
        | Self::ENV.0
        | Self::UI.0
        | Self::CLIPBOARD.0
        | Self::TRUST.0;

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, other: Self) -> bool {
        (other.0 & !self.0) == 0
    }

    pub const fn is_pure(self) -> bool {
        self.0 == 0
    }

    pub const fn bits(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Lit {
    I64(i64),
    Bool(bool),
    Str(String),
    Bytes(Vec<u8>),
}

impl Lit {
    pub fn ty(&self) -> Type {
        match self {
            Lit::I64(_) => Type::I64,
            Lit::Bool(_) => Type::Bool,
            Lit::Str(_) => Type::Str,
            Lit::Bytes(_) => Type::Bytes,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PrimOp {
    Add,
    Sub,
    Mul,
    BitAnd,
    Eq,
    Lt,
    StrEq,
    StrConcat,
    I64ToStr,
    Not,
    And,
    Or,
    BytesLen,
    BytesEq,
    BytesConcat,
    BytesAt,
    BytesSlice,
    BytesOfU8,
    StrAsBytes,
    StrFromBytes,
    BitOr,
    BitXor,
    BitNot,
    Shl,
    ShrU,
    ShrS,
    BufNew,
    BufOfBytes,
    BufLen,
    BufGet,
    BufSet,
    BufWrite,
    BufRead,
    BufFreeze,
    DivS,
    RemS,
    DivU,
    RemU,
    LtU,
    Rotl,
    Rotr,
    Clz,
    Ctz,
    Popcnt,
    BytesFind,
    BytesFindAny,
    BytesU16Le,
    BytesU32Le,
    BytesU64Le,
    BytesOfU16Le,
    BytesOfU32Le,
    BytesOfU64Le,
    BufSetU16Le,
    BufSetU32Le,
    BufSetU64Le,
}

/// Largest `Buf` `buf_new` makes (the `no_std` VM addresses its arena with `u16`).
pub const BUF_MAX_LEN: i64 = 65535;

impl PrimOp {
    pub fn input_types(&self) -> &'static [Type] {
        match self {
            PrimOp::Add
            | PrimOp::Sub
            | PrimOp::Mul
            | PrimOp::BitAnd
            | PrimOp::Eq
            | PrimOp::Lt
            | PrimOp::BitOr
            | PrimOp::BitXor
            | PrimOp::Shl
            | PrimOp::ShrU
            | PrimOp::ShrS
            | PrimOp::DivS
            | PrimOp::RemS
            | PrimOp::DivU
            | PrimOp::RemU
            | PrimOp::LtU
            | PrimOp::Rotl
            | PrimOp::Rotr => &[Type::I64, Type::I64],
            PrimOp::StrEq | PrimOp::StrConcat => &[Type::Str, Type::Str],
            PrimOp::I64ToStr
            | PrimOp::BytesOfU8
            | PrimOp::BytesOfU16Le
            | PrimOp::BytesOfU32Le
            | PrimOp::BytesOfU64Le
            | PrimOp::BitNot
            | PrimOp::Clz
            | PrimOp::Ctz
            | PrimOp::Popcnt => &[Type::I64],
            PrimOp::Not => &[Type::Bool],
            PrimOp::And | PrimOp::Or => &[Type::Bool, Type::Bool],
            PrimOp::BytesLen | PrimOp::StrFromBytes => &[Type::Bytes],
            PrimOp::BytesEq | PrimOp::BytesConcat => &[Type::Bytes, Type::Bytes],
            PrimOp::BytesAt | PrimOp::BytesU16Le | PrimOp::BytesU32Le | PrimOp::BytesU64Le => {
                &[Type::Bytes, Type::I64]
            }
            PrimOp::BytesSlice => &[Type::Bytes, Type::I64, Type::I64],
            PrimOp::BytesFind | PrimOp::BytesFindAny => &[Type::Bytes, Type::I64, Type::Bytes],
            PrimOp::StrAsBytes => &[Type::Str],
            PrimOp::BufNew => &[Type::I64, Type::I64],
            PrimOp::BufOfBytes => &[Type::Bytes],
            PrimOp::BufLen | PrimOp::BufFreeze => &[Type::Buf],
            PrimOp::BufGet => &[Type::Buf, Type::I64],
            PrimOp::BufSet | PrimOp::BufSetU16Le | PrimOp::BufSetU32Le | PrimOp::BufSetU64Le => {
                &[Type::Buf, Type::I64, Type::I64]
            }
            PrimOp::BufWrite => &[Type::Buf, Type::I64, Type::Bytes],
            PrimOp::BufRead => &[Type::Buf, Type::I64, Type::I64],
        }
    }

    pub fn output_types(&self) -> &'static [Type] {
        match self {
            PrimOp::Add
            | PrimOp::Sub
            | PrimOp::Mul
            | PrimOp::BitAnd
            | PrimOp::BytesLen
            | PrimOp::BitOr
            | PrimOp::BitXor
            | PrimOp::BitNot
            | PrimOp::Shl
            | PrimOp::ShrU
            | PrimOp::ShrS
            | PrimOp::Rotl
            | PrimOp::Rotr
            | PrimOp::Clz
            | PrimOp::Ctz
            | PrimOp::Popcnt => &[Type::I64],
            PrimOp::Eq
            | PrimOp::Lt
            | PrimOp::LtU
            | PrimOp::StrEq
            | PrimOp::Not
            | PrimOp::And
            | PrimOp::Or
            | PrimOp::BytesEq => &[Type::Bool],
            PrimOp::StrConcat | PrimOp::I64ToStr => &[Type::Str],
            PrimOp::BytesConcat
            | PrimOp::BytesOfU8
            | PrimOp::BytesOfU16Le
            | PrimOp::BytesOfU32Le
            | PrimOp::BytesOfU64Le
            | PrimOp::StrAsBytes => &[Type::Bytes],
            PrimOp::BytesAt
            | PrimOp::BytesFind
            | PrimOp::BytesFindAny
            | PrimOp::BytesU16Le
            | PrimOp::BytesU32Le
            | PrimOp::BytesU64Le => &[Type::Bool, Type::I64],
            PrimOp::DivS | PrimOp::RemS | PrimOp::DivU | PrimOp::RemU => &[Type::Bool, Type::I64],
            PrimOp::BytesSlice => &[Type::Bool, Type::Bytes],
            PrimOp::StrFromBytes => &[Type::Bool, Type::Str],
            PrimOp::BufNew => &[Type::Bool, Type::Buf],
            PrimOp::BufOfBytes => &[Type::Buf],
            PrimOp::BufLen => &[Type::Buf, Type::I64],
            PrimOp::BufGet => &[Type::Buf, Type::Bool, Type::I64],
            PrimOp::BufSet
            | PrimOp::BufSetU16Le
            | PrimOp::BufSetU32Le
            | PrimOp::BufSetU64Le
            | PrimOp::BufWrite => &[Type::Buf, Type::Bool],
            PrimOp::BufRead => &[Type::Buf, Type::Bool, Type::Bytes],
            PrimOp::BufFreeze => &[Type::Bytes],
        }
    }

    pub fn is_pure(&self) -> bool {
        true
    }

    pub const fn name(&self) -> &'static str {
        match self {
            PrimOp::Add => "add",
            PrimOp::Sub => "sub",
            PrimOp::Mul => "mul",
            PrimOp::BitAnd => "bitand",
            PrimOp::Eq => "eq",
            PrimOp::Lt => "lt",
            PrimOp::StrEq => "str_eq",
            PrimOp::StrConcat => "str_concat",
            PrimOp::I64ToStr => "i64_to_str",
            PrimOp::Not => "not",
            PrimOp::And => "and",
            PrimOp::Or => "or",
            PrimOp::BytesLen => "bytes_len",
            PrimOp::BytesEq => "bytes_eq",
            PrimOp::BytesConcat => "bytes_concat",
            PrimOp::BytesAt => "bytes_at",
            PrimOp::BytesSlice => "bytes_slice",
            PrimOp::BytesOfU8 => "bytes_of_u8",
            PrimOp::StrAsBytes => "str_as_bytes",
            PrimOp::StrFromBytes => "str_from_bytes",
            PrimOp::BitOr => "bitor",
            PrimOp::BitXor => "bitxor",
            PrimOp::BitNot => "bitnot",
            PrimOp::Shl => "shl",
            PrimOp::ShrU => "shr_u",
            PrimOp::ShrS => "shr_s",
            PrimOp::BufNew => "buf_new",
            PrimOp::BufOfBytes => "buf_of_bytes",
            PrimOp::BufLen => "buf_len",
            PrimOp::BufGet => "buf_get",
            PrimOp::BufSet => "buf_set",
            PrimOp::BufWrite => "buf_write",
            PrimOp::BufRead => "buf_read",
            PrimOp::BufFreeze => "buf_freeze",
            PrimOp::DivS => "div_s",
            PrimOp::RemS => "rem_s",
            PrimOp::DivU => "div_u",
            PrimOp::RemU => "rem_u",
            PrimOp::LtU => "lt_u",
            PrimOp::Rotl => "rotl",
            PrimOp::Rotr => "rotr",
            PrimOp::Clz => "clz",
            PrimOp::Ctz => "ctz",
            PrimOp::Popcnt => "popcnt",
            PrimOp::BytesFind => "bytes_find",
            PrimOp::BytesFindAny => "bytes_find_any",
            PrimOp::BytesU16Le => "bytes_u16_le",
            PrimOp::BytesU32Le => "bytes_u32_le",
            PrimOp::BytesU64Le => "bytes_u64_le",
            PrimOp::BytesOfU16Le => "bytes_of_u16_le",
            PrimOp::BytesOfU32Le => "bytes_of_u32_le",
            PrimOp::BytesOfU64Le => "bytes_of_u64_le",
            PrimOp::BufSetU16Le => "buf_set_u16_le",
            PrimOp::BufSetU32Le => "buf_set_u32_le",
            PrimOp::BufSetU64Le => "buf_set_u64_le",
        }
    }

    pub const fn wire_code(&self) -> u8 {
        match self {
            PrimOp::Add => 0,
            PrimOp::Sub => 1,
            PrimOp::Mul => 2,
            PrimOp::BitAnd => 3,
            PrimOp::Eq => 4,
            PrimOp::Lt => 5,
            PrimOp::StrEq => 6,
            PrimOp::StrConcat => 7,
            PrimOp::I64ToStr => 8,
            PrimOp::Not => 9,
            PrimOp::And => 10,
            PrimOp::Or => 11,
            PrimOp::BytesLen => 12,
            PrimOp::BytesEq => 13,
            PrimOp::BytesConcat => 14,
            PrimOp::BytesAt => 15,
            PrimOp::BytesSlice => 16,
            PrimOp::BytesOfU8 => 17,
            PrimOp::StrAsBytes => 18,
            PrimOp::StrFromBytes => 19,
            PrimOp::BitOr => 20,
            PrimOp::BitXor => 21,
            PrimOp::BitNot => 22,
            PrimOp::Shl => 23,
            PrimOp::ShrU => 24,
            PrimOp::ShrS => 25,
            PrimOp::BufNew => 26,
            PrimOp::BufOfBytes => 27,
            PrimOp::BufLen => 28,
            PrimOp::BufGet => 29,
            PrimOp::BufSet => 30,
            PrimOp::BufWrite => 31,
            PrimOp::BufRead => 32,
            PrimOp::BufFreeze => 33,
            PrimOp::DivS => 34,
            PrimOp::RemS => 35,
            PrimOp::DivU => 36,
            PrimOp::RemU => 37,
            PrimOp::LtU => 38,
            PrimOp::Rotl => 39,
            PrimOp::Rotr => 40,
            PrimOp::Clz => 41,
            PrimOp::Ctz => 42,
            PrimOp::Popcnt => 43,
            PrimOp::BytesFind => 44,
            PrimOp::BytesFindAny => 45,
            PrimOp::BytesU16Le => 46,
            PrimOp::BytesU32Le => 47,
            PrimOp::BytesU64Le => 48,
            PrimOp::BytesOfU16Le => 49,
            PrimOp::BytesOfU32Le => 50,
            PrimOp::BytesOfU64Le => 51,
            PrimOp::BufSetU16Le => 52,
            PrimOp::BufSetU32Le => 53,
            PrimOp::BufSetU64Le => 54,
        }
    }

    pub const fn from_wire_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(PrimOp::Add),
            1 => Some(PrimOp::Sub),
            2 => Some(PrimOp::Mul),
            3 => Some(PrimOp::BitAnd),
            4 => Some(PrimOp::Eq),
            5 => Some(PrimOp::Lt),
            6 => Some(PrimOp::StrEq),
            7 => Some(PrimOp::StrConcat),
            8 => Some(PrimOp::I64ToStr),
            9 => Some(PrimOp::Not),
            10 => Some(PrimOp::And),
            11 => Some(PrimOp::Or),
            12 => Some(PrimOp::BytesLen),
            13 => Some(PrimOp::BytesEq),
            14 => Some(PrimOp::BytesConcat),
            15 => Some(PrimOp::BytesAt),
            16 => Some(PrimOp::BytesSlice),
            17 => Some(PrimOp::BytesOfU8),
            18 => Some(PrimOp::StrAsBytes),
            19 => Some(PrimOp::StrFromBytes),
            20 => Some(PrimOp::BitOr),
            21 => Some(PrimOp::BitXor),
            22 => Some(PrimOp::BitNot),
            23 => Some(PrimOp::Shl),
            24 => Some(PrimOp::ShrU),
            25 => Some(PrimOp::ShrS),
            26 => Some(PrimOp::BufNew),
            27 => Some(PrimOp::BufOfBytes),
            28 => Some(PrimOp::BufLen),
            29 => Some(PrimOp::BufGet),
            30 => Some(PrimOp::BufSet),
            31 => Some(PrimOp::BufWrite),
            32 => Some(PrimOp::BufRead),
            33 => Some(PrimOp::BufFreeze),
            34 => Some(PrimOp::DivS),
            35 => Some(PrimOp::RemS),
            36 => Some(PrimOp::DivU),
            37 => Some(PrimOp::RemU),
            38 => Some(PrimOp::LtU),
            39 => Some(PrimOp::Rotl),
            40 => Some(PrimOp::Rotr),
            41 => Some(PrimOp::Clz),
            42 => Some(PrimOp::Ctz),
            43 => Some(PrimOp::Popcnt),
            44 => Some(PrimOp::BytesFind),
            45 => Some(PrimOp::BytesFindAny),
            46 => Some(PrimOp::BytesU16Le),
            47 => Some(PrimOp::BytesU32Le),
            48 => Some(PrimOp::BytesU64Le),
            49 => Some(PrimOp::BytesOfU16Le),
            50 => Some(PrimOp::BytesOfU32Le),
            51 => Some(PrimOp::BytesOfU64Le),
            52 => Some(PrimOp::BufSetU16Le),
            53 => Some(PrimOp::BufSetU32Le),
            54 => Some(PrimOp::BufSetU64Le),
            _ => None,
        }
    }

    /// Wire-code order. `from_wire_code` is the same list; the skill inventory walks this.
    pub const ALL: &'static [PrimOp] = &[
        PrimOp::Add,
        PrimOp::Sub,
        PrimOp::Mul,
        PrimOp::BitAnd,
        PrimOp::Eq,
        PrimOp::Lt,
        PrimOp::StrEq,
        PrimOp::StrConcat,
        PrimOp::I64ToStr,
        PrimOp::Not,
        PrimOp::And,
        PrimOp::Or,
        PrimOp::BytesLen,
        PrimOp::BytesEq,
        PrimOp::BytesConcat,
        PrimOp::BytesAt,
        PrimOp::BytesSlice,
        PrimOp::BytesOfU8,
        PrimOp::StrAsBytes,
        PrimOp::StrFromBytes,
        PrimOp::BitOr,
        PrimOp::BitXor,
        PrimOp::BitNot,
        PrimOp::Shl,
        PrimOp::ShrU,
        PrimOp::ShrS,
        PrimOp::BufNew,
        PrimOp::BufOfBytes,
        PrimOp::BufLen,
        PrimOp::BufGet,
        PrimOp::BufSet,
        PrimOp::BufWrite,
        PrimOp::BufRead,
        PrimOp::BufFreeze,
        PrimOp::DivS,
        PrimOp::RemS,
        PrimOp::DivU,
        PrimOp::RemU,
        PrimOp::LtU,
        PrimOp::Rotl,
        PrimOp::Rotr,
        PrimOp::Clz,
        PrimOp::Ctz,
        PrimOp::Popcnt,
        PrimOp::BytesFind,
        PrimOp::BytesFindAny,
        PrimOp::BytesU16Le,
        PrimOp::BytesU32Le,
        PrimOp::BytesU64Le,
        PrimOp::BytesOfU16Le,
        PrimOp::BytesOfU32Le,
        PrimOp::BytesOfU64Le,
        PrimOp::BufSetU16Le,
        PrimOp::BufSetU32Le,
        PrimOp::BufSetU64Le,
    ];
}

pub const FS_O_READ: i64 = 1;
pub const FS_O_WRITE: i64 = 2;
pub const FS_O_CREATE: i64 = 4;
pub const FS_O_TRUNC: i64 = 8;
pub const FS_O_APPEND: i64 = 16;
/// v0.30: with [`FS_O_CREATE`] and [`FS_O_WRITE`], fail with `EEXIST` (17) if the path exists.
pub const FS_O_EXCL: i64 = 32;

/// `fs_lock` modes. [`FS_LOCK_NONBLOCK`] may be added to the shared and exclusive ones.
pub const FS_LOCK_UNLOCK: i64 = 0;
pub const FS_LOCK_SHARED: i64 = 1;
pub const FS_LOCK_EX: i64 = 2;
pub const FS_LOCK_NONBLOCK: i64 = 4;

/// Whether `fs_lock` accepts `mode`: `0`, `1`, `2`, `5` or `6`. Unlocking never waits, so it
/// takes no [`FS_LOCK_NONBLOCK`].
pub const fn fs_lock_mode_ok(mode: i64) -> bool {
    matches!(mode, 0 | 1 | 2 | 5 | 6)
}

/// `conn_shutdown` directions.
pub const CONN_SHUT_RD: i64 = 0;
pub const CONN_SHUT_WR: i64 = 1;
pub const CONN_SHUT_RDWR: i64 = 2;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CapLaw {
    Preserve,
    MintDerived {
        parent: ResourceId,
        child: Type,
    },
    /// Like `MintDerived`, but the success arm carries two children, in order (v0.9b
    /// `chan_new`: `Sched -> (Tx, Rx)`).
    MintDerived2 {
        parent: ResourceId,
        children: [ResourceId; 2],
    },
    Destroy {
        target: ResourceId,
    },
    /// v0.15 total destructor: input exactly `[Cap<target>]`, outputs exactly `[Bool ok, I64
    /// err]` with no cap. The cap is gone on every path: the host releases the resource first
    /// and then reports what went wrong, so a failed close never hands the cap back.
    DestroyTotal {
        target: ResourceId,
    },
    /// v0.11: `(Cap<K>, copies..., Cap<G>) -> (Cap<K>, Sum[(), (Cap<G>, I64 err)])`. The first
    /// cap is kept; the last is given away. On success it is gone and the arm is empty; on
    /// failure the arm hands it back with the errno, so a failed hand-off never loses authority.
    Hand {
        keep: ResourceId,
        give: Type,
    },
}

/// v0.11: the six channel operations each carry kind gets (`chan_new_F` ... `rx_close_F`), in
/// wire order within a kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ChanCarryOp {
    New,
    TxDup,
    Send,
    Recv,
    TxClose,
    RxClose,
}

impl ChanCarryOp {
    pub const ALL: [ChanCarryOp; 6] = [
        ChanCarryOp::New,
        ChanCarryOp::TxDup,
        ChanCarryOp::Send,
        ChanCarryOp::Recv,
        ChanCarryOp::TxClose,
        ChanCarryOp::RxClose,
    ];

    pub const fn index(self) -> usize {
        match self {
            ChanCarryOp::New => 0,
            ChanCarryOp::TxDup => 1,
            ChanCarryOp::Send => 2,
            ChanCarryOp::Recv => 3,
            ChanCarryOp::TxClose => 4,
            ChanCarryOp::RxClose => 5,
        }
    }
}

/// v0.13: the seven typed-channel operations, parametric in the message type `T`, plus the four
/// v0.14 phase-3 event sources (`chan_send_after_t`, `gpio_watch_t`, `touch_watch_t`,
/// `stdin_watch_t`). They are a closed set, but because `T` is open-ended they live in
/// [`NodeKind::ChanTyped`] rather than in the closed [`BedrockId`]. The success/failure shape
/// of the v0.13 ops is chosen by `T.is_linear()`: copy messages use `Bool ok, I64 err`, linear
/// messages use a two-arm `Sum` that mints/hands the message.
///
/// The v0.14 ops carry static data: `arm` is the variant of `T` the source sends, and `pin` /
/// `panel` is the instance of the capability it watches. They are part of the op (and so of the
/// hash) because the checker needs them to match the arm's payload against the source and the
/// cap type against the instance; a runtime arm would defeat that check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ChanTypedOp {
    ChanNewT,
    TxDupT,
    RxDupT,
    ChanSendT,
    ChanRecvT,
    TxCloseT,
    RxCloseT,
    /// `(Cap<Mono>, I64 ms, Cap<Tx<T>>)`: after `ms`, send the empty arm `arm`, then close.
    ChanSendAfterT {
        arm: u16,
    },
    /// `(Cap<Pin(pin)>, I64 edge, Cap<Tx<T>>)`: one `(Bool level, I64 mono_ns)` per edge.
    GpioWatchT {
        arm: u16,
        pin: u16,
    },
    /// `(Cap<Touch(panel)>, Cap<Tx<T>>)`: one `(I64 count, I64 x, I64 y)` per touch event.
    TouchWatchT {
        arm: u16,
        panel: u16,
    },
    /// `(Cap<Stdin>, Cap<Tx<T>>)`: one `(Bytes)` per chunk of input.
    StdinWatchT {
        arm: u16,
    },
    /// v0.15 total `tx_close_t/2`: `(Cap<Tx<T>>) -> (Bool ok, I64 err)`, wire op 11.
    TxCloseTotalT,
    /// v0.15 total `rx_close_t/2`: `(Cap<Rx<T>>) -> (Bool ok, I64 err)`, wire op 12.
    RxCloseTotalT,
    /// v0.27 `chan_try_recv_t`: the shape of [`ChanTypedOp::ChanRecvT`], but it never waits:
    /// an empty queue with a live sender is `EAGAIN`. Wire op 13.
    ChanTryRecvT,
    /// v0.34 `chan_send_wait_t`: the shape of [`ChanTypedOp::ChanSendT`], but a full queue
    /// parks the sender until space opens, the last receiver closes, or deadlock is declared.
    /// Wire op 14.
    ChanSendWaitT,
}

impl ChanTypedOp {
    /// The seven v0.13 ops (no static data). The v0.14 event sources are listed by
    /// [`ChanTypedOp::ALL_KINDS`]; their wire decode goes through [`ChanTypedOp::from_index`].
    pub const ALL: [ChanTypedOp; 7] = [
        ChanTypedOp::ChanNewT,
        ChanTypedOp::TxDupT,
        ChanTypedOp::RxDupT,
        ChanTypedOp::ChanSendT,
        ChanTypedOp::ChanRecvT,
        ChanTypedOp::TxCloseT,
        ChanTypedOp::RxCloseT,
    ];

    /// One representative (arm 0, instance 0) of every op, for inventories and docs.
    pub const ALL_KINDS: [ChanTypedOp; 15] = [
        ChanTypedOp::ChanNewT,
        ChanTypedOp::TxDupT,
        ChanTypedOp::RxDupT,
        ChanTypedOp::ChanSendT,
        ChanTypedOp::ChanRecvT,
        ChanTypedOp::TxCloseT,
        ChanTypedOp::RxCloseT,
        ChanTypedOp::ChanSendAfterT { arm: 0 },
        ChanTypedOp::GpioWatchT { arm: 0, pin: 0 },
        ChanTypedOp::TouchWatchT { arm: 0, panel: 0 },
        ChanTypedOp::StdinWatchT { arm: 0 },
        ChanTypedOp::TxCloseTotalT,
        ChanTypedOp::RxCloseTotalT,
        ChanTypedOp::ChanTryRecvT,
        ChanTypedOp::ChanSendWaitT,
    ];

    /// The wire op code (0-6 are v0.13, 7-10 are v0.14 and are followed by their static data).
    pub const fn index(self) -> usize {
        match self {
            ChanTypedOp::ChanNewT => 0,
            ChanTypedOp::TxDupT => 1,
            ChanTypedOp::RxDupT => 2,
            ChanTypedOp::ChanSendT => 3,
            ChanTypedOp::ChanRecvT => 4,
            ChanTypedOp::TxCloseT => 5,
            ChanTypedOp::RxCloseT => 6,
            ChanTypedOp::ChanSendAfterT { .. } => 7,
            ChanTypedOp::GpioWatchT { .. } => 8,
            ChanTypedOp::TouchWatchT { .. } => 9,
            ChanTypedOp::StdinWatchT { .. } => 10,
            ChanTypedOp::TxCloseTotalT => 11,
            ChanTypedOp::RxCloseTotalT => 12,
            ChanTypedOp::ChanTryRecvT => 13,
            ChanTypedOp::ChanSendWaitT => 14,
        }
    }

    /// Inverse of [`ChanTypedOp::index`] given the decoded static data (`arm`, then the
    /// instance for the ops that have one; unused values are ignored).
    pub fn from_index(index: usize, arm: u16, instance: u16) -> Option<Self> {
        match index {
            7 => Some(ChanTypedOp::ChanSendAfterT { arm }),
            8 => Some(ChanTypedOp::GpioWatchT { arm, pin: instance }),
            9 => Some(ChanTypedOp::TouchWatchT {
                arm,
                panel: instance,
            }),
            10 => Some(ChanTypedOp::StdinWatchT { arm }),
            11 => Some(ChanTypedOp::TxCloseTotalT),
            12 => Some(ChanTypedOp::RxCloseTotalT),
            13 => Some(ChanTypedOp::ChanTryRecvT),
            14 => Some(ChanTypedOp::ChanSendWaitT),
            i => ChanTypedOp::ALL.get(i).copied(),
        }
    }

    /// How many `u16`s of static data follow the op code on the wire: 0 (v0.13 ops), 1 (`arm`),
    /// or 2 (`arm`, then the pin or panel).
    pub const fn static_words(self) -> usize {
        match self {
            ChanTypedOp::ChanSendAfterT { .. } | ChanTypedOp::StdinWatchT { .. } => 1,
            ChanTypedOp::GpioWatchT { .. } | ChanTypedOp::TouchWatchT { .. } => 2,
            _ => 0,
        }
    }

    /// Like [`ChanTypedOp::static_words`] but from the wire op code alone.
    pub const fn static_words_for_index(index: usize) -> usize {
        match index {
            7 | 10 => 1,
            8 | 9 => 2,
            _ => 0,
        }
    }

    /// The arm of `T` an event source sends (`None` for the v0.13 ops).
    pub const fn arm(self) -> Option<u16> {
        match self {
            ChanTypedOp::ChanSendAfterT { arm }
            | ChanTypedOp::GpioWatchT { arm, .. }
            | ChanTypedOp::TouchWatchT { arm, .. }
            | ChanTypedOp::StdinWatchT { arm } => Some(arm),
            _ => None,
        }
    }

    /// The pin or panel a watcher is bound to (`None` for every other op).
    pub const fn instance(self) -> Option<u16> {
        match self {
            ChanTypedOp::GpioWatchT { pin, .. } => Some(pin),
            ChanTypedOp::TouchWatchT { panel, .. } => Some(panel),
            _ => None,
        }
    }

    /// Effects of the op: the v0.13 ops are `SCHED`; the event sources add the effect of what
    /// they listen to (BEDROCK_CONTRACTS.md, v0.14 phase 3).
    pub const fn effect(self) -> EffectMask {
        match self {
            ChanTypedOp::ChanSendAfterT { .. } => {
                EffectMask(EffectMask::SCHED.0 | EffectMask::CLOCK.0)
            }
            ChanTypedOp::GpioWatchT { .. } | ChanTypedOp::TouchWatchT { .. } => {
                EffectMask(EffectMask::SCHED.0 | EffectMask::HW.0)
            }
            ChanTypedOp::StdinWatchT { .. } => EffectMask(EffectMask::SCHED.0 | EffectMask::IO.0),
            _ => EffectMask::SCHED,
        }
    }

    /// Surface name (v0.13 `chan_new_t` ... `rx_close_t`; v0.14 `chan_send_after_t` ...).
    pub const fn name(self) -> &'static str {
        match self {
            ChanTypedOp::ChanNewT => "chan_new_t",
            ChanTypedOp::TxDupT => "tx_dup_t",
            ChanTypedOp::RxDupT => "rx_dup_t",
            ChanTypedOp::ChanSendT => "chan_send_t",
            ChanTypedOp::ChanRecvT => "chan_recv_t",
            ChanTypedOp::TxCloseT => "tx_close_t",
            ChanTypedOp::RxCloseT => "rx_close_t",
            ChanTypedOp::ChanSendAfterT { .. } => "chan_send_after_t",
            ChanTypedOp::GpioWatchT { .. } => "gpio_watch_t",
            ChanTypedOp::TouchWatchT { .. } => "touch_watch_t",
            ChanTypedOp::StdinWatchT { .. } => "stdin_watch_t",
            ChanTypedOp::TxCloseTotalT => "tx_close_t/2",
            ChanTypedOp::RxCloseTotalT => "rx_close_t/2",
            ChanTypedOp::ChanTryRecvT => "chan_try_recv_t",
            ChanTypedOp::ChanSendWaitT => "chan_send_wait_t",
        }
    }

    /// Looks an op up by surface name. The v0.14 event sources come back with arm and instance
    /// 0; the caller fills in the real static data with [`ChanTypedOp::with_static`].
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "chan_new_t" => Some(ChanTypedOp::ChanNewT),
            "tx_dup_t" => Some(ChanTypedOp::TxDupT),
            "rx_dup_t" => Some(ChanTypedOp::RxDupT),
            "chan_send_t" => Some(ChanTypedOp::ChanSendT),
            "chan_recv_t" => Some(ChanTypedOp::ChanRecvT),
            "tx_close_t" => Some(ChanTypedOp::TxCloseT),
            "rx_close_t" => Some(ChanTypedOp::RxCloseT),
            "chan_send_after_t" => Some(ChanTypedOp::ChanSendAfterT { arm: 0 }),
            "gpio_watch_t" => Some(ChanTypedOp::GpioWatchT { arm: 0, pin: 0 }),
            "touch_watch_t" => Some(ChanTypedOp::TouchWatchT { arm: 0, panel: 0 }),
            "stdin_watch_t" => Some(ChanTypedOp::StdinWatchT { arm: 0 }),
            "tx_close_t/2" => Some(ChanTypedOp::TxCloseTotalT),
            "rx_close_t/2" => Some(ChanTypedOp::RxCloseTotalT),
            "chan_try_recv_t" => Some(ChanTypedOp::ChanTryRecvT),
            "chan_send_wait_t" => Some(ChanTypedOp::ChanSendWaitT),
            _ => None,
        }
    }

    /// Replaces the static data of an event source (a no-op on the v0.13 ops).
    pub const fn with_static(self, arm: u16, instance: u16) -> Self {
        match self {
            ChanTypedOp::ChanSendAfterT { .. } => ChanTypedOp::ChanSendAfterT { arm },
            ChanTypedOp::GpioWatchT { .. } => ChanTypedOp::GpioWatchT { arm, pin: instance },
            ChanTypedOp::TouchWatchT { .. } => ChanTypedOp::TouchWatchT {
                arm,
                panel: instance,
            },
            ChanTypedOp::StdinWatchT { .. } => ChanTypedOp::StdinWatchT { arm },
            other => other,
        }
    }

    pub const fn base_contract_id(self) -> &'static str {
        match self {
            ChanTypedOp::ChanNewT => "binaric.chan.new_t/1",
            ChanTypedOp::TxDupT => "binaric.chan.tx_dup_t/1",
            ChanTypedOp::RxDupT => "binaric.chan.rx_dup_t/1",
            ChanTypedOp::ChanSendT => "binaric.chan.send_t/1",
            ChanTypedOp::ChanRecvT => "binaric.chan.recv_t/1",
            ChanTypedOp::TxCloseT => "binaric.chan.tx_close_t/1",
            ChanTypedOp::RxCloseT => "binaric.chan.rx_close_t/1",
            ChanTypedOp::ChanSendAfterT { .. } => "binaric.chan.send_after_t/1",
            ChanTypedOp::GpioWatchT { .. } => "binaric.hw.gpio_watch_t/1",
            ChanTypedOp::TouchWatchT { .. } => "binaric.hw.touch_watch_t/1",
            ChanTypedOp::StdinWatchT { .. } => "binaric.stream.stdin_watch_t/1",
            ChanTypedOp::TxCloseTotalT => "binaric.chan.tx_close_t/2",
            ChanTypedOp::RxCloseTotalT => "binaric.chan.rx_close_t/2",
            ChanTypedOp::ChanTryRecvT => "binaric.chan.try_recv_t/1",
            ChanTypedOp::ChanSendWaitT => "binaric.chan.send_wait_t/1",
        }
    }
}

/// BIRC bedrock op of v0.11 `chan_send_after`.
pub const BIRC_OP_CHAN_SEND_AFTER: u8 = 66;
/// First BIRC bedrock op of the v0.11 carrying contracts: `67 + 6 * kind + op`, kind-major in
/// [`Carry::ALL`] order, ops in [`ChanCarryOp::ALL`] order (67-102).
pub const BIRC_OP_CHAN_CARRY_BASE: u8 = 67;
/// BIRC bedrock op of v0.12 `rx_dup` (receiver-side mirror of `tx_dup`).
pub const BIRC_OP_RX_DUP: u8 = 103;
/// First BIRC bedrock op of the v0.12 `rx_dup_F` carrying contracts: `104 + kind`, kind-major
/// in [`Carry::ALL`] order (104-109).
pub const BIRC_OP_RX_DUP_CARRY_BASE: u8 = 104;

/// `(surface name, contract id)` of every carrying contract, `[kind][op]`, from one template.
macro_rules! chan_carry_names {
    ($($kind:literal),*) => {
        [$([
            (concat!("chan_new_", $kind), concat!("binaric.chan.new_", $kind, "/1")),
            (concat!("tx_dup_", $kind), concat!("binaric.chan.tx_dup_", $kind, "/1")),
            (concat!("chan_send_", $kind), concat!("binaric.chan.send_", $kind, "/1")),
            (concat!("chan_recv_", $kind), concat!("binaric.chan.recv_", $kind, "/1")),
            (concat!("tx_close_", $kind), concat!("binaric.chan.tx_close_", $kind, "/1")),
            (concat!("rx_close_", $kind), concat!("binaric.chan.rx_close_", $kind, "/1")),
        ]),*]
    };
}

const CHAN_CARRY_NAMES: [[(&str, &str); 6]; 6] =
    chan_carry_names!("conn", "listener", "file", "child", "tx", "rx");

/// `(surface name, contract id)` of each `rx_dup_F` carrying contract, in [`Carry::ALL`] order.
macro_rules! rx_dup_carry_names {
    ($($kind:literal),*) => {
        [$(
            (concat!("rx_dup_", $kind), concat!("binaric.chan.rx_dup_", $kind, "/1")),
        )*]
    };
}

const RX_DUP_CARRY_NAMES: [(&str, &str); 6] =
    rx_dup_carry_names!("conn", "listener", "file", "child", "tx", "rx");

/// v0.15 total destructors (BEDROCK_CONTRACTS.md section 1.1): one `/2` contract beside every
/// `Destroy` contract except `child_wait` and the typed channel closes (which are
/// [`ChanTypedOp::TxCloseTotalT`] / [`ChanTypedOp::RxCloseTotalT`]). Each is
/// `(Cap<C>) -> (Bool ok, I64 err)` under [`CapLaw::DestroyTotal`]; the surface name is the
/// `/1` name with `/2` appended. BIRC ops are `110 + index` in [`TotalClose::ALL`] order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TotalClose {
    Stream,
    Stdin,
    Stderr,
    FsRoot,
    Fs,
    NetScoped,
    Conn,
    Listener,
    Tls,
    Tx,
    Rx,
    /// `tx_close_F/2` for a carry kind.
    CarryTx(Carry),
    /// `rx_close_F/2` for a carry kind.
    CarryRx(Carry),
    KeyMlDsa87,
    KeyEd25519,
    KeyAes256Gcm,
    KeyHmacSha256,
}

/// First BIRC bedrock op of the v0.15 total destructors: `110 + TotalClose::index`.
pub const BIRC_OP_TOTAL_CLOSE_BASE: u8 = 110;

/// `(surface name, contract id)` of every total destructor, in [`TotalClose::ALL`] order.
macro_rules! total_carry_names {
    ($($kind:literal),*) => {
        [$(
            (concat!("tx_close_", $kind, "/2"), concat!("binaric.chan.tx_close_", $kind, "/2")),
            (concat!("rx_close_", $kind, "/2"), concat!("binaric.chan.rx_close_", $kind, "/2")),
        )*]
    };
}

const TOTAL_CARRY_NAMES: [(&str, &str); 12] =
    total_carry_names!("conn", "listener", "file", "child", "tx", "rx");

impl TotalClose {
    pub const COUNT: usize = 27;

    pub const ALL: [TotalClose; TotalClose::COUNT] = [
        TotalClose::Stream,
        TotalClose::Stdin,
        TotalClose::Stderr,
        TotalClose::FsRoot,
        TotalClose::Fs,
        TotalClose::NetScoped,
        TotalClose::Conn,
        TotalClose::Listener,
        TotalClose::Tls,
        TotalClose::Tx,
        TotalClose::Rx,
        TotalClose::CarryTx(Carry::Conn),
        TotalClose::CarryRx(Carry::Conn),
        TotalClose::CarryTx(Carry::Listener),
        TotalClose::CarryRx(Carry::Listener),
        TotalClose::CarryTx(Carry::File),
        TotalClose::CarryRx(Carry::File),
        TotalClose::CarryTx(Carry::Child),
        TotalClose::CarryRx(Carry::Child),
        TotalClose::CarryTx(Carry::Tx),
        TotalClose::CarryRx(Carry::Tx),
        TotalClose::CarryTx(Carry::Rx),
        TotalClose::CarryRx(Carry::Rx),
        TotalClose::KeyMlDsa87,
        TotalClose::KeyEd25519,
        TotalClose::KeyAes256Gcm,
        TotalClose::KeyHmacSha256,
    ];

    /// Position in [`TotalClose::ALL`]; the BIRC op is `BIRC_OP_TOTAL_CLOSE_BASE + index`.
    pub const fn index(self) -> usize {
        match self {
            TotalClose::Stream => 0,
            TotalClose::Stdin => 1,
            TotalClose::Stderr => 2,
            TotalClose::FsRoot => 3,
            TotalClose::Fs => 4,
            TotalClose::NetScoped => 5,
            TotalClose::Conn => 6,
            TotalClose::Listener => 7,
            TotalClose::Tls => 8,
            TotalClose::Tx => 9,
            TotalClose::Rx => 10,
            TotalClose::CarryTx(c) => 11 + 2 * c.index(),
            TotalClose::CarryRx(c) => 12 + 2 * c.index(),
            TotalClose::KeyMlDsa87 => 23,
            TotalClose::KeyEd25519 => 24,
            TotalClose::KeyAes256Gcm => 25,
            TotalClose::KeyHmacSha256 => 26,
        }
    }

    /// The `/1` contract this one replaces.
    pub const fn base(self) -> BedrockId {
        match self {
            TotalClose::Stream => BedrockId::StreamClose,
            TotalClose::Stdin => BedrockId::StdinClose,
            TotalClose::Stderr => BedrockId::StderrClose,
            TotalClose::FsRoot => BedrockId::FsRootClose,
            TotalClose::Fs => BedrockId::FsClose,
            TotalClose::NetScoped => BedrockId::NetScopedClose,
            TotalClose::Conn => BedrockId::ConnClose,
            TotalClose::Listener => BedrockId::ListenerClose,
            TotalClose::Tls => BedrockId::TlsClose,
            TotalClose::Tx => BedrockId::TxClose,
            TotalClose::Rx => BedrockId::RxClose,
            TotalClose::CarryTx(c) => BedrockId::ChanCarry(ChanCarryOp::TxClose, c),
            TotalClose::CarryRx(c) => BedrockId::ChanCarry(ChanCarryOp::RxClose, c),
            TotalClose::KeyMlDsa87 => BedrockId::KeyDestroyMlDsa87,
            TotalClose::KeyEd25519 => BedrockId::KeyDestroyEd25519,
            TotalClose::KeyAes256Gcm => BedrockId::KeyDestroyAes256Gcm,
            TotalClose::KeyHmacSha256 => BedrockId::KeyDestroyHmacSha256,
        }
    }

    /// The resource whose cap this contract consumes.
    pub fn target(self) -> ResourceId {
        match self.base().cap_law() {
            CapLaw::Destroy { target } => target,
            other => unreachable!("{self:?} base is not a Destroy contract: {other:?}"),
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            TotalClose::Stream => "stream_close/2",
            TotalClose::Stdin => "stdin_close/2",
            TotalClose::Stderr => "stderr_close/2",
            TotalClose::FsRoot => "fs_root_close/2",
            TotalClose::Fs => "fs_close/2",
            TotalClose::NetScoped => "net_scoped_close/2",
            TotalClose::Conn => "conn_close/2",
            TotalClose::Listener => "listener_close/2",
            TotalClose::Tls => "tls_close/2",
            TotalClose::Tx => "tx_close/2",
            TotalClose::Rx => "rx_close/2",
            TotalClose::CarryTx(_) | TotalClose::CarryRx(_) => {
                TOTAL_CARRY_NAMES[self.index() - 11].0
            }
            TotalClose::KeyMlDsa87 => "key_destroy_mldsa87/2",
            TotalClose::KeyEd25519 => "key_destroy_ed25519/2",
            TotalClose::KeyAes256Gcm => "key_destroy_aes256gcm/2",
            TotalClose::KeyHmacSha256 => "key_destroy_hmac_sha256/2",
        }
    }

    pub const fn contract_id(self) -> &'static str {
        match self {
            TotalClose::Stream => "binaric.stream.close/2",
            TotalClose::Stdin => "binaric.stdin.close/2",
            TotalClose::Stderr => "binaric.stderr.close/2",
            TotalClose::FsRoot => "binaric.fs.root_close/2",
            TotalClose::Fs => "binaric.fs.close/2",
            TotalClose::NetScoped => "binaric.net.scoped_close/2",
            TotalClose::Conn => "binaric.conn.close/2",
            TotalClose::Listener => "binaric.listener.close/2",
            TotalClose::Tls => "binaric.tls.close/2",
            TotalClose::Tx => "binaric.chan.tx_close/2",
            TotalClose::Rx => "binaric.chan.rx_close/2",
            TotalClose::CarryTx(_) | TotalClose::CarryRx(_) => {
                TOTAL_CARRY_NAMES[self.index() - 11].1
            }
            TotalClose::KeyMlDsa87 => "binaric.crypto.key_destroy_mldsa87/2",
            TotalClose::KeyEd25519 => "binaric.crypto.key_destroy_ed25519/2",
            TotalClose::KeyAes256Gcm => "binaric.crypto.key_destroy_aes256gcm/2",
            TotalClose::KeyHmacSha256 => "binaric.crypto.key_destroy_hmac_sha256/2",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum BedrockId {
    StdoutWrite,
    KvGet,
    KvPut,
    SecretGet,
    ClockNowMs,
    HttpRespond,
    KvLookup,
    SecretEq,
    MonoNowNs,
    SleepMs,
    StreamWrite,
    StderrWrite,
    StreamRead,
    TraceEmit,
    StreamClose,
    StdinClose,
    StderrClose,
    FsOpen,
    FsSubdir,
    FsRootClose,
    FsRead,
    FsWrite,
    FsSync,
    FsClose,
    FsStat,
    FsList,
    FsRemove,
    FsRename,
    FsMkdir,
    NetResolve,
    NetConnect,
    NetListen,
    NetAccept,
    NetRestrict,
    NetScopedConnect,
    NetScopedClose,
    ConnRead,
    ConnWrite,
    ConnClose,
    ListenerClose,
    UdpSend,
    UdpRecv,
    RandomBytes,
    Sha256,
    KeygenMlDsa87,
    SignMlDsa87,
    VerifyMlDsa87,
    KeyDestroyMlDsa87,
    KeygenEd25519,
    SignEd25519,
    VerifyEd25519,
    KeyDestroyEd25519,
    KeygenAes256Gcm,
    AeadSealAes256Gcm,
    AeadOpenAes256Gcm,
    KeyDestroyAes256Gcm,
    KeygenHmacSha256,
    HmacSha256Sign,
    HmacSha256Verify,
    KeyDestroyHmacSha256,
    OtaApply,
    TlsConnect,
    TlsAccept,
    TlsRead,
    TlsWrite,
    TlsClose,
    ChanNew,
    TxDup,
    ChanSend,
    ChanRecv,
    TxClose,
    RxClose,
    /// v0.12: receiver-side mirror of [`BedrockId::TxDup`] — several `Rx` ends over one
    /// queue, so a worker pool needs no dispatcher.
    RxDup,
    EnvGet,
    ProcSpawn,
    ChildWrite,
    ChildCloseStdin,
    ChildRead,
    ChildKill,
    ChildWait,
    /// v0.11 timer: after `ms` the host sends the bytes on the given `Tx`, then closes it.
    ChanSendAfter,
    /// v0.11 carrying channels: one of six operations on carry kind `F` (36 contracts).
    ChanCarry(ChanCarryOp, Carry),
    /// v0.12: [`BedrockId::RxDup`] for carrying channels, `rx_dup_F` (six contracts).
    RxDupOf(Carry),
    /// v0.15: the total destructor (`/2`) beside a `Destroy` contract (27 contracts).
    Total(TotalClose),
    /// v0.16: `fs_stat/2`, `fs_stat` plus an epoch-ms mtime (wire op 137).
    FsStatV2,
    /// v0.16: `conn_peer_addr`, the remote address of a connection (wire op 138).
    ConnPeerAddr,
    /// v0.16: pure `gzip_compress` (wire op 139).
    GzipCompress,
    /// v0.16: pure `gzip_decompress` with a mandatory output cap (wire op 140).
    GzipDecompress,
    /// v0.17: `conn_set_timeouts`, per-socket read/write timeouts on a connection (wire op 141).
    ConnSetTimeouts,
    /// v0.18: `args_count`, number of program arguments excluding `argv[0]` (wire op 142).
    ArgsCount,
    /// v0.18: `args_get`, raw bytes of program argument at 0-based index (wire op 143).
    ArgsGet,
    /// v0.19a (wire op 144).
    Sha384,
    /// v0.19a (wire op 145).
    Sha512,
    /// v0.19a (wire op 146).
    KeygenHmacSha384,
    /// v0.19a (wire op 147).
    HmacSha384Sign,
    /// v0.19a (wire op 148).
    HmacSha384Verify,
    /// v0.19a (wire op 149).
    KeyDestroyHmacSha384,
    /// v0.19a (wire op 150).
    KeygenHmacSha512,
    /// v0.19a (wire op 151).
    HmacSha512Sign,
    /// v0.19a (wire op 152).
    HmacSha512Verify,
    /// v0.19a (wire op 153).
    KeyDestroyHmacSha512,
    /// v0.19a (wire op 154).
    KeygenMlKem1024,
    /// v0.19a (wire op 155).
    MlKem1024Encap,
    /// v0.19a (wire op 156).
    MlKem1024Decap,
    /// v0.19a (wire op 157).
    KeyDestroyMlKem1024,
    /// v0.19a (wire op 158).
    KeyDestroyKdfSecret,
    /// v0.19a (wire op 159).
    HkdfSha384DeriveAes256Gcm,
    /// v0.19a (wire op 160).
    HkdfSha384DeriveHmacSha384,
    /// v0.19a (wire op 161).
    HkdfSha512DeriveHmacSha512,
    /// v0.19a (wire op 162).
    HkdfSha384DeriveKdfSecret,
    /// v0.19b `key_open_<alg>` (wire ops `163..=170`, `wire_param` = `KeyAlg` order):
    /// `(Cap<KeyStore>, Str slot) -> (Cap<KeyStore>, Sum[(Cap<Key<alg>> [, Bytes pk]), (I64)])`.
    KeyOpen(KeyAlg),
    /// v0.19b `key_release_<alg>/2` (wire ops `171..=178`): `(Cap<Key<alg>>) -> (Bool, I64)`.
    KeyRelease(KeyAlg),
    /// v0.20a (wire op 179): `keygen_ecdsa_p384`.
    KeygenEcdsaP384,
    /// v0.20a (wire op 180): `sign_ecdsa_p384` over SHA-384(msg), raw 96 B `r || s`.
    SignEcdsaP384,
    /// v0.20a (wire op 181): `verify_ecdsa_p384`, total (malformed inputs give `false`).
    VerifyEcdsaP384,
    /// v0.20a (wire op 182): `key_destroy_ecdsa_p384/2`.
    KeyDestroyEcdsaP384,
    /// v0.20a (wire op 185): TLS server handshake with a vault / TPM key, no PEM key on disk.
    TlsAcceptWithKey,
    /// v0.21a (wire op 186): `(Cap<Window>) -> (Cap<Window>, I64 w, I64 h, I64 scale_x1000)`.
    UiSize,
    /// v0.21a (wire op 187): `(Cap<Window>, Str) -> (Cap<Window>, Bool, I64 err)`.
    UiSetTitle,
    /// v0.21a (wire op 188): `(Cap<Window>, I64 font, I64 size_px, I64 max_w, Str)
    /// -> (Cap<Window>, I64 w, I64 h)`.
    UiMeasureText,
    /// v0.21a (wire op 189): `(Cap<Window>, Bytes BUI1) -> (Cap<Window>, Bool, I64 err)`.
    UiPresent,
    /// v0.21a (wire op 190): `(Cap<Window>, I64 timeout_ms)
    /// -> (Cap<Window>, I64 kind, I64 a, I64 b, I64 c, Str text)`.
    UiPollEvent,
    /// v0.21b (wire op 191): header probe of PNG/JPEG/WebP bytes.
    UiImageStat,
    /// v0.21b (wire op 192): decode and retain an image, optionally downscaled.
    UiImageLoad,
    /// v0.21b (wire op 193): allocate a solid RGBA8 retained image.
    UiImageCreate,
    /// v0.21b (wire op 194): encode a retained image as PNG.
    UiImageEncodePng,
    /// v0.21b (wire op 195): drop a retained image.
    UiImageFree,
    /// v0.21b (wire op 196): draw a BUI1 frame onto a retained image.
    UiImageRender,
    /// v0.21c (wire op 197): `(Cap<Clipboard>) -> (Cap<Clipboard>, Bool, Str, I64 err)`.
    UiClipboardGet,
    /// v0.21c (wire op 198): `(Cap<Clipboard>, Str) -> (Cap<Clipboard>, Bool, I64 err)`.
    UiClipboardSet,
    /// v0.22 (wire op 199): `(Bytes pk, Bytes msg, Bytes ctx, Bytes sig) -> Bool`.
    /// ML-DSA-87 verify with a caller-supplied FIPS 204 context.
    VerifyMlDsa87Ctx,
    /// v0.22 (wire op 200): `(Cap<Trust>) -> (Cap<Trust>, I64 count)`.
    TrustCount,
    /// v0.22 (wire op 201): lookup by raw SHA-256 of the public key.
    TrustLookup,
    /// v0.22 (wire op 202): entry at a fingerprint-sorted index.
    TrustAt,
    /// v0.24 (wire op 203): pure raw DEFLATE (RFC 1951) with a mandatory output cap:
    /// `(Bytes, I64 max_out) -> (Bool, Bytes, I64 err)`.
    InflateRaw,
    /// v0.24 (wire op 204): retain one TTF / OTF / TTC face:
    /// `(Cap<Window>, Bytes, I64 face_index) -> (Cap<Window>, I64 font_id, I64 err)`.
    UiFontLoad,
    /// v0.24 (wire op 205): `(Cap<Window>, I64 font_id) -> (Cap<Window>, Bool, I64 err)`.
    UiFontFree,
    /// v0.24 (wire op 206): `(Cap<Window>, I64 font_id, I64 size_px) -> (Cap<Window>, Bool,
    /// I64 ascent, I64 descent, I64 line_height, I64 underline_y, I64 underline_px, I64 err)`,
    /// all metrics in thousandths of a logical pixel.
    UiFontMetrics,
    /// v0.24 (wire op 207): `(Cap<Window>, Bool enabled) -> (Cap<Window>, Bool, I64 err)`.
    UiSetFullscreen,
    /// v0.25 (wire op 208): pure IEEE 802.3 / ZIP / PNG / GZIP CRC-32 (`0xEDB88320`):
    /// `(Bytes) -> (I64)`.
    Crc32,
    /// v0.25 (wire op 209): fractional measure in thousandths of a logical pixel:
    /// `(Cap<Window>, I64 font_id, I64 size_64, I64 max_w_64, Str) -> (Cap<Window>, I64 w_x1000, I64 h_x1000)`.
    UiMeasureTextFx,
    /// v0.25 (wire op 210): packed LE `i32` per-scalar advances in thousandths of a logical pixel:
    /// `(Cap<Window>, I64 font_id, I64 size_64, Str) -> (Cap<Window>, Bool ok, Bytes, I64 err)`.
    UiTextAdvances,
    /// v0.25 (wire op 211): font's natural OpenType line metrics in thousandths of a logical pixel:
    /// `(Cap<Window>, I64 font_id, I64 size_64) -> (Cap<Window>, Bool ok, I64 ascent, I64 descent, I64 line_gap, I64 upem, I64 err)`.
    UiFontLineMetrics,
    /// v0.26 (wire op 212): `conn_set_deadline`, one absolute time limit over every later
    /// operation on a connection, TLS handshakes included.
    ConnSetDeadline,
    /// v0.26 (wire op 213): `net_connect` that gives up after a timeout.
    NetConnectTimeout,
    /// v0.26 (wire op 214): `net_scoped_connect` that gives up after a timeout.
    NetScopedConnectTimeout,
    /// v0.27 (wire op 215): `chan_recv` that never waits; an empty queue with a live sender is
    /// `EAGAIN`.
    ChanTryRecv,
    /// v0.27 (wire op 216): the exit status the process ends with once the program returns:
    /// `(Cap<Exit>, I64 code) -> (Cap<Exit>, Bool ok, I64 err)`. It stops nothing.
    ExitSet,
    /// v0.30 (wire op 217): unkeyed 32-byte BLAKE3 digest: `(Bytes) -> (Bytes)`. Pure.
    Blake3,
    /// v0.30 (wire op 218): ML-DSA-87 signature under a caller context:
    /// `(Cap<Key>, Bytes msg, Bytes ctx) -> (Cap<Key>, Bool ok, Bytes sig, I64 err)`.
    SignMlDsa87Ctx,
    /// v0.30 (wire op 219): advisory whole-file lock:
    /// `(Cap<File>, I64 mode) -> (Cap<File>, Bool ok, I64 err)`.
    FsLock,
    /// v0.30 (wire op 220): flushes a directory's entries to disk:
    /// `(Cap<FsRoot>, Bytes path) -> (Cap<FsRoot>, Bool ok, I64 err)`.
    FsSyncDir,
    /// v0.30 (wire op 221): shuts down one or both directions of a connection:
    /// `(Cap<Conn>, I64 how) -> (Cap<Conn>, Bool ok, I64 err)`.
    ConnShutdown,
    /// v0.34 (wire op 222): `chan_send` that waits for queue space.
    /// `(Cap<Tx>, Bytes msg) -> (Cap<Tx>, Bool ok, I64 err)`.
    ChanSendWait,
    /// v0.34 (wire op 223): unprivileged echo-only ICMP ping.
    /// `(Cap<Net>, Bytes host, I64 timeout_ms) -> (Cap<Net>, Bool ok, I64 rtt_us, I64 err)`.
    NetPing,
    /// v0.34 (wire op 224): `net_ping` from a scoped network capability.
    /// `(Cap<NetScoped>, Bytes host, I64 timeout_ms) -> (Cap<NetScoped>, Bool ok, I64 rtt_us, I64 err)`.
    NetScopedPing,
}

/// The v0.16 additive bedrocks, appended after [`BedrockId::Total`] in [`BedrockId::ALL`].
pub const V016_BEDROCKS: [BedrockId; 4] = [
    BedrockId::FsStatV2,
    BedrockId::ConnPeerAddr,
    BedrockId::GzipCompress,
    BedrockId::GzipDecompress,
];

/// The v0.17 additive bedrocks, appended after [`V016_BEDROCKS`] in [`BedrockId::ALL`].
pub const V017_BEDROCKS: [BedrockId; 1] = [BedrockId::ConnSetTimeouts];

/// The v0.18 additive bedrocks, appended after [`V017_BEDROCKS`] in [`BedrockId::ALL`].
pub const V018_BEDROCKS: [BedrockId; 2] = [BedrockId::ArgsCount, BedrockId::ArgsGet];

/// The v0.19a (CNSA 2.0 primitives) additive bedrocks, wire ops `144..=162`, appended after
/// [`V018_BEDROCKS`] in [`BedrockId::ALL`].
pub const V019A_BEDROCKS: [BedrockId; 19] = [
    BedrockId::Sha384,
    BedrockId::Sha512,
    BedrockId::KeygenHmacSha384,
    BedrockId::HmacSha384Sign,
    BedrockId::HmacSha384Verify,
    BedrockId::KeyDestroyHmacSha384,
    BedrockId::KeygenHmacSha512,
    BedrockId::HmacSha512Sign,
    BedrockId::HmacSha512Verify,
    BedrockId::KeyDestroyHmacSha512,
    BedrockId::KeygenMlKem1024,
    BedrockId::MlKem1024Encap,
    BedrockId::MlKem1024Decap,
    BedrockId::KeyDestroyMlKem1024,
    BedrockId::KeyDestroyKdfSecret,
    BedrockId::HkdfSha384DeriveAes256Gcm,
    BedrockId::HkdfSha384DeriveHmacSha384,
    BedrockId::HkdfSha512DeriveHmacSha512,
    BedrockId::HkdfSha384DeriveKdfSecret,
];

/// The v0.19b (`Cap<KeyStore>`) additive bedrocks, wire ops `163..=178`, appended after
/// [`V019A_BEDROCKS`] in [`BedrockId::ALL`]: `key_open_<alg>` then `key_release_<alg>/2`, each in
/// [`KeyAlg::ALL`] order.
pub const V019B_BEDROCKS: [BedrockId; 16] = [
    BedrockId::KeyOpen(KeyAlg::MlDsa87),
    BedrockId::KeyOpen(KeyAlg::Ed25519),
    BedrockId::KeyOpen(KeyAlg::Aes256Gcm),
    BedrockId::KeyOpen(KeyAlg::HmacSha256),
    BedrockId::KeyOpen(KeyAlg::HmacSha384),
    BedrockId::KeyOpen(KeyAlg::HmacSha512),
    BedrockId::KeyOpen(KeyAlg::MlKem1024),
    BedrockId::KeyOpen(KeyAlg::KdfSecret),
    BedrockId::KeyRelease(KeyAlg::MlDsa87),
    BedrockId::KeyRelease(KeyAlg::Ed25519),
    BedrockId::KeyRelease(KeyAlg::Aes256Gcm),
    BedrockId::KeyRelease(KeyAlg::HmacSha256),
    BedrockId::KeyRelease(KeyAlg::HmacSha384),
    BedrockId::KeyRelease(KeyAlg::HmacSha512),
    BedrockId::KeyRelease(KeyAlg::MlKem1024),
    BedrockId::KeyRelease(KeyAlg::KdfSecret),
];

/// The v0.20a (narrow ECDSA P-384 + sealed-key TLS) additive bedrocks, wire ops `179..=185`,
/// appended after [`V019B_BEDROCKS`] in [`BedrockId::ALL`]. `key_open_ecdsa_p384` /
/// `key_release_ecdsa_p384/2` are the `KeyAlg::EcdsaP384` members of the v0.19b families; their
/// wire ops are `183` / `184` (the `163..=178` block is not renumbered).
pub const V020A_BEDROCKS: [BedrockId; 7] = [
    BedrockId::KeygenEcdsaP384,
    BedrockId::SignEcdsaP384,
    BedrockId::VerifyEcdsaP384,
    BedrockId::KeyDestroyEcdsaP384,
    BedrockId::KeyOpen(KeyAlg::EcdsaP384),
    BedrockId::KeyRelease(KeyAlg::EcdsaP384),
    BedrockId::TlsAcceptWithKey,
];

/// The v0.21a (capability-safe display-list UI) additive bedrocks, wire ops `186..=190`,
/// appended after [`V020A_BEDROCKS`] in [`BedrockId::ALL`].
pub const V021A_BEDROCKS: [BedrockId; 5] = [
    BedrockId::UiSize,
    BedrockId::UiSetTitle,
    BedrockId::UiMeasureText,
    BedrockId::UiPresent,
    BedrockId::UiPollEvent,
];

/// The v0.21b (retained window images) additive bedrocks, wire ops `191..=196`,
/// appended after [`V021A_BEDROCKS`] in [`BedrockId::ALL`].
pub const V021B_BEDROCKS: [BedrockId; 6] = [
    BedrockId::UiImageStat,
    BedrockId::UiImageLoad,
    BedrockId::UiImageCreate,
    BedrockId::UiImageEncodePng,
    BedrockId::UiImageFree,
    BedrockId::UiImageRender,
];

/// The v0.21c (capability-safe clipboard) additive bedrocks, wire ops `197..=198`,
/// appended after [`V021B_BEDROCKS`] in [`BedrockId::ALL`].
pub const V021C_BEDROCKS: [BedrockId; 2] = [BedrockId::UiClipboardGet, BedrockId::UiClipboardSet];

/// The v0.22 additive bedrocks, wire ops `199..=202`, appended after [`V021C_BEDROCKS`].
pub const V022_BEDROCKS: [BedrockId; 4] = [
    BedrockId::VerifyMlDsa87Ctx,
    BedrockId::TrustCount,
    BedrockId::TrustLookup,
    BedrockId::TrustAt,
];

/// The v0.24 (raw DEFLATE, window fonts, fullscreen) additive bedrocks, wire ops `203..=207`,
/// appended after [`V022_BEDROCKS`].
pub const V024_BEDROCKS: [BedrockId; 5] = [
    BedrockId::InflateRaw,
    BedrockId::UiFontLoad,
    BedrockId::UiFontFree,
    BedrockId::UiFontMetrics,
    BedrockId::UiSetFullscreen,
];

/// The v0.25 (CRC-32, fractional UI text, natural font line metrics) additive bedrocks,
/// wire ops `208..=211`, appended after [`V024_BEDROCKS`].
pub const V025_BEDROCKS: [BedrockId; 4] = [
    BedrockId::Crc32,
    BedrockId::UiMeasureTextFx,
    BedrockId::UiTextAdvances,
    BedrockId::UiFontLineMetrics,
];

/// The v0.26 additive bedrocks, wire ops `212..=214`, appended after [`V025_BEDROCKS`].
pub const V026_BEDROCKS: [BedrockId; 3] = [
    BedrockId::ConnSetDeadline,
    BedrockId::NetConnectTimeout,
    BedrockId::NetScopedConnectTimeout,
];

/// The v0.27 additive bedrocks, wire ops `215..=216`, appended after [`V026_BEDROCKS`].
pub const V027_BEDROCKS: [BedrockId; 2] = [BedrockId::ChanTryRecv, BedrockId::ExitSet];

/// The v0.30 additive bedrocks, wire ops `217..=221`, appended after [`V027_BEDROCKS`].
pub const V030_BEDROCKS: [BedrockId; 5] = [
    BedrockId::Blake3,
    BedrockId::SignMlDsa87Ctx,
    BedrockId::FsLock,
    BedrockId::FsSyncDir,
    BedrockId::ConnShutdown,
];

/// The v0.34 additive bedrocks, wire ops `222..=224`, appended after [`V030_BEDROCKS`].
pub const V034_BEDROCKS: [BedrockId; 3] = [
    BedrockId::ChanSendWait,
    BedrockId::NetPing,
    BedrockId::NetScopedPing,
];

/// Largest status `exit_set` accepts. Shells give 126, 127 and `128 + signal` meanings of
/// their own.
pub const MAX_EXIT_CODE: i64 = 125;

/// Upper bound (one minute in milliseconds) accepted by `net_connect_timeout` and
/// `net_scoped_connect_timeout`.
pub const MAX_CONNECT_TIMEOUT_MS: i64 = 60_000;

/// Upper bound (24 hours in milliseconds) accepted by `conn_set_timeouts` and
/// `conn_set_deadline`.
pub const MAX_CONN_TIMEOUT_MS: i64 = 86_400_000;

/// Every unparameterized contract, in declaration order; [`BedrockId::ALL`] appends the
/// carrying family.
const BEDROCK_BASE: &[BedrockId] = &[
    BedrockId::StdoutWrite,
    BedrockId::KvGet,
    BedrockId::KvPut,
    BedrockId::SecretGet,
    BedrockId::ClockNowMs,
    BedrockId::HttpRespond,
    BedrockId::KvLookup,
    BedrockId::SecretEq,
    BedrockId::MonoNowNs,
    BedrockId::SleepMs,
    BedrockId::StreamWrite,
    BedrockId::StderrWrite,
    BedrockId::StreamRead,
    BedrockId::TraceEmit,
    BedrockId::StreamClose,
    BedrockId::StdinClose,
    BedrockId::StderrClose,
    BedrockId::FsOpen,
    BedrockId::FsSubdir,
    BedrockId::FsRootClose,
    BedrockId::FsRead,
    BedrockId::FsWrite,
    BedrockId::FsSync,
    BedrockId::FsClose,
    BedrockId::FsStat,
    BedrockId::FsList,
    BedrockId::FsRemove,
    BedrockId::FsRename,
    BedrockId::FsMkdir,
    BedrockId::NetResolve,
    BedrockId::NetConnect,
    BedrockId::NetListen,
    BedrockId::NetAccept,
    BedrockId::NetRestrict,
    BedrockId::NetScopedConnect,
    BedrockId::NetScopedClose,
    BedrockId::ConnRead,
    BedrockId::ConnWrite,
    BedrockId::ConnClose,
    BedrockId::ListenerClose,
    BedrockId::UdpSend,
    BedrockId::UdpRecv,
    BedrockId::RandomBytes,
    BedrockId::Sha256,
    BedrockId::KeygenMlDsa87,
    BedrockId::SignMlDsa87,
    BedrockId::VerifyMlDsa87,
    BedrockId::KeyDestroyMlDsa87,
    BedrockId::KeygenEd25519,
    BedrockId::SignEd25519,
    BedrockId::VerifyEd25519,
    BedrockId::KeyDestroyEd25519,
    BedrockId::KeygenAes256Gcm,
    BedrockId::AeadSealAes256Gcm,
    BedrockId::AeadOpenAes256Gcm,
    BedrockId::KeyDestroyAes256Gcm,
    BedrockId::KeygenHmacSha256,
    BedrockId::HmacSha256Sign,
    BedrockId::HmacSha256Verify,
    BedrockId::KeyDestroyHmacSha256,
    BedrockId::OtaApply,
    BedrockId::TlsConnect,
    BedrockId::TlsAccept,
    BedrockId::TlsRead,
    BedrockId::TlsWrite,
    BedrockId::TlsClose,
    BedrockId::ChanNew,
    BedrockId::TxDup,
    BedrockId::ChanSend,
    BedrockId::ChanRecv,
    BedrockId::TxClose,
    BedrockId::RxClose,
    BedrockId::RxDup,
    BedrockId::EnvGet,
    BedrockId::ProcSpawn,
    BedrockId::ChildWrite,
    BedrockId::ChildCloseStdin,
    BedrockId::ChildRead,
    BedrockId::ChildKill,
    BedrockId::ChildWait,
    BedrockId::ChanSendAfter,
];

const BEDROCK_ALL_LEN: usize = BEDROCK_BASE.len()
    + 36
    + 6
    + TotalClose::COUNT
    + V016_BEDROCKS.len()
    + V017_BEDROCKS.len()
    + V018_BEDROCKS.len()
    + V019A_BEDROCKS.len()
    + V019B_BEDROCKS.len()
    + V020A_BEDROCKS.len()
    + V021A_BEDROCKS.len()
    + V021B_BEDROCKS.len()
    + V021C_BEDROCKS.len()
    + V022_BEDROCKS.len()
    + V024_BEDROCKS.len()
    + V025_BEDROCKS.len()
    + V026_BEDROCKS.len()
    + V027_BEDROCKS.len()
    + V030_BEDROCKS.len()
    + V034_BEDROCKS.len();

const fn bedrock_all() -> [BedrockId; BEDROCK_ALL_LEN] {
    let mut out = [BedrockId::StdoutWrite; BEDROCK_ALL_LEN];
    let mut i = 0;
    while i < BEDROCK_BASE.len() {
        out[i] = BEDROCK_BASE[i];
        i += 1;
    }
    let mut k = 0;
    while k < 6 {
        let mut o = 0;
        while o < 6 {
            out[i] = BedrockId::ChanCarry(ChanCarryOp::ALL[o], Carry::ALL[k]);
            i += 1;
            o += 1;
        }
        k += 1;
    }
    let mut k = 0;
    while k < 6 {
        out[i] = BedrockId::RxDupOf(Carry::ALL[k]);
        i += 1;
        k += 1;
    }
    let mut t = 0;
    while t < TotalClose::COUNT {
        out[i] = BedrockId::Total(TotalClose::ALL[t]);
        i += 1;
        t += 1;
    }
    let mut v = 0;
    while v < V016_BEDROCKS.len() {
        out[i] = V016_BEDROCKS[v];
        i += 1;
        v += 1;
    }
    let mut v17 = 0;
    while v17 < V017_BEDROCKS.len() {
        out[i] = V017_BEDROCKS[v17];
        i += 1;
        v17 += 1;
    }
    let mut v18 = 0;
    while v18 < V018_BEDROCKS.len() {
        out[i] = V018_BEDROCKS[v18];
        i += 1;
        v18 += 1;
    }
    let mut v19 = 0;
    while v19 < V019A_BEDROCKS.len() {
        out[i] = V019A_BEDROCKS[v19];
        i += 1;
        v19 += 1;
    }
    let mut v19b = 0;
    while v19b < V019B_BEDROCKS.len() {
        out[i] = V019B_BEDROCKS[v19b];
        i += 1;
        v19b += 1;
    }
    let mut v20a = 0;
    while v20a < V020A_BEDROCKS.len() {
        out[i] = V020A_BEDROCKS[v20a];
        i += 1;
        v20a += 1;
    }
    let mut v21a = 0;
    while v21a < V021A_BEDROCKS.len() {
        out[i] = V021A_BEDROCKS[v21a];
        i += 1;
        v21a += 1;
    }
    let mut v21b = 0;
    while v21b < V021B_BEDROCKS.len() {
        out[i] = V021B_BEDROCKS[v21b];
        i += 1;
        v21b += 1;
    }
    let mut v21c = 0;
    while v21c < V021C_BEDROCKS.len() {
        out[i] = V021C_BEDROCKS[v21c];
        i += 1;
        v21c += 1;
    }
    let mut v22 = 0;
    while v22 < V022_BEDROCKS.len() {
        out[i] = V022_BEDROCKS[v22];
        i += 1;
        v22 += 1;
    }
    let mut v24 = 0;
    while v24 < V024_BEDROCKS.len() {
        out[i] = V024_BEDROCKS[v24];
        i += 1;
        v24 += 1;
    }
    let mut v25 = 0;
    while v25 < V025_BEDROCKS.len() {
        out[i] = V025_BEDROCKS[v25];
        i += 1;
        v25 += 1;
    }
    let mut v26 = 0;
    while v26 < V026_BEDROCKS.len() {
        out[i] = V026_BEDROCKS[v26];
        i += 1;
        v26 += 1;
    }
    let mut v27 = 0;
    while v27 < V027_BEDROCKS.len() {
        out[i] = V027_BEDROCKS[v27];
        i += 1;
        v27 += 1;
    }
    let mut v30 = 0;
    while v30 < V030_BEDROCKS.len() {
        out[i] = V030_BEDROCKS[v30];
        i += 1;
        v30 += 1;
    }
    let mut v34 = 0;
    while v34 < V034_BEDROCKS.len() {
        out[i] = V034_BEDROCKS[v34];
        i += 1;
        v34 += 1;
    }
    out
}

const BEDROCK_ALL: [BedrockId; BEDROCK_ALL_LEN] = bedrock_all();

impl BedrockId {
    pub const ALL: &'static [BedrockId] = &BEDROCK_ALL;

    pub const fn name(&self) -> &'static str {
        match self {
            BedrockId::StdoutWrite => "stdout_write",
            BedrockId::KvGet => "kv_get",
            BedrockId::KvPut => "kv_put",
            BedrockId::SecretGet => "secret_get",
            BedrockId::ClockNowMs => "clock_now_ms",
            BedrockId::HttpRespond => "http_respond",
            BedrockId::KvLookup => "kv_lookup",
            BedrockId::SecretEq => "secret_eq",
            BedrockId::MonoNowNs => "mono_now_ns",
            BedrockId::SleepMs => "sleep_ms",
            BedrockId::StreamWrite => "stream_write",
            BedrockId::StderrWrite => "stderr_write",
            BedrockId::StreamRead => "stream_read",
            BedrockId::TraceEmit => "trace_emit",
            BedrockId::StreamClose => "stream_close",
            BedrockId::StdinClose => "stdin_close",
            BedrockId::StderrClose => "stderr_close",
            BedrockId::FsOpen => "fs_open",
            BedrockId::FsSubdir => "fs_subdir",
            BedrockId::FsRootClose => "fs_root_close",
            BedrockId::FsRead => "fs_read",
            BedrockId::FsWrite => "fs_write",
            BedrockId::FsSync => "fs_sync",
            BedrockId::FsClose => "fs_close",
            BedrockId::FsStat => "fs_stat",
            BedrockId::FsList => "fs_list",
            BedrockId::FsRemove => "fs_remove",
            BedrockId::FsRename => "fs_rename",
            BedrockId::FsMkdir => "fs_mkdir",
            BedrockId::NetResolve => "net_resolve",
            BedrockId::NetConnect => "net_connect",
            BedrockId::NetConnectTimeout => "net_connect_timeout",
            BedrockId::NetListen => "net_listen",
            BedrockId::NetAccept => "net_accept",
            BedrockId::NetRestrict => "net_restrict",
            BedrockId::NetScopedConnect => "net_scoped_connect",
            BedrockId::NetScopedConnectTimeout => "net_scoped_connect_timeout",
            BedrockId::ChanTryRecv => "chan_try_recv",
            BedrockId::ExitSet => "exit_set",
            BedrockId::Blake3 => "blake3",
            BedrockId::SignMlDsa87Ctx => "sign_mldsa87_ctx",
            BedrockId::FsLock => "fs_lock",
            BedrockId::FsSyncDir => "fs_sync_dir",
            BedrockId::ConnShutdown => "conn_shutdown",
            BedrockId::ChanSendWait => "chan_send_wait",
            BedrockId::NetPing => "net_ping",
            BedrockId::NetScopedPing => "net_scoped_ping",
            BedrockId::NetScopedClose => "net_scoped_close",
            BedrockId::ConnRead => "conn_read",
            BedrockId::ConnWrite => "conn_write",
            BedrockId::ConnClose => "conn_close",
            BedrockId::ListenerClose => "listener_close",
            BedrockId::UdpSend => "udp_send",
            BedrockId::UdpRecv => "udp_recv",
            BedrockId::RandomBytes => "random_bytes",
            BedrockId::Sha256 => "sha256",
            BedrockId::KeygenMlDsa87 => "keygen_mldsa87",
            BedrockId::SignMlDsa87 => "sign_mldsa87",
            BedrockId::VerifyMlDsa87 => "verify_mldsa87",
            BedrockId::KeyDestroyMlDsa87 => "key_destroy_mldsa87",
            BedrockId::KeygenEd25519 => "keygen_ed25519",
            BedrockId::SignEd25519 => "sign_ed25519",
            BedrockId::VerifyEd25519 => "verify_ed25519",
            BedrockId::KeyDestroyEd25519 => "key_destroy_ed25519",
            BedrockId::KeygenAes256Gcm => "keygen_aes256gcm",
            BedrockId::AeadSealAes256Gcm => "aead_seal_aes256gcm",
            BedrockId::AeadOpenAes256Gcm => "aead_open_aes256gcm",
            BedrockId::KeyDestroyAes256Gcm => "key_destroy_aes256gcm",
            BedrockId::KeygenHmacSha256 => "keygen_hmac_sha256",
            BedrockId::HmacSha256Sign => "hmac_sha256_sign",
            BedrockId::HmacSha256Verify => "hmac_sha256_verify",
            BedrockId::KeyDestroyHmacSha256 => "key_destroy_hmac_sha256",
            BedrockId::OtaApply => "ota_apply",
            BedrockId::TlsConnect => "tls_connect",
            BedrockId::TlsAccept => "tls_accept",
            BedrockId::TlsRead => "tls_read",
            BedrockId::TlsWrite => "tls_write",
            BedrockId::TlsClose => "tls_close",
            BedrockId::ChanNew => "chan_new",
            BedrockId::TxDup => "tx_dup",
            BedrockId::ChanSend => "chan_send",
            BedrockId::ChanRecv => "chan_recv",
            BedrockId::TxClose => "tx_close",
            BedrockId::RxClose => "rx_close",
            BedrockId::RxDup => "rx_dup",
            BedrockId::EnvGet => "env_get",
            BedrockId::ProcSpawn => "proc_spawn",
            BedrockId::ChildWrite => "child_write",
            BedrockId::ChildCloseStdin => "child_close_stdin",
            BedrockId::ChildRead => "child_read",
            BedrockId::ChildKill => "child_kill",
            BedrockId::ChildWait => "child_wait",
            BedrockId::ChanSendAfter => "chan_send_after",
            BedrockId::ChanCarry(op, c) => CHAN_CARRY_NAMES[c.index()][op.index()].0,
            BedrockId::RxDupOf(c) => RX_DUP_CARRY_NAMES[c.index()].0,
            BedrockId::Total(t) => t.name(),
            BedrockId::FsStatV2 => "fs_stat/2",
            BedrockId::ConnPeerAddr => "conn_peer_addr",
            BedrockId::GzipCompress => "gzip_compress",
            BedrockId::GzipDecompress => "gzip_decompress",
            BedrockId::ConnSetTimeouts => "conn_set_timeouts",
            BedrockId::ConnSetDeadline => "conn_set_deadline",
            BedrockId::ArgsCount => "args_count",
            BedrockId::ArgsGet => "args_get",
            BedrockId::Sha384 => "sha384",
            BedrockId::Sha512 => "sha512",
            BedrockId::KeygenHmacSha384 => "keygen_hmac_sha384",
            BedrockId::HmacSha384Sign => "hmac_sha384_sign",
            BedrockId::HmacSha384Verify => "hmac_sha384_verify",
            BedrockId::KeyDestroyHmacSha384 => "key_destroy_hmac_sha384/2",
            BedrockId::KeygenHmacSha512 => "keygen_hmac_sha512",
            BedrockId::HmacSha512Sign => "hmac_sha512_sign",
            BedrockId::HmacSha512Verify => "hmac_sha512_verify",
            BedrockId::KeyDestroyHmacSha512 => "key_destroy_hmac_sha512/2",
            BedrockId::KeygenMlKem1024 => "keygen_ml_kem_1024",
            BedrockId::MlKem1024Encap => "ml_kem_1024_encap",
            BedrockId::MlKem1024Decap => "ml_kem_1024_decap",
            BedrockId::KeyDestroyMlKem1024 => "key_destroy_ml_kem_1024/2",
            BedrockId::KeyDestroyKdfSecret => "key_destroy_kdf_secret/2",
            BedrockId::HkdfSha384DeriveAes256Gcm => "hkdf_sha384_derive_aes256gcm",
            BedrockId::HkdfSha384DeriveHmacSha384 => "hkdf_sha384_derive_hmac_sha384",
            BedrockId::HkdfSha512DeriveHmacSha512 => "hkdf_sha512_derive_hmac_sha512",
            BedrockId::HkdfSha384DeriveKdfSecret => "hkdf_sha384_derive_kdf_secret",
            BedrockId::KeyOpen(KeyAlg::MlDsa87) => "key_open_ml_dsa_87",
            BedrockId::KeyOpen(KeyAlg::Ed25519) => "key_open_ed25519",
            BedrockId::KeyOpen(KeyAlg::Aes256Gcm) => "key_open_aes_256_gcm",
            BedrockId::KeyOpen(KeyAlg::HmacSha256) => "key_open_hmac_sha256",
            BedrockId::KeyOpen(KeyAlg::HmacSha384) => "key_open_hmac_sha384",
            BedrockId::KeyOpen(KeyAlg::HmacSha512) => "key_open_hmac_sha512",
            BedrockId::KeyOpen(KeyAlg::MlKem1024) => "key_open_ml_kem_1024",
            BedrockId::KeyOpen(KeyAlg::KdfSecret) => "key_open_kdf_secret",
            BedrockId::KeyOpen(KeyAlg::EcdsaP384) => "key_open_ecdsa_p384",
            BedrockId::KeyRelease(KeyAlg::MlDsa87) => "key_release_ml_dsa_87/2",
            BedrockId::KeyRelease(KeyAlg::Ed25519) => "key_release_ed25519/2",
            BedrockId::KeyRelease(KeyAlg::Aes256Gcm) => "key_release_aes_256_gcm/2",
            BedrockId::KeyRelease(KeyAlg::HmacSha256) => "key_release_hmac_sha256/2",
            BedrockId::KeyRelease(KeyAlg::HmacSha384) => "key_release_hmac_sha384/2",
            BedrockId::KeyRelease(KeyAlg::HmacSha512) => "key_release_hmac_sha512/2",
            BedrockId::KeyRelease(KeyAlg::MlKem1024) => "key_release_ml_kem_1024/2",
            BedrockId::KeyRelease(KeyAlg::KdfSecret) => "key_release_kdf_secret/2",
            BedrockId::KeyRelease(KeyAlg::EcdsaP384) => "key_release_ecdsa_p384/2",
            BedrockId::KeygenEcdsaP384 => "keygen_ecdsa_p384",
            BedrockId::SignEcdsaP384 => "sign_ecdsa_p384",
            BedrockId::VerifyEcdsaP384 => "verify_ecdsa_p384",
            BedrockId::KeyDestroyEcdsaP384 => "key_destroy_ecdsa_p384/2",
            BedrockId::TlsAcceptWithKey => "tls_accept_with_key",
            BedrockId::UiSize => "ui_size",
            BedrockId::UiSetTitle => "ui_set_title",
            BedrockId::UiMeasureText => "ui_measure_text",
            BedrockId::UiPresent => "ui_present",
            BedrockId::UiPollEvent => "ui_poll_event",
            BedrockId::UiImageStat => "ui_image_stat",
            BedrockId::UiImageLoad => "ui_image_load",
            BedrockId::UiImageCreate => "ui_image_create",
            BedrockId::UiImageEncodePng => "ui_image_encode_png",
            BedrockId::UiImageFree => "ui_image_free",
            BedrockId::UiImageRender => "ui_image_render",
            BedrockId::UiClipboardGet => "clipboard_get",
            BedrockId::UiClipboardSet => "clipboard_set",
            BedrockId::VerifyMlDsa87Ctx => "verify_mldsa87_ctx",
            BedrockId::TrustCount => "trust_count",
            BedrockId::TrustLookup => "trust_lookup",
            BedrockId::TrustAt => "trust_at",
            BedrockId::InflateRaw => "inflate_raw",
            BedrockId::UiFontLoad => "ui_font_load",
            BedrockId::UiFontFree => "ui_font_free",
            BedrockId::UiFontMetrics => "ui_font_metrics",
            BedrockId::UiSetFullscreen => "ui_set_fullscreen",
            BedrockId::Crc32 => "crc32",
            BedrockId::UiMeasureTextFx => "ui_measure_text_fx",
            BedrockId::UiTextAdvances => "ui_text_advances",
            BedrockId::UiFontLineMetrics => "ui_font_line_metrics",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        let low = name.to_ascii_lowercase();
        for &id in Self::ALL {
            let canonical = id.name();
            if low == canonical || (!low.contains('_') && low == canonical.replace('_', "")) {
                return Some(id);
            }
        }
        None
    }

    pub fn contract_id(&self) -> &'static str {
        match self {
            BedrockId::StdoutWrite => "binaric.stdout.write/1",
            BedrockId::KvGet => "binaric.kv.get/1",
            BedrockId::KvPut => "binaric.kv.put/1",
            BedrockId::SecretGet => "binaric.secret.get/1",
            BedrockId::ClockNowMs => "binaric.clock.now_ms/1",
            BedrockId::HttpRespond => "binaric.http.respond/1",
            BedrockId::KvLookup => "binaric.kv.lookup/1",
            BedrockId::SecretEq => "binaric.secret.eq/1",
            BedrockId::MonoNowNs => "binaric.mono.now_ns/1",
            BedrockId::SleepMs => "binaric.mono.sleep_ms/1",
            BedrockId::StreamWrite => "binaric.stream.write/1",
            BedrockId::StderrWrite => "binaric.stderr.write/1",
            BedrockId::StreamRead => "binaric.stream.read/1",
            BedrockId::TraceEmit => "binaric.trace.emit/1",
            BedrockId::StreamClose => "binaric.stream.close/1",
            BedrockId::StdinClose => "binaric.stdin.close/1",
            BedrockId::StderrClose => "binaric.stderr.close/1",
            BedrockId::FsOpen => "binaric.fs.open/1",
            BedrockId::FsSubdir => "binaric.fs.subdir/1",
            BedrockId::FsRootClose => "binaric.fs.root_close/1",
            BedrockId::FsRead => "binaric.fs.read/1",
            BedrockId::FsWrite => "binaric.fs.write/1",
            BedrockId::FsSync => "binaric.fs.sync/1",
            BedrockId::FsClose => "binaric.fs.close/1",
            BedrockId::FsStat => "binaric.fs.stat/1",
            BedrockId::FsList => "binaric.fs.list/1",
            BedrockId::FsRemove => "binaric.fs.remove/1",
            BedrockId::FsRename => "binaric.fs.rename/1",
            BedrockId::FsMkdir => "binaric.fs.mkdir/1",
            BedrockId::NetResolve => "binaric.net.resolve/1",
            BedrockId::NetConnect => "binaric.net.connect/1",
            BedrockId::NetConnectTimeout => "binaric.net.connect_timeout/1",
            BedrockId::NetListen => "binaric.net.listen/1",
            BedrockId::NetAccept => "binaric.net.accept/1",
            BedrockId::NetRestrict => "binaric.net.restrict/1",
            BedrockId::NetScopedConnect => "binaric.net.scoped_connect/1",
            BedrockId::NetScopedConnectTimeout => "binaric.net.scoped_connect_timeout/1",
            BedrockId::ChanTryRecv => "binaric.chan.try_recv/1",
            BedrockId::ExitSet => "binaric.exit.set/1",
            BedrockId::Blake3 => "binaric.hash.blake3/1",
            BedrockId::SignMlDsa87Ctx => "binaric.crypto.sign_mldsa87_ctx/1",
            BedrockId::FsLock => "binaric.fs.lock/1",
            BedrockId::FsSyncDir => "binaric.fs.sync_dir/1",
            BedrockId::ConnShutdown => "binaric.net.conn_shutdown/1",
            BedrockId::ChanSendWait => "binaric.chan.send_wait/1",
            BedrockId::NetPing => "binaric.net.ping/1",
            BedrockId::NetScopedPing => "binaric.net.scoped_ping/1",
            BedrockId::NetScopedClose => "binaric.net.scoped_close/1",
            BedrockId::ConnRead => "binaric.conn.read/1",
            BedrockId::ConnWrite => "binaric.conn.write/1",
            BedrockId::ConnClose => "binaric.conn.close/1",
            BedrockId::ListenerClose => "binaric.listener.close/1",
            BedrockId::UdpSend => "binaric.udp.send/1",
            BedrockId::UdpRecv => "binaric.udp.recv/1",
            BedrockId::RandomBytes => "binaric.crypto.random_bytes/1",
            BedrockId::Sha256 => "binaric.crypto.sha256/1",
            BedrockId::KeygenMlDsa87 => "binaric.crypto.keygen_mldsa87/1",
            BedrockId::SignMlDsa87 => "binaric.crypto.sign_mldsa87/1",
            BedrockId::VerifyMlDsa87 => "binaric.crypto.verify_mldsa87/1",
            BedrockId::KeyDestroyMlDsa87 => "binaric.crypto.key_destroy_mldsa87/1",
            BedrockId::KeygenEd25519 => "binaric.crypto.keygen_ed25519/1",
            BedrockId::SignEd25519 => "binaric.crypto.sign_ed25519/1",
            BedrockId::VerifyEd25519 => "binaric.crypto.verify_ed25519/1",
            BedrockId::KeyDestroyEd25519 => "binaric.crypto.key_destroy_ed25519/1",
            BedrockId::KeygenAes256Gcm => "binaric.crypto.keygen_aes256gcm/1",
            BedrockId::AeadSealAes256Gcm => "binaric.crypto.aead_seal_aes256gcm/1",
            BedrockId::AeadOpenAes256Gcm => "binaric.crypto.aead_open_aes256gcm/1",
            BedrockId::KeyDestroyAes256Gcm => "binaric.crypto.key_destroy_aes256gcm/1",
            BedrockId::KeygenHmacSha256 => "binaric.crypto.keygen_hmac_sha256/1",
            BedrockId::HmacSha256Sign => "binaric.crypto.hmac_sha256_sign/1",
            BedrockId::HmacSha256Verify => "binaric.crypto.hmac_sha256_verify/1",
            BedrockId::KeyDestroyHmacSha256 => "binaric.crypto.key_destroy_hmac_sha256/1",
            BedrockId::OtaApply => "binaric.ota.apply/1",
            BedrockId::TlsConnect => "binaric.tls.connect/1",
            BedrockId::TlsAccept => "binaric.tls.accept/1",
            BedrockId::TlsRead => "binaric.tls.read/1",
            BedrockId::TlsWrite => "binaric.tls.write/1",
            BedrockId::TlsClose => "binaric.tls.close/1",
            BedrockId::ChanNew => "binaric.chan.new/1",
            BedrockId::TxDup => "binaric.chan.tx_dup/1",
            BedrockId::ChanSend => "binaric.chan.send/1",
            BedrockId::ChanRecv => "binaric.chan.recv/1",
            BedrockId::TxClose => "binaric.chan.tx_close/1",
            BedrockId::RxClose => "binaric.chan.rx_close/1",
            BedrockId::RxDup => "binaric.chan.rx_dup/1",
            BedrockId::EnvGet => "binaric.env.get/1",
            BedrockId::ProcSpawn => "binaric.proc.spawn/1",
            BedrockId::ChildWrite => "binaric.child.write/1",
            BedrockId::ChildCloseStdin => "binaric.child.close_stdin/1",
            BedrockId::ChildRead => "binaric.child.read/1",
            BedrockId::ChildKill => "binaric.child.kill/1",
            BedrockId::ChildWait => "binaric.child.wait/1",
            BedrockId::ChanSendAfter => "binaric.chan.send_after/1",
            BedrockId::ChanCarry(op, c) => CHAN_CARRY_NAMES[c.index()][op.index()].1,
            BedrockId::RxDupOf(c) => RX_DUP_CARRY_NAMES[c.index()].1,
            BedrockId::Total(t) => t.contract_id(),
            BedrockId::FsStatV2 => "binaric.fs.stat/2",
            BedrockId::ConnPeerAddr => "binaric.conn.peer_addr/1",
            BedrockId::GzipCompress => "binaric.compress.gzip_compress/1",
            BedrockId::GzipDecompress => "binaric.compress.gzip_decompress/1",
            BedrockId::ConnSetTimeouts => "binaric.conn.set_timeouts/1",
            BedrockId::ConnSetDeadline => "binaric.conn.set_deadline/1",
            BedrockId::ArgsCount => "binaric.args.count/1",
            BedrockId::ArgsGet => "binaric.args.get/1",
            BedrockId::Sha384 => "binaric.crypto.sha384/1",
            BedrockId::Sha512 => "binaric.crypto.sha512/1",
            BedrockId::KeygenHmacSha384 => "binaric.crypto.keygen_hmac_sha384/1",
            BedrockId::HmacSha384Sign => "binaric.crypto.hmac_sha384_sign/1",
            BedrockId::HmacSha384Verify => "binaric.crypto.hmac_sha384_verify/1",
            BedrockId::KeyDestroyHmacSha384 => "binaric.crypto.key_destroy_hmac_sha384/2",
            BedrockId::KeygenHmacSha512 => "binaric.crypto.keygen_hmac_sha512/1",
            BedrockId::HmacSha512Sign => "binaric.crypto.hmac_sha512_sign/1",
            BedrockId::HmacSha512Verify => "binaric.crypto.hmac_sha512_verify/1",
            BedrockId::KeyDestroyHmacSha512 => "binaric.crypto.key_destroy_hmac_sha512/2",
            BedrockId::KeygenMlKem1024 => "binaric.crypto.keygen_ml_kem_1024/1",
            BedrockId::MlKem1024Encap => "binaric.crypto.ml_kem_1024_encap/1",
            BedrockId::MlKem1024Decap => "binaric.crypto.ml_kem_1024_decap/1",
            BedrockId::KeyDestroyMlKem1024 => "binaric.crypto.key_destroy_ml_kem_1024/2",
            BedrockId::KeyDestroyKdfSecret => "binaric.crypto.key_destroy_kdf_secret/2",
            BedrockId::HkdfSha384DeriveAes256Gcm => "binaric.crypto.hkdf_sha384_derive_aes256gcm/1",
            BedrockId::HkdfSha384DeriveHmacSha384 => {
                "binaric.crypto.hkdf_sha384_derive_hmac_sha384/1"
            }
            BedrockId::HkdfSha512DeriveHmacSha512 => {
                "binaric.crypto.hkdf_sha512_derive_hmac_sha512/1"
            }
            BedrockId::HkdfSha384DeriveKdfSecret => {
                "binaric.crypto.hkdf_sha384_derive_kdf_secret/1"
            }
            BedrockId::KeyOpen(KeyAlg::MlDsa87) => "binaric.crypto.key_open_ml_dsa_87/1",
            BedrockId::KeyOpen(KeyAlg::Ed25519) => "binaric.crypto.key_open_ed25519/1",
            BedrockId::KeyOpen(KeyAlg::Aes256Gcm) => "binaric.crypto.key_open_aes_256_gcm/1",
            BedrockId::KeyOpen(KeyAlg::HmacSha256) => "binaric.crypto.key_open_hmac_sha256/1",
            BedrockId::KeyOpen(KeyAlg::HmacSha384) => "binaric.crypto.key_open_hmac_sha384/1",
            BedrockId::KeyOpen(KeyAlg::HmacSha512) => "binaric.crypto.key_open_hmac_sha512/1",
            BedrockId::KeyOpen(KeyAlg::MlKem1024) => "binaric.crypto.key_open_ml_kem_1024/1",
            BedrockId::KeyOpen(KeyAlg::KdfSecret) => "binaric.crypto.key_open_kdf_secret/1",
            BedrockId::KeyOpen(KeyAlg::EcdsaP384) => "binaric.crypto.key_open_ecdsa_p384/1",
            BedrockId::KeyRelease(KeyAlg::MlDsa87) => "binaric.crypto.key_release_ml_dsa_87/2",
            BedrockId::KeyRelease(KeyAlg::Ed25519) => "binaric.crypto.key_release_ed25519/2",
            BedrockId::KeyRelease(KeyAlg::Aes256Gcm) => "binaric.crypto.key_release_aes_256_gcm/2",
            BedrockId::KeyRelease(KeyAlg::HmacSha256) => "binaric.crypto.key_release_hmac_sha256/2",
            BedrockId::KeyRelease(KeyAlg::HmacSha384) => "binaric.crypto.key_release_hmac_sha384/2",
            BedrockId::KeyRelease(KeyAlg::HmacSha512) => "binaric.crypto.key_release_hmac_sha512/2",
            BedrockId::KeyRelease(KeyAlg::MlKem1024) => "binaric.crypto.key_release_ml_kem_1024/2",
            BedrockId::KeyRelease(KeyAlg::KdfSecret) => "binaric.crypto.key_release_kdf_secret/2",
            BedrockId::KeyRelease(KeyAlg::EcdsaP384) => "binaric.crypto.key_release_ecdsa_p384/2",
            BedrockId::KeygenEcdsaP384 => "binaric.crypto.keygen_ecdsa_p384/1",
            BedrockId::SignEcdsaP384 => "binaric.crypto.sign_ecdsa_p384/1",
            BedrockId::VerifyEcdsaP384 => "binaric.crypto.verify_ecdsa_p384/1",
            BedrockId::KeyDestroyEcdsaP384 => "binaric.crypto.key_destroy_ecdsa_p384/2",
            BedrockId::TlsAcceptWithKey => "binaric.net.tls_accept_with_key/1",
            BedrockId::UiSize => "binaric.ui.size/1",
            BedrockId::UiSetTitle => "binaric.ui.set_title/1",
            BedrockId::UiMeasureText => "binaric.ui.measure_text/1",
            BedrockId::UiPresent => "binaric.ui.present/1",
            BedrockId::UiPollEvent => "binaric.ui.poll_event/1",
            BedrockId::UiImageStat => "binaric.ui.image_stat/1",
            BedrockId::UiImageLoad => "binaric.ui.image_load/1",
            BedrockId::UiImageCreate => "binaric.ui.image_create/1",
            BedrockId::UiImageEncodePng => "binaric.ui.image_encode_png/1",
            BedrockId::UiImageFree => "binaric.ui.image_free/1",
            BedrockId::UiImageRender => "binaric.ui.image_render/1",
            BedrockId::UiClipboardGet => "binaric.ui.clipboard_get/1",
            BedrockId::UiClipboardSet => "binaric.ui.clipboard_set/1",
            BedrockId::VerifyMlDsa87Ctx => "binaric.crypto.verify_mldsa87_ctx/1",
            BedrockId::TrustCount => "binaric.trust.count/1",
            BedrockId::TrustLookup => "binaric.trust.lookup/1",
            BedrockId::TrustAt => "binaric.trust.at/1",
            BedrockId::InflateRaw => "binaric.compress.inflate_raw/1",
            BedrockId::UiFontLoad => "binaric.ui.font_load/1",
            BedrockId::UiFontFree => "binaric.ui.font_free/1",
            BedrockId::UiFontMetrics => "binaric.ui.font_metrics/1",
            BedrockId::UiSetFullscreen => "binaric.ui.set_fullscreen/1",
            BedrockId::Crc32 => "binaric.compress.crc32/1",
            BedrockId::UiMeasureTextFx => "binaric.ui.measure_text_fx/1",
            BedrockId::UiTextAdvances => "binaric.ui.text_advances/1",
            BedrockId::UiFontLineMetrics => "binaric.ui.font_line_metrics/1",
        }
    }

    pub fn from_contract_id(cid: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|id| id.contract_id() == cid)
    }

    pub fn cap_law(&self) -> CapLaw {
        match self {
            BedrockId::StdoutWrite
            | BedrockId::KvGet
            | BedrockId::KvPut
            | BedrockId::SecretGet
            | BedrockId::ClockNowMs
            | BedrockId::HttpRespond
            | BedrockId::KvLookup
            | BedrockId::SecretEq
            | BedrockId::MonoNowNs
            | BedrockId::SleepMs
            | BedrockId::StreamWrite
            | BedrockId::StderrWrite
            | BedrockId::StreamRead
            | BedrockId::TraceEmit
            | BedrockId::FsRead
            | BedrockId::FsWrite
            | BedrockId::FsSync
            | BedrockId::FsStat
            | BedrockId::FsStatV2
            | BedrockId::ConnPeerAddr
            | BedrockId::ConnSetTimeouts
            | BedrockId::ConnSetDeadline
            | BedrockId::ArgsCount
            | BedrockId::ArgsGet
            | BedrockId::GzipCompress
            | BedrockId::GzipDecompress
            | BedrockId::FsList
            | BedrockId::FsRemove
            | BedrockId::FsRename
            | BedrockId::FsMkdir
            | BedrockId::NetResolve
            | BedrockId::ConnRead
            | BedrockId::ConnWrite
            | BedrockId::UdpSend
            | BedrockId::UdpRecv
            | BedrockId::RandomBytes
            | BedrockId::Sha256
            | BedrockId::SignMlDsa87
            | BedrockId::VerifyMlDsa87
            | BedrockId::SignEd25519
            | BedrockId::VerifyEd25519
            | BedrockId::AeadSealAes256Gcm
            | BedrockId::AeadOpenAes256Gcm
            | BedrockId::HmacSha256Sign
            | BedrockId::HmacSha256Verify
            | BedrockId::Sha384
            | BedrockId::Sha512
            | BedrockId::HmacSha384Sign
            | BedrockId::HmacSha384Verify
            | BedrockId::HmacSha512Sign
            | BedrockId::HmacSha512Verify
            | BedrockId::OtaApply
            | BedrockId::TlsRead
            | BedrockId::TlsWrite
            | BedrockId::ChanSend
            | BedrockId::ChanSendWait
            | BedrockId::ChanRecv
            | BedrockId::ChanTryRecv
            | BedrockId::ExitSet
            | BedrockId::Blake3
            | BedrockId::SignMlDsa87Ctx
            | BedrockId::FsLock
            | BedrockId::FsSyncDir
            | BedrockId::ConnShutdown
            | BedrockId::NetPing
            | BedrockId::NetScopedPing
            | BedrockId::EnvGet
            | BedrockId::ChildWrite
            | BedrockId::ChildCloseStdin
            | BedrockId::ChildRead
            | BedrockId::ChildKill => CapLaw::Preserve,
            BedrockId::ProcSpawn => CapLaw::MintDerived {
                parent: ResourceId::Proc,
                child: Type::Cap(ResourceId::Child),
            },
            BedrockId::ChanSendAfter => CapLaw::Hand {
                keep: ResourceId::Mono,
                give: Type::Cap(ResourceId::Tx),
            },
            &BedrockId::ChanCarry(op, c) => {
                let (tx, rx) = (ResourceId::TxOf(c), ResourceId::RxOf(c));
                match op {
                    ChanCarryOp::New => CapLaw::MintDerived2 {
                        parent: ResourceId::Sched,
                        children: [tx, rx],
                    },
                    ChanCarryOp::TxDup => CapLaw::MintDerived {
                        parent: tx.clone(),
                        child: Type::Cap(tx),
                    },
                    ChanCarryOp::Send => CapLaw::Hand {
                        keep: tx,
                        give: Type::Cap(c.resource()),
                    },
                    // The success arm is `(Bytes, Cap<F>)`: copies before the child.
                    ChanCarryOp::Recv => CapLaw::MintDerived {
                        parent: rx,
                        child: Type::Cap(c.resource()),
                    },
                    ChanCarryOp::TxClose => CapLaw::Destroy { target: tx },
                    ChanCarryOp::RxClose => CapLaw::Destroy { target: rx },
                }
            }
            BedrockId::RxDupOf(c) => CapLaw::MintDerived {
                parent: ResourceId::RxOf(*c),
                child: Type::Cap(ResourceId::RxOf(*c)),
            },
            BedrockId::Total(t) => CapLaw::DestroyTotal { target: t.target() },
            // The success arm carries the exit status (a copy value), not `()`.
            BedrockId::ChildWait => CapLaw::Destroy {
                target: ResourceId::Child,
            },
            BedrockId::ChanNew => CapLaw::MintDerived2 {
                parent: ResourceId::Sched,
                children: [ResourceId::Tx, ResourceId::Rx],
            },
            BedrockId::TxDup => CapLaw::MintDerived {
                parent: ResourceId::Tx,
                child: Type::Cap(ResourceId::Tx),
            },
            BedrockId::RxDup => CapLaw::MintDerived {
                parent: ResourceId::Rx,
                child: Type::Cap(ResourceId::Rx),
            },
            BedrockId::TxClose => CapLaw::Destroy {
                target: ResourceId::Tx,
            },
            BedrockId::RxClose => CapLaw::Destroy {
                target: ResourceId::Rx,
            },
            BedrockId::TlsConnect | BedrockId::TlsAccept => CapLaw::MintDerived {
                parent: ResourceId::Conn,
                child: Type::Cap(ResourceId::Tls),
            },
            BedrockId::TlsClose => CapLaw::Destroy {
                target: ResourceId::Tls,
            },
            BedrockId::StreamClose => CapLaw::Destroy {
                target: ResourceId::Stdout,
            },
            BedrockId::StdinClose => CapLaw::Destroy {
                target: ResourceId::Stdin,
            },
            BedrockId::StderrClose => CapLaw::Destroy {
                target: ResourceId::Stderr,
            },
            BedrockId::FsRootClose => CapLaw::Destroy {
                target: ResourceId::FsRoot,
            },
            BedrockId::FsClose => CapLaw::Destroy {
                target: ResourceId::File,
            },
            BedrockId::NetScopedClose => CapLaw::Destroy {
                target: ResourceId::NetScoped,
            },
            BedrockId::ConnClose => CapLaw::Destroy {
                target: ResourceId::Conn,
            },
            BedrockId::ListenerClose => CapLaw::Destroy {
                target: ResourceId::Listener,
            },
            BedrockId::KeyDestroyMlDsa87 => CapLaw::Destroy {
                target: ResourceId::Key(KeyAlg::MlDsa87),
            },
            BedrockId::KeyDestroyEd25519 => CapLaw::Destroy {
                target: ResourceId::Key(KeyAlg::Ed25519),
            },
            BedrockId::KeyDestroyAes256Gcm => CapLaw::Destroy {
                target: ResourceId::Key(KeyAlg::Aes256Gcm),
            },
            BedrockId::KeyDestroyHmacSha256 => CapLaw::Destroy {
                target: ResourceId::Key(KeyAlg::HmacSha256),
            },
            BedrockId::FsOpen => CapLaw::MintDerived {
                parent: ResourceId::FsRoot,
                child: Type::Cap(ResourceId::File),
            },
            BedrockId::FsSubdir => CapLaw::MintDerived {
                parent: ResourceId::FsRoot,
                child: Type::Cap(ResourceId::FsRoot),
            },
            BedrockId::NetConnect | BedrockId::NetConnectTimeout => CapLaw::MintDerived {
                parent: ResourceId::Net,
                child: Type::Cap(ResourceId::Conn),
            },
            BedrockId::NetListen => CapLaw::MintDerived {
                parent: ResourceId::Net,
                child: Type::Cap(ResourceId::Listener),
            },
            BedrockId::NetAccept => CapLaw::MintDerived {
                parent: ResourceId::Listener,
                child: Type::Cap(ResourceId::Conn),
            },
            BedrockId::NetRestrict => CapLaw::MintDerived {
                parent: ResourceId::Net,
                child: Type::Cap(ResourceId::NetScoped),
            },
            BedrockId::NetScopedConnect | BedrockId::NetScopedConnectTimeout => {
                CapLaw::MintDerived {
                    parent: ResourceId::NetScoped,
                    child: Type::Cap(ResourceId::Conn),
                }
            }
            BedrockId::KeygenMlDsa87 => CapLaw::MintDerived {
                parent: ResourceId::KeyRng,
                child: Type::Cap(ResourceId::Key(KeyAlg::MlDsa87)),
            },
            BedrockId::KeygenEd25519 => CapLaw::MintDerived {
                parent: ResourceId::KeyRng,
                child: Type::Cap(ResourceId::Key(KeyAlg::Ed25519)),
            },
            BedrockId::KeygenAes256Gcm => CapLaw::MintDerived {
                parent: ResourceId::KeyRng,
                child: Type::Cap(ResourceId::Key(KeyAlg::Aes256Gcm)),
            },
            BedrockId::KeygenHmacSha256 => CapLaw::MintDerived {
                parent: ResourceId::KeyRng,
                child: Type::Cap(ResourceId::Key(KeyAlg::HmacSha256)),
            },
            BedrockId::KeygenHmacSha384 => CapLaw::MintDerived {
                parent: ResourceId::KeyRng,
                child: Type::Cap(ResourceId::Key(KeyAlg::HmacSha384)),
            },
            BedrockId::KeygenHmacSha512 => CapLaw::MintDerived {
                parent: ResourceId::KeyRng,
                child: Type::Cap(ResourceId::Key(KeyAlg::HmacSha512)),
            },
            BedrockId::KeygenMlKem1024 => CapLaw::MintDerived {
                parent: ResourceId::KeyRng,
                child: Type::Cap(ResourceId::Key(KeyAlg::MlKem1024)),
            },
            // The success arm is `(Bytes ct, Cap<Key<KdfSecret>>)`: copies before the child.
            BedrockId::MlKem1024Encap => CapLaw::MintDerived {
                parent: ResourceId::KeyRng,
                child: Type::Cap(ResourceId::Key(KeyAlg::KdfSecret)),
            },
            BedrockId::MlKem1024Decap => CapLaw::MintDerived {
                parent: ResourceId::Key(KeyAlg::MlKem1024),
                child: Type::Cap(ResourceId::Key(KeyAlg::KdfSecret)),
            },
            BedrockId::HkdfSha384DeriveAes256Gcm => CapLaw::MintDerived {
                parent: ResourceId::Key(KeyAlg::KdfSecret),
                child: Type::Cap(ResourceId::Key(KeyAlg::Aes256Gcm)),
            },
            BedrockId::HkdfSha384DeriveHmacSha384 => CapLaw::MintDerived {
                parent: ResourceId::Key(KeyAlg::KdfSecret),
                child: Type::Cap(ResourceId::Key(KeyAlg::HmacSha384)),
            },
            BedrockId::HkdfSha512DeriveHmacSha512 => CapLaw::MintDerived {
                parent: ResourceId::Key(KeyAlg::KdfSecret),
                child: Type::Cap(ResourceId::Key(KeyAlg::HmacSha512)),
            },
            BedrockId::HkdfSha384DeriveKdfSecret => CapLaw::MintDerived {
                parent: ResourceId::Key(KeyAlg::KdfSecret),
                child: Type::Cap(ResourceId::Key(KeyAlg::KdfSecret)),
            },
            BedrockId::KeyDestroyHmacSha384 => CapLaw::DestroyTotal {
                target: ResourceId::Key(KeyAlg::HmacSha384),
            },
            BedrockId::KeyDestroyHmacSha512 => CapLaw::DestroyTotal {
                target: ResourceId::Key(KeyAlg::HmacSha512),
            },
            BedrockId::KeyDestroyMlKem1024 => CapLaw::DestroyTotal {
                target: ResourceId::Key(KeyAlg::MlKem1024),
            },
            BedrockId::KeyDestroyKdfSecret => CapLaw::DestroyTotal {
                target: ResourceId::Key(KeyAlg::KdfSecret),
            },
            // v0.19b: the open's success arm is `(Cap<Key>[, Bytes pk])`: copies after the child.
            BedrockId::KeyOpen(alg) => CapLaw::MintDerived {
                parent: ResourceId::KeyStore,
                child: Type::Cap(ResourceId::Key(*alg)),
            },
            BedrockId::KeyRelease(alg) => CapLaw::DestroyTotal {
                target: ResourceId::Key(*alg),
            },
            BedrockId::KeygenEcdsaP384 => CapLaw::MintDerived {
                parent: ResourceId::KeyRng,
                child: Type::Cap(ResourceId::Key(KeyAlg::EcdsaP384)),
            },
            BedrockId::SignEcdsaP384 | BedrockId::VerifyEcdsaP384 => CapLaw::Preserve,
            BedrockId::KeyDestroyEcdsaP384 => CapLaw::DestroyTotal {
                target: ResourceId::Key(KeyAlg::EcdsaP384),
            },
            BedrockId::TlsAcceptWithKey => CapLaw::MintDerived {
                parent: ResourceId::Conn,
                child: Type::Cap(ResourceId::Tls),
            },
            BedrockId::UiSize
            | BedrockId::UiSetTitle
            | BedrockId::UiMeasureText
            | BedrockId::UiPresent
            | BedrockId::UiPollEvent
            | BedrockId::UiImageStat
            | BedrockId::UiImageLoad
            | BedrockId::UiImageCreate
            | BedrockId::UiImageEncodePng
            | BedrockId::UiImageFree
            | BedrockId::UiImageRender
            | BedrockId::UiClipboardGet
            | BedrockId::UiClipboardSet
            | BedrockId::VerifyMlDsa87Ctx
            | BedrockId::TrustCount
            | BedrockId::TrustLookup
            | BedrockId::TrustAt
            | BedrockId::InflateRaw
            | BedrockId::UiFontLoad
            | BedrockId::UiFontFree
            | BedrockId::UiFontMetrics
            | BedrockId::UiSetFullscreen
            | BedrockId::Crc32
            | BedrockId::UiMeasureTextFx
            | BedrockId::UiTextAdvances
            | BedrockId::UiFontLineMetrics => CapLaw::Preserve,
        }
    }

    pub fn input_types(&self) -> Vec<Type> {
        match self {
            BedrockId::StdoutWrite => vec![Type::Cap(ResourceId::Stdout), Type::Str],
            BedrockId::KvGet | BedrockId::KvLookup => vec![Type::Cap(ResourceId::Kv), Type::Str],
            BedrockId::KvPut => vec![Type::Cap(ResourceId::Kv), Type::Str, Type::I64],
            BedrockId::SecretGet => vec![Type::Cap(ResourceId::Secret), Type::Str],
            BedrockId::SecretEq => {
                vec![Type::Cap(ResourceId::Secret), Type::Bytes, Type::Bytes]
            }
            BedrockId::ClockNowMs => vec![Type::Cap(ResourceId::Clock)],
            BedrockId::HttpRespond => vec![Type::Cap(ResourceId::Http), Type::I64, Type::Str],
            BedrockId::MonoNowNs => vec![Type::Cap(ResourceId::Mono)],
            BedrockId::SleepMs => vec![Type::Cap(ResourceId::Mono), Type::I64],
            BedrockId::StreamWrite => vec![Type::Cap(ResourceId::Stdout), Type::Bytes],
            BedrockId::StderrWrite => vec![Type::Cap(ResourceId::Stderr), Type::Bytes],
            BedrockId::StreamRead => vec![Type::Cap(ResourceId::Stdin), Type::I64],
            BedrockId::TraceEmit => vec![Type::Cap(ResourceId::Log), Type::I64, Type::Bytes],
            BedrockId::StreamClose => vec![Type::Cap(ResourceId::Stdout)],
            BedrockId::StdinClose => vec![Type::Cap(ResourceId::Stdin)],
            BedrockId::StderrClose => vec![Type::Cap(ResourceId::Stderr)],
            BedrockId::FsOpen => vec![Type::Cap(ResourceId::FsRoot), Type::Bytes, Type::I64],
            BedrockId::FsSubdir => vec![Type::Cap(ResourceId::FsRoot), Type::Bytes],
            BedrockId::FsRootClose => vec![Type::Cap(ResourceId::FsRoot)],
            BedrockId::FsRead => vec![Type::Cap(ResourceId::File), Type::I64],
            BedrockId::FsWrite => vec![Type::Cap(ResourceId::File), Type::Bytes],
            BedrockId::FsSync => vec![Type::Cap(ResourceId::File)],
            BedrockId::FsClose => vec![Type::Cap(ResourceId::File)],
            BedrockId::FsStat => vec![Type::Cap(ResourceId::FsRoot), Type::Bytes],
            BedrockId::FsList => vec![Type::Cap(ResourceId::FsRoot), Type::Bytes],
            BedrockId::FsRemove => vec![Type::Cap(ResourceId::FsRoot), Type::Bytes],
            BedrockId::FsRename => vec![Type::Cap(ResourceId::FsRoot), Type::Bytes, Type::Bytes],
            BedrockId::FsMkdir => vec![Type::Cap(ResourceId::FsRoot), Type::Bytes],
            BedrockId::NetResolve => vec![Type::Cap(ResourceId::Dns), Type::Bytes],
            BedrockId::NetConnect => vec![Type::Cap(ResourceId::Net), Type::Bytes, Type::I64],
            BedrockId::NetConnectTimeout => vec![
                Type::Cap(ResourceId::Net),
                Type::Bytes,
                Type::I64,
                Type::I64,
            ],
            BedrockId::NetScopedConnectTimeout => vec![
                Type::Cap(ResourceId::NetScoped),
                Type::Bytes,
                Type::I64,
                Type::I64,
            ],
            BedrockId::NetListen => vec![Type::Cap(ResourceId::Net), Type::Bytes, Type::I64],
            BedrockId::NetAccept => vec![Type::Cap(ResourceId::Listener)],
            BedrockId::NetRestrict => vec![Type::Cap(ResourceId::Net), Type::Bytes],
            BedrockId::NetScopedConnect => {
                vec![Type::Cap(ResourceId::NetScoped), Type::Bytes, Type::I64]
            }
            BedrockId::NetScopedClose => vec![Type::Cap(ResourceId::NetScoped)],
            BedrockId::ConnRead => vec![Type::Cap(ResourceId::Conn), Type::I64],
            BedrockId::ConnWrite => vec![Type::Cap(ResourceId::Conn), Type::Bytes],
            BedrockId::ConnClose => vec![Type::Cap(ResourceId::Conn)],
            BedrockId::ListenerClose => vec![Type::Cap(ResourceId::Listener)],
            BedrockId::UdpSend => {
                vec![
                    Type::Cap(ResourceId::Net),
                    Type::Bytes,
                    Type::I64,
                    Type::Bytes,
                ]
            }
            BedrockId::UdpRecv => vec![
                Type::Cap(ResourceId::Net),
                Type::Bytes,
                Type::I64,
                Type::I64,
                Type::I64,
            ],
            BedrockId::RandomBytes => vec![Type::Cap(ResourceId::PublicRng), Type::I64],
            BedrockId::Sha256 => vec![Type::Bytes],
            BedrockId::KeygenMlDsa87
            | BedrockId::KeygenEd25519
            | BedrockId::KeygenAes256Gcm
            | BedrockId::KeygenHmacSha256 => vec![Type::Cap(ResourceId::KeyRng)],
            BedrockId::SignMlDsa87 => {
                vec![Type::Cap(ResourceId::Key(KeyAlg::MlDsa87)), Type::Bytes]
            }
            BedrockId::VerifyMlDsa87 | BedrockId::VerifyEd25519 => {
                vec![Type::Bytes, Type::Bytes, Type::Bytes]
            }
            BedrockId::VerifyMlDsa87Ctx => {
                vec![Type::Bytes, Type::Bytes, Type::Bytes, Type::Bytes]
            }
            BedrockId::KeyDestroyMlDsa87 => vec![Type::Cap(ResourceId::Key(KeyAlg::MlDsa87))],
            BedrockId::SignEd25519 => {
                vec![Type::Cap(ResourceId::Key(KeyAlg::Ed25519)), Type::Bytes]
            }
            BedrockId::KeyDestroyEd25519 => vec![Type::Cap(ResourceId::Key(KeyAlg::Ed25519))],
            BedrockId::AeadSealAes256Gcm => vec![
                Type::Cap(ResourceId::Key(KeyAlg::Aes256Gcm)),
                Type::Cap(ResourceId::NonceCounter),
                Type::Bytes,
                Type::Bytes,
            ],
            BedrockId::AeadOpenAes256Gcm => vec![
                Type::Cap(ResourceId::Key(KeyAlg::Aes256Gcm)),
                Type::Bytes,
                Type::Bytes,
            ],
            BedrockId::KeyDestroyAes256Gcm => {
                vec![Type::Cap(ResourceId::Key(KeyAlg::Aes256Gcm))]
            }
            BedrockId::HmacSha256Sign => {
                vec![Type::Cap(ResourceId::Key(KeyAlg::HmacSha256)), Type::Bytes]
            }
            BedrockId::HmacSha256Verify => vec![
                Type::Cap(ResourceId::Key(KeyAlg::HmacSha256)),
                Type::Bytes,
                Type::Bytes,
            ],
            BedrockId::KeyDestroyHmacSha256 => {
                vec![Type::Cap(ResourceId::Key(KeyAlg::HmacSha256))]
            }
            BedrockId::OtaApply => vec![Type::Cap(ResourceId::Ota), Type::Bytes],
            BedrockId::TlsConnect => vec![Type::Cap(ResourceId::Conn), Type::Bytes],
            BedrockId::TlsAccept => vec![Type::Cap(ResourceId::Conn)],
            BedrockId::TlsRead => vec![Type::Cap(ResourceId::Tls), Type::I64],
            BedrockId::TlsWrite => vec![Type::Cap(ResourceId::Tls), Type::Bytes],
            BedrockId::TlsClose => vec![Type::Cap(ResourceId::Tls)],
            BedrockId::ChanNew => vec![Type::Cap(ResourceId::Sched)],
            BedrockId::TxDup | BedrockId::TxClose => vec![Type::Cap(ResourceId::Tx)],
            BedrockId::ChanSend | BedrockId::ChanSendWait => {
                vec![Type::Cap(ResourceId::Tx), Type::Bytes]
            }
            BedrockId::NetPing => vec![Type::Cap(ResourceId::Net), Type::Bytes, Type::I64],
            BedrockId::NetScopedPing => {
                vec![Type::Cap(ResourceId::NetScoped), Type::Bytes, Type::I64]
            }
            BedrockId::ChanRecv
            | BedrockId::ChanTryRecv
            | BedrockId::RxClose
            | BedrockId::RxDup => {
                vec![Type::Cap(ResourceId::Rx)]
            }
            BedrockId::EnvGet => vec![Type::Cap(ResourceId::Env), Type::Bytes],
            BedrockId::ProcSpawn => vec![
                Type::Cap(ResourceId::Proc),
                Type::Bytes,
                Type::Bytes,
                Type::Bytes,
            ],
            BedrockId::ChildWrite => vec![Type::Cap(ResourceId::Child), Type::Bytes],
            BedrockId::ChildRead => vec![Type::Cap(ResourceId::Child), Type::I64],
            BedrockId::ChildCloseStdin | BedrockId::ChildKill | BedrockId::ChildWait => {
                vec![Type::Cap(ResourceId::Child)]
            }
            BedrockId::ChanSendAfter => vec![
                Type::Cap(ResourceId::Mono),
                Type::I64,
                Type::Bytes,
                Type::Cap(ResourceId::Tx),
            ],
            &BedrockId::ChanCarry(op, c) => match op {
                ChanCarryOp::New => vec![Type::Cap(ResourceId::Sched)],
                ChanCarryOp::TxDup | ChanCarryOp::TxClose => vec![Type::Cap(ResourceId::TxOf(c))],
                ChanCarryOp::Send => vec![
                    Type::Cap(ResourceId::TxOf(c)),
                    Type::Bytes,
                    Type::Cap(c.resource()),
                ],
                ChanCarryOp::Recv | ChanCarryOp::RxClose => vec![Type::Cap(ResourceId::RxOf(c))],
            },
            BedrockId::RxDupOf(c) => vec![Type::Cap(ResourceId::RxOf(*c))],
            BedrockId::Total(t) => vec![Type::Cap(t.target())],
            BedrockId::FsStatV2 => vec![Type::Cap(ResourceId::FsRoot), Type::Bytes],
            BedrockId::ConnPeerAddr => vec![Type::Cap(ResourceId::Conn)],
            BedrockId::ConnSetTimeouts => {
                vec![Type::Cap(ResourceId::Conn), Type::I64, Type::I64]
            }
            BedrockId::ConnSetDeadline => vec![Type::Cap(ResourceId::Conn), Type::I64],
            BedrockId::ExitSet => vec![Type::Cap(ResourceId::Exit), Type::I64],
            BedrockId::Blake3 => vec![Type::Bytes],
            BedrockId::SignMlDsa87Ctx => vec![
                Type::Cap(ResourceId::Key(KeyAlg::MlDsa87)),
                Type::Bytes,
                Type::Bytes,
            ],
            BedrockId::FsLock => vec![Type::Cap(ResourceId::File), Type::I64],
            BedrockId::FsSyncDir => vec![Type::Cap(ResourceId::FsRoot), Type::Bytes],
            BedrockId::ConnShutdown => vec![Type::Cap(ResourceId::Conn), Type::I64],
            BedrockId::ArgsCount => vec![Type::Cap(ResourceId::Args)],
            BedrockId::ArgsGet => vec![Type::Cap(ResourceId::Args), Type::I64],
            BedrockId::GzipCompress | BedrockId::GzipDecompress => vec![Type::Bytes, Type::I64],
            BedrockId::Sha384 | BedrockId::Sha512 => vec![Type::Bytes],
            BedrockId::KeygenHmacSha384
            | BedrockId::KeygenHmacSha512
            | BedrockId::KeygenMlKem1024 => vec![Type::Cap(ResourceId::KeyRng)],
            BedrockId::HmacSha384Sign => {
                vec![Type::Cap(ResourceId::Key(KeyAlg::HmacSha384)), Type::Bytes]
            }
            BedrockId::HmacSha512Sign => {
                vec![Type::Cap(ResourceId::Key(KeyAlg::HmacSha512)), Type::Bytes]
            }
            BedrockId::HmacSha384Verify => vec![
                Type::Cap(ResourceId::Key(KeyAlg::HmacSha384)),
                Type::Bytes,
                Type::Bytes,
            ],
            BedrockId::HmacSha512Verify => vec![
                Type::Cap(ResourceId::Key(KeyAlg::HmacSha512)),
                Type::Bytes,
                Type::Bytes,
            ],
            BedrockId::KeyDestroyHmacSha384 => vec![Type::Cap(ResourceId::Key(KeyAlg::HmacSha384))],
            BedrockId::KeyDestroyHmacSha512 => vec![Type::Cap(ResourceId::Key(KeyAlg::HmacSha512))],
            BedrockId::KeyDestroyMlKem1024 => vec![Type::Cap(ResourceId::Key(KeyAlg::MlKem1024))],
            BedrockId::KeyDestroyKdfSecret => vec![Type::Cap(ResourceId::Key(KeyAlg::KdfSecret))],
            BedrockId::MlKem1024Encap => vec![Type::Cap(ResourceId::KeyRng), Type::Bytes],
            BedrockId::MlKem1024Decap => {
                vec![Type::Cap(ResourceId::Key(KeyAlg::MlKem1024)), Type::Bytes]
            }
            BedrockId::HkdfSha384DeriveAes256Gcm
            | BedrockId::HkdfSha384DeriveHmacSha384
            | BedrockId::HkdfSha512DeriveHmacSha512
            | BedrockId::HkdfSha384DeriveKdfSecret => vec![
                Type::Cap(ResourceId::Key(KeyAlg::KdfSecret)),
                Type::Bytes,
                Type::Bytes,
            ],
            BedrockId::KeyOpen(_) => vec![Type::Cap(ResourceId::KeyStore), Type::Str],
            BedrockId::KeyRelease(alg) => vec![Type::Cap(ResourceId::Key(*alg))],
            BedrockId::KeygenEcdsaP384 => vec![Type::Cap(ResourceId::KeyRng)],
            BedrockId::SignEcdsaP384 => {
                vec![Type::Cap(ResourceId::Key(KeyAlg::EcdsaP384)), Type::Bytes]
            }
            BedrockId::VerifyEcdsaP384 => vec![Type::Bytes, Type::Bytes, Type::Bytes],
            BedrockId::KeyDestroyEcdsaP384 => {
                vec![Type::Cap(ResourceId::Key(KeyAlg::EcdsaP384))]
            }
            BedrockId::UiSize => vec![Type::Cap(ResourceId::Window)],
            BedrockId::UiSetTitle => vec![Type::Cap(ResourceId::Window), Type::Str],
            BedrockId::UiMeasureText => vec![
                Type::Cap(ResourceId::Window),
                Type::I64,
                Type::I64,
                Type::I64,
                Type::Str,
            ],
            BedrockId::UiPresent => vec![Type::Cap(ResourceId::Window), Type::Bytes],
            BedrockId::UiPollEvent => vec![Type::Cap(ResourceId::Window), Type::I64],
            BedrockId::UiImageStat => vec![Type::Cap(ResourceId::Window), Type::Bytes],
            BedrockId::UiImageLoad => vec![
                Type::Cap(ResourceId::Window),
                Type::Bytes,
                Type::I64,
                Type::I64,
            ],
            BedrockId::UiImageCreate => vec![
                Type::Cap(ResourceId::Window),
                Type::I64,
                Type::I64,
                Type::I64,
            ],
            BedrockId::UiImageEncodePng | BedrockId::UiImageFree => {
                vec![Type::Cap(ResourceId::Window), Type::I64]
            }
            BedrockId::UiImageRender => {
                vec![Type::Cap(ResourceId::Window), Type::I64, Type::Bytes]
            }
            BedrockId::UiClipboardGet => vec![Type::Cap(ResourceId::Clipboard)],
            BedrockId::UiClipboardSet => vec![Type::Cap(ResourceId::Clipboard), Type::Str],
            BedrockId::TrustCount => vec![Type::Cap(ResourceId::Trust)],
            BedrockId::TrustLookup => vec![Type::Cap(ResourceId::Trust), Type::Bytes],
            BedrockId::TrustAt => vec![Type::Cap(ResourceId::Trust), Type::I64],
            BedrockId::InflateRaw => vec![Type::Bytes, Type::I64],
            BedrockId::UiFontLoad => {
                vec![Type::Cap(ResourceId::Window), Type::Bytes, Type::I64]
            }
            BedrockId::UiFontFree => vec![Type::Cap(ResourceId::Window), Type::I64],
            BedrockId::UiFontMetrics => {
                vec![Type::Cap(ResourceId::Window), Type::I64, Type::I64]
            }
            BedrockId::UiSetFullscreen => vec![Type::Cap(ResourceId::Window), Type::Bool],
            BedrockId::Crc32 => vec![Type::Bytes],
            BedrockId::UiMeasureTextFx => vec![
                Type::Cap(ResourceId::Window),
                Type::I64,
                Type::I64,
                Type::I64,
                Type::Str,
            ],
            BedrockId::UiTextAdvances => vec![
                Type::Cap(ResourceId::Window),
                Type::I64,
                Type::I64,
                Type::Str,
            ],
            BedrockId::UiFontLineMetrics => {
                vec![Type::Cap(ResourceId::Window), Type::I64, Type::I64]
            }
            BedrockId::TlsAcceptWithKey => vec![
                Type::Cap(ResourceId::Conn),
                Type::Cap(ResourceId::Key(KeyAlg::EcdsaP384)),
                Type::Bytes,
            ],
        }
    }

    pub fn output_types(&self) -> Vec<Type> {
        let close_sum = |r| Type::Sum(vec![vec![], vec![Type::Cap(r), Type::I64]]);
        let open_sum = |r| Type::Sum(vec![vec![Type::Cap(r)], vec![Type::I64]]);
        let open_pk_sum = |r| Type::Sum(vec![vec![Type::Cap(r), Type::Bytes], vec![Type::I64]]);
        match self {
            BedrockId::StdoutWrite => vec![Type::Cap(ResourceId::Stdout)],
            BedrockId::KvGet => vec![Type::Cap(ResourceId::Kv), Type::I64],
            BedrockId::KvLookup => vec![Type::Cap(ResourceId::Kv), Type::Bool, Type::I64],
            BedrockId::KvPut => vec![Type::Cap(ResourceId::Kv)],
            BedrockId::SecretGet => vec![Type::Cap(ResourceId::Secret), Type::Str],
            BedrockId::SecretEq => vec![Type::Cap(ResourceId::Secret), Type::Bool],
            BedrockId::ClockNowMs => vec![Type::Cap(ResourceId::Clock), Type::I64],
            BedrockId::HttpRespond => vec![Type::Cap(ResourceId::Http)],
            BedrockId::MonoNowNs => vec![Type::Cap(ResourceId::Mono), Type::I64],
            BedrockId::SleepMs => vec![Type::Cap(ResourceId::Mono)],
            BedrockId::StreamWrite => vec![Type::Cap(ResourceId::Stdout), Type::Bool, Type::I64],
            BedrockId::StderrWrite => vec![Type::Cap(ResourceId::Stderr), Type::Bool, Type::I64],
            BedrockId::StreamRead => {
                vec![
                    Type::Cap(ResourceId::Stdin),
                    Type::Bool,
                    Type::Bytes,
                    Type::I64,
                ]
            }
            BedrockId::TraceEmit => vec![Type::Cap(ResourceId::Log)],
            BedrockId::StreamClose => vec![close_sum(ResourceId::Stdout)],
            BedrockId::StdinClose => vec![close_sum(ResourceId::Stdin)],
            BedrockId::StderrClose => vec![close_sum(ResourceId::Stderr)],
            BedrockId::FsOpen => vec![Type::Cap(ResourceId::FsRoot), open_sum(ResourceId::File)],
            BedrockId::FsSubdir => {
                vec![Type::Cap(ResourceId::FsRoot), open_sum(ResourceId::FsRoot)]
            }
            BedrockId::FsRootClose => vec![close_sum(ResourceId::FsRoot)],
            BedrockId::FsRead => {
                vec![
                    Type::Cap(ResourceId::File),
                    Type::Bool,
                    Type::Bytes,
                    Type::I64,
                ]
            }
            BedrockId::FsWrite => vec![Type::Cap(ResourceId::File), Type::Bool, Type::I64],
            BedrockId::FsSync => vec![Type::Cap(ResourceId::File), Type::Bool, Type::I64],
            BedrockId::FsClose => vec![close_sum(ResourceId::File)],
            BedrockId::FsStat => vec![
                Type::Cap(ResourceId::FsRoot),
                Type::Bool,
                Type::I64,
                Type::I64,
                Type::I64,
            ],
            BedrockId::FsList => {
                vec![
                    Type::Cap(ResourceId::FsRoot),
                    Type::Bool,
                    Type::Bytes,
                    Type::I64,
                ]
            }
            BedrockId::FsRemove => vec![Type::Cap(ResourceId::FsRoot), Type::Bool, Type::I64],
            BedrockId::FsRename => vec![Type::Cap(ResourceId::FsRoot), Type::Bool, Type::I64],
            BedrockId::FsMkdir => vec![Type::Cap(ResourceId::FsRoot), Type::Bool, Type::I64],
            BedrockId::NetResolve => {
                vec![
                    Type::Cap(ResourceId::Dns),
                    Type::Bool,
                    Type::Bytes,
                    Type::I64,
                ]
            }
            BedrockId::NetConnect | BedrockId::NetConnectTimeout => {
                vec![Type::Cap(ResourceId::Net), open_sum(ResourceId::Conn)]
            }
            BedrockId::NetListen => vec![
                Type::Cap(ResourceId::Net),
                Type::Sum(vec![
                    vec![Type::Cap(ResourceId::Listener), Type::I64],
                    vec![Type::I64],
                ]),
            ],
            BedrockId::NetAccept => {
                vec![Type::Cap(ResourceId::Listener), open_sum(ResourceId::Conn)]
            }
            BedrockId::NetRestrict => {
                vec![Type::Cap(ResourceId::Net), open_sum(ResourceId::NetScoped)]
            }
            BedrockId::NetScopedConnect | BedrockId::NetScopedConnectTimeout => {
                vec![Type::Cap(ResourceId::NetScoped), open_sum(ResourceId::Conn)]
            }
            BedrockId::NetScopedClose => vec![close_sum(ResourceId::NetScoped)],
            BedrockId::ConnRead => {
                vec![
                    Type::Cap(ResourceId::Conn),
                    Type::Bool,
                    Type::Bytes,
                    Type::I64,
                ]
            }
            BedrockId::ConnWrite => vec![Type::Cap(ResourceId::Conn), Type::Bool, Type::I64],
            BedrockId::ConnClose => vec![close_sum(ResourceId::Conn)],
            BedrockId::ListenerClose => vec![close_sum(ResourceId::Listener)],
            BedrockId::UdpSend => vec![Type::Cap(ResourceId::Net), Type::Bool, Type::I64],
            BedrockId::UdpRecv => vec![
                Type::Cap(ResourceId::Net),
                Type::Bool,
                Type::Bytes,
                Type::Bytes,
                Type::I64,
                Type::I64,
            ],
            BedrockId::RandomBytes => {
                vec![
                    Type::Cap(ResourceId::PublicRng),
                    Type::Bool,
                    Type::Bytes,
                    Type::I64,
                ]
            }
            BedrockId::Sha256 => vec![Type::Bytes],
            BedrockId::KeygenMlDsa87 => vec![
                Type::Cap(ResourceId::KeyRng),
                open_pk_sum(ResourceId::Key(KeyAlg::MlDsa87)),
            ],
            BedrockId::SignMlDsa87 => vec![
                Type::Cap(ResourceId::Key(KeyAlg::MlDsa87)),
                Type::Bool,
                Type::Bytes,
                Type::I64,
            ],
            BedrockId::VerifyMlDsa87 | BedrockId::VerifyEd25519 | BedrockId::VerifyMlDsa87Ctx => {
                vec![Type::Bool]
            }
            BedrockId::KeyDestroyMlDsa87 => vec![close_sum(ResourceId::Key(KeyAlg::MlDsa87))],
            BedrockId::KeygenEd25519 => vec![
                Type::Cap(ResourceId::KeyRng),
                open_pk_sum(ResourceId::Key(KeyAlg::Ed25519)),
            ],
            BedrockId::SignEd25519 => vec![
                Type::Cap(ResourceId::Key(KeyAlg::Ed25519)),
                Type::Bool,
                Type::Bytes,
                Type::I64,
            ],
            BedrockId::KeyDestroyEd25519 => vec![close_sum(ResourceId::Key(KeyAlg::Ed25519))],
            BedrockId::KeygenAes256Gcm => vec![
                Type::Cap(ResourceId::KeyRng),
                open_sum(ResourceId::Key(KeyAlg::Aes256Gcm)),
            ],
            BedrockId::AeadSealAes256Gcm => vec![
                Type::Cap(ResourceId::Key(KeyAlg::Aes256Gcm)),
                Type::Cap(ResourceId::NonceCounter),
                Type::Bool,
                Type::Bytes,
                Type::I64,
            ],
            BedrockId::AeadOpenAes256Gcm => vec![
                Type::Cap(ResourceId::Key(KeyAlg::Aes256Gcm)),
                Type::Bool,
                Type::Bytes,
                Type::I64,
            ],
            BedrockId::KeyDestroyAes256Gcm => {
                vec![close_sum(ResourceId::Key(KeyAlg::Aes256Gcm))]
            }
            BedrockId::KeygenHmacSha256 => vec![
                Type::Cap(ResourceId::KeyRng),
                open_sum(ResourceId::Key(KeyAlg::HmacSha256)),
            ],
            BedrockId::HmacSha256Sign => vec![
                Type::Cap(ResourceId::Key(KeyAlg::HmacSha256)),
                Type::Bool,
                Type::Bytes,
                Type::I64,
            ],
            BedrockId::HmacSha256Verify => {
                vec![Type::Cap(ResourceId::Key(KeyAlg::HmacSha256)), Type::Bool]
            }
            BedrockId::KeyDestroyHmacSha256 => {
                vec![close_sum(ResourceId::Key(KeyAlg::HmacSha256))]
            }
            BedrockId::OtaApply => vec![Type::Cap(ResourceId::Ota), Type::Bool, Type::I64],
            BedrockId::TlsConnect | BedrockId::TlsAccept => {
                vec![Type::Cap(ResourceId::Conn), open_sum(ResourceId::Tls)]
            }
            BedrockId::TlsRead => vec![
                Type::Cap(ResourceId::Tls),
                Type::Bool,
                Type::Bytes,
                Type::I64,
            ],
            BedrockId::TlsWrite => vec![Type::Cap(ResourceId::Tls), Type::Bool, Type::I64],
            BedrockId::TlsClose => vec![close_sum(ResourceId::Tls)],
            BedrockId::ChanNew => vec![
                Type::Cap(ResourceId::Sched),
                Type::Sum(vec![
                    vec![Type::Cap(ResourceId::Tx), Type::Cap(ResourceId::Rx)],
                    vec![Type::I64],
                ]),
            ],
            BedrockId::TxDup => vec![Type::Cap(ResourceId::Tx), open_sum(ResourceId::Tx)],
            BedrockId::ChanSend | BedrockId::ChanSendWait => {
                vec![Type::Cap(ResourceId::Tx), Type::Bool, Type::I64]
            }
            BedrockId::NetPing => {
                vec![Type::Cap(ResourceId::Net), Type::Bool, Type::I64, Type::I64]
            }
            BedrockId::NetScopedPing => vec![
                Type::Cap(ResourceId::NetScoped),
                Type::Bool,
                Type::I64,
                Type::I64,
            ],
            BedrockId::ChanRecv | BedrockId::ChanTryRecv => vec![
                Type::Cap(ResourceId::Rx),
                Type::Bool,
                Type::Bytes,
                Type::I64,
            ],
            BedrockId::TxClose => vec![close_sum(ResourceId::Tx)],
            BedrockId::RxClose => vec![close_sum(ResourceId::Rx)],
            BedrockId::RxDup => vec![Type::Cap(ResourceId::Rx), open_sum(ResourceId::Rx)],
            BedrockId::EnvGet => vec![Type::Cap(ResourceId::Env), Type::Bool, Type::Bytes],
            BedrockId::ProcSpawn => vec![Type::Cap(ResourceId::Proc), open_sum(ResourceId::Child)],
            BedrockId::ChildWrite | BedrockId::ChildCloseStdin | BedrockId::ChildKill => {
                vec![Type::Cap(ResourceId::Child), Type::Bool, Type::I64]
            }
            BedrockId::ChildRead => vec![
                Type::Cap(ResourceId::Child),
                Type::Bool,
                Type::Bytes,
                Type::I64,
            ],
            BedrockId::ChildWait => vec![child_wait_sum()],
            BedrockId::ChanSendAfter => {
                vec![
                    Type::Cap(ResourceId::Mono),
                    hand_sum(Type::Cap(ResourceId::Tx)),
                ]
            }
            &BedrockId::ChanCarry(op, c) => {
                let (tx, rx) = (ResourceId::TxOf(c), ResourceId::RxOf(c));
                match op {
                    ChanCarryOp::New => vec![
                        Type::Cap(ResourceId::Sched),
                        Type::Sum(vec![vec![Type::Cap(tx), Type::Cap(rx)], vec![Type::I64]]),
                    ],
                    ChanCarryOp::TxDup => vec![Type::Cap(tx.clone()), open_sum(tx)],
                    ChanCarryOp::Send => vec![Type::Cap(tx), hand_sum(Type::Cap(c.resource()))],
                    ChanCarryOp::Recv => vec![Type::Cap(rx), carry_recv_sum(c)],
                    ChanCarryOp::TxClose => vec![close_sum(tx)],
                    ChanCarryOp::RxClose => vec![close_sum(rx)],
                }
            }
            BedrockId::RxDupOf(c) => vec![
                Type::Cap(ResourceId::RxOf(*c)),
                open_sum(ResourceId::RxOf(*c)),
            ],
            BedrockId::Total(_) => vec![Type::Bool, Type::I64],
            BedrockId::FsStatV2 => vec![
                Type::Cap(ResourceId::FsRoot),
                Type::Bool,
                Type::I64,
                Type::I64,
                Type::I64,
                Type::I64,
            ],
            BedrockId::ConnPeerAddr => vec![
                Type::Cap(ResourceId::Conn),
                Type::Bool,
                Type::Bytes,
                Type::I64,
                Type::I64,
            ],
            BedrockId::GzipCompress | BedrockId::GzipDecompress => {
                vec![Type::Bool, Type::Bytes, Type::I64]
            }
            BedrockId::ConnSetTimeouts | BedrockId::ConnSetDeadline => {
                vec![Type::Cap(ResourceId::Conn), Type::Bool, Type::I64]
            }
            BedrockId::ExitSet => vec![Type::Cap(ResourceId::Exit), Type::Bool, Type::I64],
            BedrockId::Blake3 => vec![Type::Bytes],
            BedrockId::SignMlDsa87Ctx => vec![
                Type::Cap(ResourceId::Key(KeyAlg::MlDsa87)),
                Type::Bool,
                Type::Bytes,
                Type::I64,
            ],
            BedrockId::FsLock => vec![Type::Cap(ResourceId::File), Type::Bool, Type::I64],
            BedrockId::FsSyncDir => vec![Type::Cap(ResourceId::FsRoot), Type::Bool, Type::I64],
            BedrockId::ConnShutdown => vec![Type::Cap(ResourceId::Conn), Type::Bool, Type::I64],
            BedrockId::ArgsCount => vec![Type::Cap(ResourceId::Args), Type::I64],
            BedrockId::ArgsGet => vec![Type::Cap(ResourceId::Args), Type::Bool, Type::Bytes],
            BedrockId::Sha384 | BedrockId::Sha512 => vec![Type::Bytes],
            BedrockId::KeygenHmacSha384 => vec![
                Type::Cap(ResourceId::KeyRng),
                open_sum(ResourceId::Key(KeyAlg::HmacSha384)),
            ],
            BedrockId::KeygenHmacSha512 => vec![
                Type::Cap(ResourceId::KeyRng),
                open_sum(ResourceId::Key(KeyAlg::HmacSha512)),
            ],
            BedrockId::HmacSha384Sign => vec![
                Type::Cap(ResourceId::Key(KeyAlg::HmacSha384)),
                Type::Bool,
                Type::Bytes,
                Type::I64,
            ],
            BedrockId::HmacSha512Sign => vec![
                Type::Cap(ResourceId::Key(KeyAlg::HmacSha512)),
                Type::Bool,
                Type::Bytes,
                Type::I64,
            ],
            BedrockId::HmacSha384Verify => {
                vec![Type::Cap(ResourceId::Key(KeyAlg::HmacSha384)), Type::Bool]
            }
            BedrockId::HmacSha512Verify => {
                vec![Type::Cap(ResourceId::Key(KeyAlg::HmacSha512)), Type::Bool]
            }
            BedrockId::KeyDestroyHmacSha384
            | BedrockId::KeyDestroyHmacSha512
            | BedrockId::KeyDestroyMlKem1024
            | BedrockId::KeyDestroyKdfSecret => vec![Type::Bool, Type::I64],
            BedrockId::KeygenMlKem1024 => vec![
                Type::Cap(ResourceId::KeyRng),
                open_pk_sum(ResourceId::Key(KeyAlg::MlKem1024)),
            ],
            BedrockId::MlKem1024Encap => vec![
                Type::Cap(ResourceId::KeyRng),
                Type::Sum(vec![
                    vec![Type::Bytes, Type::Cap(ResourceId::Key(KeyAlg::KdfSecret))],
                    vec![Type::I64],
                ]),
            ],
            BedrockId::MlKem1024Decap => vec![
                Type::Cap(ResourceId::Key(KeyAlg::MlKem1024)),
                open_sum(ResourceId::Key(KeyAlg::KdfSecret)),
            ],
            BedrockId::HkdfSha384DeriveAes256Gcm => vec![
                Type::Cap(ResourceId::Key(KeyAlg::KdfSecret)),
                open_sum(ResourceId::Key(KeyAlg::Aes256Gcm)),
            ],
            BedrockId::HkdfSha384DeriveHmacSha384 => vec![
                Type::Cap(ResourceId::Key(KeyAlg::KdfSecret)),
                open_sum(ResourceId::Key(KeyAlg::HmacSha384)),
            ],
            BedrockId::HkdfSha512DeriveHmacSha512 => vec![
                Type::Cap(ResourceId::Key(KeyAlg::KdfSecret)),
                open_sum(ResourceId::Key(KeyAlg::HmacSha512)),
            ],
            BedrockId::HkdfSha384DeriveKdfSecret => vec![
                Type::Cap(ResourceId::Key(KeyAlg::KdfSecret)),
                open_sum(ResourceId::Key(KeyAlg::KdfSecret)),
            ],
            BedrockId::KeyOpen(alg) => vec![
                Type::Cap(ResourceId::KeyStore),
                if alg.is_asymmetric() {
                    open_pk_sum(ResourceId::Key(*alg))
                } else {
                    open_sum(ResourceId::Key(*alg))
                },
            ],
            BedrockId::KeyRelease(_) => vec![Type::Bool, Type::I64],
            BedrockId::KeygenEcdsaP384 => vec![
                Type::Cap(ResourceId::KeyRng),
                open_pk_sum(ResourceId::Key(KeyAlg::EcdsaP384)),
            ],
            BedrockId::SignEcdsaP384 => vec![
                Type::Cap(ResourceId::Key(KeyAlg::EcdsaP384)),
                Type::Bool,
                Type::Bytes,
                Type::I64,
            ],
            BedrockId::VerifyEcdsaP384 => vec![Type::Bool],
            BedrockId::KeyDestroyEcdsaP384 => vec![Type::Bool, Type::I64],
            BedrockId::UiSize => vec![
                Type::Cap(ResourceId::Window),
                Type::I64,
                Type::I64,
                Type::I64,
            ],
            BedrockId::UiSetTitle | BedrockId::UiPresent => {
                vec![Type::Cap(ResourceId::Window), Type::Bool, Type::I64]
            }
            BedrockId::UiMeasureText => {
                vec![Type::Cap(ResourceId::Window), Type::I64, Type::I64]
            }
            BedrockId::UiPollEvent => vec![
                Type::Cap(ResourceId::Window),
                Type::I64,
                Type::I64,
                Type::I64,
                Type::I64,
                Type::Str,
            ],
            BedrockId::UiImageStat => vec![
                Type::Cap(ResourceId::Window),
                Type::Bool,
                Type::I64,
                Type::I64,
                Type::I64,
                Type::I64,
                Type::I64,
            ],
            BedrockId::UiImageLoad => vec![
                Type::Cap(ResourceId::Window),
                Type::I64,
                Type::I64,
                Type::I64,
                Type::I64,
            ],
            BedrockId::UiImageCreate => {
                vec![Type::Cap(ResourceId::Window), Type::I64, Type::I64]
            }
            BedrockId::UiImageEncodePng => vec![
                Type::Cap(ResourceId::Window),
                Type::Bool,
                Type::Bytes,
                Type::I64,
            ],
            BedrockId::UiImageFree
            | BedrockId::UiImageRender
            | BedrockId::UiFontFree
            | BedrockId::UiSetFullscreen => {
                vec![Type::Cap(ResourceId::Window), Type::Bool, Type::I64]
            }
            BedrockId::InflateRaw => vec![Type::Bool, Type::Bytes, Type::I64],
            BedrockId::UiFontLoad => {
                vec![Type::Cap(ResourceId::Window), Type::I64, Type::I64]
            }
            BedrockId::UiFontMetrics => vec![
                Type::Cap(ResourceId::Window),
                Type::Bool,
                Type::I64,
                Type::I64,
                Type::I64,
                Type::I64,
                Type::I64,
                Type::I64,
            ],
            BedrockId::Crc32 => vec![Type::I64],
            BedrockId::UiMeasureTextFx => {
                vec![Type::Cap(ResourceId::Window), Type::I64, Type::I64]
            }
            BedrockId::UiTextAdvances => vec![
                Type::Cap(ResourceId::Window),
                Type::Bool,
                Type::Bytes,
                Type::I64,
            ],
            BedrockId::UiFontLineMetrics => vec![
                Type::Cap(ResourceId::Window),
                Type::Bool,
                Type::I64,
                Type::I64,
                Type::I64,
                Type::I64,
                Type::I64,
            ],
            BedrockId::UiClipboardGet => vec![
                Type::Cap(ResourceId::Clipboard),
                Type::Bool,
                Type::Str,
                Type::I64,
            ],
            BedrockId::UiClipboardSet => {
                vec![Type::Cap(ResourceId::Clipboard), Type::Bool, Type::I64]
            }
            BedrockId::TrustCount => vec![Type::Cap(ResourceId::Trust), Type::I64],
            BedrockId::TrustLookup => vec![
                Type::Cap(ResourceId::Trust),
                Type::Bool,
                Type::I64,
                Type::Bytes,
                Type::Str,
                Type::Str,
                Type::I64,
            ],
            BedrockId::TrustAt => vec![
                Type::Cap(ResourceId::Trust),
                Type::Bool,
                Type::I64,
                Type::Bytes,
                Type::Bytes,
                Type::Str,
                Type::Str,
                Type::I64,
            ],
            BedrockId::TlsAcceptWithKey => vec![
                Type::Cap(ResourceId::Conn),
                Type::Cap(ResourceId::Key(KeyAlg::EcdsaP384)),
                open_sum(ResourceId::Tls),
            ],
        }
    }

    pub fn effect(&self) -> EffectMask {
        match self {
            BedrockId::StdoutWrite
            | BedrockId::StreamWrite
            | BedrockId::StderrWrite
            | BedrockId::StreamRead
            | BedrockId::TraceEmit
            | BedrockId::StreamClose
            | BedrockId::StdinClose
            | BedrockId::StderrClose
            | BedrockId::ExitSet
            | BedrockId::ArgsCount
            | BedrockId::ArgsGet => EffectMask::IO,
            BedrockId::KvGet | BedrockId::KvPut | BedrockId::KvLookup => EffectMask::KV,
            BedrockId::SecretGet | BedrockId::SecretEq => EffectMask::SECRET,
            BedrockId::ClockNowMs | BedrockId::MonoNowNs | BedrockId::SleepMs => EffectMask::CLOCK,
            BedrockId::HttpRespond => EffectMask::HTTP,
            BedrockId::FsOpen
            | BedrockId::FsSubdir
            | BedrockId::FsRootClose
            | BedrockId::FsRead
            | BedrockId::FsWrite
            | BedrockId::FsSync
            | BedrockId::FsClose
            | BedrockId::FsStat
            | BedrockId::FsStatV2
            | BedrockId::FsList
            | BedrockId::FsRemove
            | BedrockId::FsRename
            | BedrockId::FsLock
            | BedrockId::FsSyncDir
            | BedrockId::FsMkdir => EffectMask::FS,
            BedrockId::NetResolve
            | BedrockId::NetConnect
            | BedrockId::NetConnectTimeout
            | BedrockId::NetListen
            | BedrockId::NetAccept
            | BedrockId::NetRestrict
            | BedrockId::NetScopedConnect
            | BedrockId::NetScopedConnectTimeout
            | BedrockId::NetPing
            | BedrockId::NetScopedPing
            | BedrockId::NetScopedClose
            | BedrockId::ConnRead
            | BedrockId::ConnWrite
            | BedrockId::ConnClose
            | BedrockId::ConnPeerAddr
            | BedrockId::ConnSetTimeouts
            | BedrockId::ConnSetDeadline
            | BedrockId::ConnShutdown
            | BedrockId::ListenerClose
            | BedrockId::UdpSend
            | BedrockId::UdpRecv => EffectMask::NET,
            BedrockId::RandomBytes
            | BedrockId::Sha256
            | BedrockId::KeygenMlDsa87
            | BedrockId::SignMlDsa87
            | BedrockId::SignMlDsa87Ctx
            | BedrockId::VerifyMlDsa87
            | BedrockId::VerifyMlDsa87Ctx
            | BedrockId::KeyDestroyMlDsa87
            | BedrockId::KeygenEd25519
            | BedrockId::SignEd25519
            | BedrockId::VerifyEd25519
            | BedrockId::KeyDestroyEd25519
            | BedrockId::KeygenAes256Gcm
            | BedrockId::AeadSealAes256Gcm
            | BedrockId::AeadOpenAes256Gcm
            | BedrockId::KeyDestroyAes256Gcm
            | BedrockId::KeygenHmacSha256
            | BedrockId::HmacSha256Sign
            | BedrockId::HmacSha256Verify
            | BedrockId::KeyDestroyHmacSha256
            | BedrockId::Sha384
            | BedrockId::Sha512
            | BedrockId::KeygenHmacSha384
            | BedrockId::HmacSha384Sign
            | BedrockId::HmacSha384Verify
            | BedrockId::KeyDestroyHmacSha384
            | BedrockId::KeygenHmacSha512
            | BedrockId::HmacSha512Sign
            | BedrockId::HmacSha512Verify
            | BedrockId::KeyDestroyHmacSha512
            | BedrockId::KeygenMlKem1024
            | BedrockId::MlKem1024Encap
            | BedrockId::MlKem1024Decap
            | BedrockId::KeyDestroyMlKem1024
            | BedrockId::KeyDestroyKdfSecret
            | BedrockId::HkdfSha384DeriveAes256Gcm
            | BedrockId::HkdfSha384DeriveHmacSha384
            | BedrockId::HkdfSha512DeriveHmacSha512
            | BedrockId::HkdfSha384DeriveKdfSecret
            | BedrockId::KeyOpen(_)
            | BedrockId::KeyRelease(_)
            | BedrockId::KeygenEcdsaP384
            | BedrockId::SignEcdsaP384
            | BedrockId::VerifyEcdsaP384
            | BedrockId::KeyDestroyEcdsaP384 => EffectMask::CRYPTO,
            BedrockId::OtaApply => EffectMask::HW,
            // Sealed TLS: network I/O and cryptography both.
            BedrockId::TlsConnect
            | BedrockId::TlsAccept
            | BedrockId::TlsAcceptWithKey
            | BedrockId::TlsRead
            | BedrockId::TlsWrite
            | BedrockId::TlsClose => EffectMask(EffectMask::NET.0 | EffectMask::CRYPTO.0),
            // v0.9b channels.
            BedrockId::ChanNew
            | BedrockId::TxDup
            | BedrockId::ChanSend
            | BedrockId::ChanSendWait
            | BedrockId::ChanRecv
            | BedrockId::ChanTryRecv
            | BedrockId::TxClose
            | BedrockId::RxClose
            | BedrockId::RxDup => EffectMask::SCHED,
            // v0.10 environment and processes.
            BedrockId::EnvGet => EffectMask::ENV,
            BedrockId::UiSize
            | BedrockId::UiSetTitle
            | BedrockId::UiMeasureText
            | BedrockId::UiPresent
            | BedrockId::UiPollEvent
            | BedrockId::UiImageStat
            | BedrockId::UiImageLoad
            | BedrockId::UiImageCreate
            | BedrockId::UiImageEncodePng
            | BedrockId::UiImageFree
            | BedrockId::UiImageRender
            | BedrockId::UiFontLoad
            | BedrockId::UiFontFree
            | BedrockId::UiFontMetrics
            | BedrockId::UiSetFullscreen
            | BedrockId::UiMeasureTextFx
            | BedrockId::UiTextAdvances
            | BedrockId::UiFontLineMetrics => EffectMask::UI,
            BedrockId::UiClipboardGet | BedrockId::UiClipboardSet => EffectMask::CLIPBOARD,
            BedrockId::TrustCount | BedrockId::TrustLookup | BedrockId::TrustAt => {
                EffectMask::TRUST
            }
            BedrockId::ProcSpawn
            | BedrockId::ChildWrite
            | BedrockId::ChildCloseStdin
            | BedrockId::ChildRead
            | BedrockId::ChildKill
            | BedrockId::ChildWait => EffectMask::PROC,
            // v0.11: a timer observes time, as `sleep_ms` does.
            BedrockId::ChanSendAfter => EffectMask(EffectMask::SCHED.0 | EffectMask::CLOCK.0),
            BedrockId::ChanCarry(..) | BedrockId::RxDupOf(..) => EffectMask::SCHED,
            // v0.15: a total destructor has the effects of its `/1` contract.
            BedrockId::Total(t) => t.base().effect(),
            // v0.16: compression is pure computation over its inputs.
            BedrockId::GzipCompress
            | BedrockId::GzipDecompress
            | BedrockId::InflateRaw
            | BedrockId::Crc32
            | BedrockId::Blake3 => EffectMask::PURE,
        }
    }

    /// `true` when the CNSA 2.0 profile (`--profile cnsa-2.0`, SEALED_KEYS_v0.19.md section 4.4)
    /// rejects this contract: any `binaric.crypto.*` contract outside the CNSA 2.0 allowlist
    /// (today every contract touching `sha256`, `hmac_sha256` or `ed25519`: digest, `keygen_*`,
    /// sign / verify, legacy `key_destroy_*`, `key_destroy_*/2`, `key_open_*`,
    /// `key_release_*/2`). Non-crypto contracts are admitted. This is the single predicate behind `cloud audit`, `bundle verify`,
    /// `project check` and `run`.
    pub fn cnsa2_rejects(&self) -> bool {
        cnsa2_rejects_contract(self.contract_id())
    }

    /// Asserts per-contract capability law compliance on every Bedrock contract.
    pub fn verify_cap_law(&self) {
        let inputs = self.input_types();
        let outputs = self.output_types();
        verify_cap_law_impl(
            &format!("BedrockId::{self:?}"),
            self.cap_law(),
            &inputs,
            &outputs,
        );
    }

    pub fn assert_conserves_caps(&self) {
        self.verify_cap_law();
    }
}

/// The CNSA 2.0 classification of a contract id (see [`BedrockId::cnsa2_rejects`]). This is an
/// ALLOWLIST over `binaric.crypto.*`: a crypto contract is admitted only if it belongs to a CNSA
/// 2.0 family (SHA-384/512, HMAC-SHA-384/512, ML-DSA-87, ML-KEM-1024, KDF secrets / HKDF-SHA-384/512,
/// AES-256-GCM, `random_bytes`) and names no legacy primitive. Anything else under
/// `binaric.crypto.` (today `sha256`, `hmac_sha256*`, `ed25519*`, `ecdsa_p384*`; tomorrow any new non-CNSA
/// algorithm) is rejected, so the profile fails closed. Non-crypto contracts are out of scope
/// (TLS negotiation is governed by the host rustls policy, SEALED_KEYS_v0.19.md section 4.4).
pub fn cnsa2_rejects_contract(contract_id: &str) -> bool {
    const CNSA2_FAMILIES: &[&str] = &[
        "sha384",
        "sha512",
        "mldsa87",
        "ml_dsa_87",
        "ml_kem_1024",
        "kdf_secret",
        "aes256gcm",
        "aes_256_gcm",
        "random_bytes",
    ];
    const LEGACY: &[&str] = &["sha256", "ed25519"];
    // v0.20a: `tls_accept_with_key` lives under `binaric.net.*` (outside the crypto allowlist
    // scope) but its key type is ECDSA P-384, which is not a CNSA 2.0 algorithm: reject it by
    // name so the profile cannot be bypassed through the TLS door.
    if contract_id == "binaric.net.tls_accept_with_key/1" {
        return true;
    }
    let Some(name) = contract_id.strip_prefix("binaric.crypto.") else {
        return false;
    };
    LEGACY.iter().any(|l| name.contains(l)) || !CNSA2_FAMILIES.iter().any(|f| name.contains(f))
}

/// Asserts the shared capability-law invariants for one contract (`name` is a debug label).
fn verify_cap_law_impl(name: &str, law: CapLaw, inputs: &[Type], outputs: &[Type]) {
    match law {
        CapLaw::Preserve => {
            assert!(
                !inputs
                    .iter()
                    .any(|t| matches!(t, Type::Sum(_)) && t.is_linear()),
                "Preserve {name} cannot accept linear sum inputs"
            );
            assert!(
                !outputs
                    .iter()
                    .any(|t| matches!(t, Type::Sum(_)) && t.is_linear()),
                "Preserve {name} cannot return linear sum outputs"
            );
            assert_eq!(
                Program::linear_multiset(inputs),
                Program::linear_multiset(outputs),
                "Preserve {name} violates cap conservation"
            );
        }
        CapLaw::MintDerived { parent, child } => {
            assert!(
                inputs.contains(&Type::Cap(parent.clone())),
                "MintDerived {name} missing parent {parent:?} in inputs"
            );
            assert!(
                !inputs
                    .iter()
                    .any(|t| matches!(t, Type::Sum(_)) && t.is_linear()),
                "MintDerived {name} cannot accept linear sum inputs"
            );
            // The minted child is the only added capability: outputs == inputs + child.
            let mut want_outputs = Program::linear_multiset(inputs);
            for (res, n) in Program::linear_multiset(std::slice::from_ref(&child)) {
                *want_outputs.entry(res).or_insert(0) += n;
            }
            assert_eq!(
                Program::linear_multiset(outputs),
                want_outputs,
                "MintDerived {name} must fork and return parent cap, minting {child:?}"
            );
            let linear_sums: Vec<&Vec<Vec<Type>>> = outputs
                .iter()
                .filter_map(|t| match t {
                    Type::Sum(v) if t.is_linear() => Some(v),
                    _ => None,
                })
                .collect();
            assert_eq!(
                linear_sums.len(),
                1,
                "MintDerived {name} must return exactly one linear Sum"
            );
            let variants = linear_sums[0];
            assert_eq!(
                variants.len(),
                2,
                "MintDerived {name} sum must have 2 variants"
            );
            // The success arm is the child plus copy values on either side (`keygen`'s
            // public key after it, v0.11 `chan_recv_F`'s message bytes before it). With
            // `child` widened to a `Type` (v0.13), the multiset check is recursive: a
            // linear `Sum` child contributes the union of its arms.
            assert_eq!(
                Program::linear_multiset(&variants[0]),
                Program::linear_multiset(std::slice::from_ref(&child)),
                "MintDerived {name} success arm must contain {child:?}"
            );
            assert_eq!(
                variants[0].iter().filter(|t| t.is_linear()).count(),
                usize::from(child.is_linear()),
                "MintDerived {name} success arm may hold only copies besides {child:?}"
            );
            assert!(
                variants[1].iter().all(|t| !t.is_linear()),
                "MintDerived {name} failure arm must not return any cap"
            );
        }
        CapLaw::MintDerived2 { parent, children } => {
            assert!(
                inputs.contains(&Type::Cap(parent.clone())),
                "MintDerived2 {name} missing parent {parent:?} in inputs"
            );
            assert!(
                !inputs
                    .iter()
                    .any(|t| matches!(t, Type::Sum(_)) && t.is_linear()),
                "MintDerived2 {name} cannot accept linear sum inputs"
            );
            // The two minted children are the only added capabilities.
            let mut want_outputs = Program::linear_multiset(inputs);
            for child in [children[0].clone(), children[1].clone()] {
                *want_outputs.entry(child).or_insert(0) += 1;
            }
            assert_eq!(
                Program::linear_multiset(outputs),
                want_outputs,
                "MintDerived2 {name} must fork and return parent cap, minting {children:?}"
            );
            let linear_sums: Vec<&Vec<Vec<Type>>> = outputs
                .iter()
                .filter_map(|t| match t {
                    Type::Sum(v) if t.is_linear() => Some(v),
                    _ => None,
                })
                .collect();
            assert_eq!(
                linear_sums.len(),
                1,
                "MintDerived2 {name} must return exactly one linear Sum"
            );
            let variants = linear_sums[0];
            assert_eq!(
                variants.len(),
                2,
                "MintDerived2 {name} sum must have 2 variants"
            );
            assert_eq!(
                variants[0],
                vec![
                    Type::Cap(children[0].clone()),
                    Type::Cap(children[1].clone())
                ],
                "MintDerived2 {name} success arm must be exactly {children:?}"
            );
            assert!(
                variants[1].iter().all(|t| !t.is_linear()),
                "MintDerived2 {name} failure arm must not return any cap"
            );
        }
        CapLaw::Destroy { target } => {
            assert_eq!(
                inputs,
                vec![Type::Cap(target.clone())],
                "Destroy {name} inputs must be [Cap({target:?})]"
            );
            // The success arm may carry copy values (v0.10 `child_wait`: the exit
            // status); the cap is gone either way, so it must hold nothing linear.
            let [Type::Sum(variants)] = outputs else {
                panic!("Destroy {name} must return exactly one Sum");
            };
            assert_eq!(variants.len(), 2, "Destroy {name} sum must have 2 variants");
            assert!(
                variants[0].iter().all(|t| !t.is_linear()),
                "Destroy {name} success arm must hold only copy values"
            );
            assert_eq!(
                variants[1],
                vec![Type::Cap(target.clone()), Type::I64],
                "Destroy {name} failure arm must be (Cap({target:?}), I64)"
            );
        }
        CapLaw::DestroyTotal { target } => {
            assert_eq!(
                inputs,
                vec![Type::Cap(target.clone())],
                "DestroyTotal {name} inputs must be [Cap({target:?})]"
            );
            assert_eq!(
                outputs,
                vec![Type::Bool, Type::I64],
                "DestroyTotal {name} outputs must be exactly [Bool ok, I64 err]"
            );
        }
        CapLaw::Hand { keep, give } => {
            let n = inputs.len();
            assert!(
                n >= 2
                    && inputs[0] == Type::Cap(keep.clone())
                    && inputs[n - 1] == give.clone()
                    && inputs[1..n - 1].iter().all(|t| !t.is_linear()),
                "Hand {name} inputs must be (Cap({keep:?}), copies..., {give:?})"
            );
            assert_eq!(
                outputs,
                vec![Type::Cap(keep.clone()), hand_sum(give.clone())],
                "Hand {name} outputs must be (Cap({keep:?}), Sum[(), ({give:?}, I64)])"
            );
        }
    }
}

/// Asserts a v0.13 typed-channel op's capability law (BEDROCK_CONTRACTS.md §6).
pub fn verify_chan_typed_cap_law(op: ChanTypedOp, msg_ty: &Type) {
    let inputs = chan_typed_input_types(op, msg_ty);
    let outputs = chan_typed_output_types(op, msg_ty);
    verify_cap_law_impl(
        &format!("ChanTyped({op:?}, {msg_ty:?})"),
        chan_typed_cap_law(op, msg_ty),
        &inputs,
        &outputs,
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SrcPort {
    RegionArg(RegionId, u16),
    NodeOut(NodeId, u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DstPort {
    NodeIn(NodeId, u16),
    RegionResult(RegionId, u16),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeKind {
    Const(Lit),
    PrimOp(PrimOp),
    BedrockCall(BedrockId),
    PeriphCall {
        op: PeriphOp,
        param: u16,
    },
    Call {
        target: SubgraphHash,
        arg_types: Vec<Type>,
        result_types: Vec<Type>,
        effects: EffectMask,
    },
    Gamma {
        branches: [RegionId; 2],
        forwarded_types: Vec<Type>,
        output_types: Vec<Type>,
    },
    Theta {
        body: RegionId,
        loop_types: Vec<Type>,
    },
    Inject {
        variants: Vec<Vec<Type>>,
        tag: u16,
    },
    Match {
        variants: Vec<Vec<Type>>,
        arms: Vec<RegionId>,
        forwarded_types: Vec<Type>,
        output_types: Vec<Type>,
    },
    /// v0.9a structured fork-join. Branch `i` is a region with `branch_inputs[i]` as arguments
    /// and `branch_outputs[i]` as results; the node's inputs are the concatenation of
    /// `branch_inputs` (branch 0 first) and its outputs the concatenation of `branch_outputs`.
    /// Branches are unordered and may run at the same time; every input port belongs to exactly
    /// one branch, so linearity alone partitions capabilities between branches.
    Par {
        branches: Vec<RegionId>,
        branch_inputs: Vec<Vec<Type>>,
        branch_outputs: Vec<Vec<Type>>,
    },
    /// v0.9b detached task: starts the subgraph `target` on `arg_types`. Inputs are
    /// `Cap<Sched>` then `arg_types`; outputs are `Cap<Sched>` and
    /// `Sum[(), (arg_types..., I64 err)]` (the failure arm hands every argument back).
    /// `target` must take `arg_types` and may return anything: the host reclaims the caps
    /// among a finished task's results and discards the rest. `effects` is the target's effect
    /// mask; the node's effect is `effects ∪ SCHED`. See [`spawn_input_types`].
    Spawn {
        target: SubgraphHash,
        arg_types: Vec<Type>,
        effects: EffectMask,
    },
    Hole(Type),
    /// Ordering barrier: `(T0, .., Tn) -> (T0, .., Tn)`, the identity on every input, but no
    /// output exists until every input does. Engines schedule by data flow, so anything that
    /// consumes a `seq` output runs after everything that produced its inputs: this is how a
    /// program orders effects on independent capabilities (`((%l2 %a2) (seq %l1 %a1))` hands
    /// back the LED cap only once the audio step has run). Pure, free at run time, and linear
    /// values pass through unchanged (one in, one out).
    Seq {
        types: Vec<Type>,
    },
    /// v0.13 typed channel op over message type `msg_ty` (see BEDROCK_CONTRACTS.md §6).
    /// The op is one of a closed set; the message type is open-ended, so this is a node kind
    /// rather than a `BedrockId`. The seven v0.13 ops are effect `SCHED`; see
    /// [`ChanTypedOp::effect`] for the v0.14 event sources.
    ChanTyped {
        op: ChanTypedOp,
        msg_ty: Type,
    },
}

impl NodeKind {
    /// The subgraph a `Call` or `Spawn` names, if any.
    pub fn subgraph_target(&self) -> Option<SubgraphHash> {
        match self {
            NodeKind::Call { target, .. } | NodeKind::Spawn { target, .. } => Some(*target),
            _ => None,
        }
    }
}

/// The `child_wait` result (v0.10): `Sum[(I64 status), (Cap<Child>, I64 err)]`.
pub fn child_wait_sum() -> Type {
    Type::Sum(vec![
        vec![Type::I64],
        vec![Type::Cap(ResourceId::Child), Type::I64],
    ])
}

/// The v0.11 `Hand` result: `Sum[(), (give, I64 err)]` (the shape of a close).
pub fn hand_sum(give: Type) -> Type {
    Type::Sum(vec![vec![], vec![give, Type::I64]])
}

/// The v0.11 `chan_recv_F` result: `Sum[(Bytes, Cap<F>), (I64 err)]`.
pub fn carry_recv_sum(c: Carry) -> Type {
    Type::Sum(vec![
        vec![Type::Bytes, Type::Cap(c.resource())],
        vec![Type::I64],
    ])
}

/// `Cap<Tx<T>>`: the sending end of a typed channel over message type `T` (v0.13).
pub fn tx_t_cap(msg_ty: &Type) -> Type {
    Type::Cap(ResourceId::TxT(Box::new(msg_ty.clone())))
}

/// `Cap<Rx<T>>`: the receiving end of a typed channel over message type `T` (v0.13).
pub fn rx_t_cap(msg_ty: &Type) -> Type {
    Type::Cap(ResourceId::RxT(Box::new(msg_ty.clone())))
}

/// Inputs of a v0.13 typed-channel op (see BEDROCK_CONTRACTS.md §6).
pub fn chan_typed_input_types(op: ChanTypedOp, msg_ty: &Type) -> Vec<Type> {
    match op {
        ChanTypedOp::ChanNewT => vec![Type::Cap(ResourceId::Sched)],
        ChanTypedOp::TxDupT | ChanTypedOp::TxCloseT | ChanTypedOp::TxCloseTotalT => {
            vec![tx_t_cap(msg_ty)]
        }
        ChanTypedOp::RxDupT
        | ChanTypedOp::ChanRecvT
        | ChanTypedOp::ChanTryRecvT
        | ChanTypedOp::RxCloseT
        | ChanTypedOp::RxCloseTotalT => {
            vec![rx_t_cap(msg_ty)]
        }
        ChanTypedOp::ChanSendT | ChanTypedOp::ChanSendWaitT => {
            vec![tx_t_cap(msg_ty), msg_ty.clone()]
        }
        ChanTypedOp::ChanSendAfterT { .. } => {
            vec![Type::Cap(ResourceId::Mono), Type::I64, tx_t_cap(msg_ty)]
        }
        ChanTypedOp::GpioWatchT { pin, .. } => {
            vec![Type::Cap(ResourceId::Pin(pin)), Type::I64, tx_t_cap(msg_ty)]
        }
        ChanTypedOp::TouchWatchT { panel, .. } => {
            vec![Type::Cap(ResourceId::Touch(panel)), tx_t_cap(msg_ty)]
        }
        ChanTypedOp::StdinWatchT { .. } => vec![Type::Cap(ResourceId::Stdin), tx_t_cap(msg_ty)],
    }
}

/// The resource a v0.14 event source keeps (`None` for the v0.13 ops).
fn chan_typed_kept(op: ChanTypedOp) -> Option<ResourceId> {
    match op {
        ChanTypedOp::ChanSendAfterT { .. } => Some(ResourceId::Mono),
        ChanTypedOp::GpioWatchT { pin, .. } => Some(ResourceId::Pin(pin)),
        ChanTypedOp::TouchWatchT { panel, .. } => Some(ResourceId::Touch(panel)),
        ChanTypedOp::StdinWatchT { .. } => Some(ResourceId::Stdin),
        _ => None,
    }
}

/// The payload an arm must have to carry what a v0.14 event source sends (`None` for the
/// v0.13 ops). Exact match: a timer tick is `()`, a gpio edge `(Bool level, I64 mono_ns)`, a
/// touch `(I64 count, I64 x, I64 y)`, a stdin chunk `(Bytes)`.
pub fn chan_typed_arm_payload(op: ChanTypedOp) -> Option<Vec<Type>> {
    match op {
        ChanTypedOp::ChanSendAfterT { .. } => Some(vec![]),
        ChanTypedOp::GpioWatchT { .. } => Some(vec![Type::Bool, Type::I64]),
        ChanTypedOp::TouchWatchT { .. } => Some(vec![Type::I64, Type::I64, Type::I64]),
        ChanTypedOp::StdinWatchT { .. } => Some(vec![Type::Bytes]),
        _ => None,
    }
}

/// Outputs of a v0.13 typed-channel op, chosen by `msg_ty.is_linear()`.
pub fn chan_typed_output_types(op: ChanTypedOp, msg_ty: &Type) -> Vec<Type> {
    match op {
        ChanTypedOp::ChanNewT => vec![
            Type::Cap(ResourceId::Sched),
            Type::Sum(vec![
                vec![tx_t_cap(msg_ty), rx_t_cap(msg_ty)],
                vec![Type::I64],
            ]),
        ],
        ChanTypedOp::TxDupT => vec![
            tx_t_cap(msg_ty),
            Type::Sum(vec![vec![tx_t_cap(msg_ty)], vec![Type::I64]]),
        ],
        ChanTypedOp::RxDupT => vec![
            rx_t_cap(msg_ty),
            Type::Sum(vec![vec![rx_t_cap(msg_ty)], vec![Type::I64]]),
        ],
        ChanTypedOp::ChanSendT | ChanTypedOp::ChanSendWaitT => {
            if msg_ty.is_linear() {
                vec![tx_t_cap(msg_ty), hand_sum(msg_ty.clone())]
            } else {
                vec![tx_t_cap(msg_ty), Type::Bool, Type::I64]
            }
        }
        ChanTypedOp::ChanRecvT | ChanTypedOp::ChanTryRecvT => {
            if msg_ty.is_linear() {
                vec![
                    rx_t_cap(msg_ty),
                    Type::Sum(vec![vec![msg_ty.clone()], vec![Type::I64]]),
                ]
            } else {
                vec![rx_t_cap(msg_ty), Type::Bool, msg_ty.clone(), Type::I64]
            }
        }
        ChanTypedOp::TxCloseT => vec![hand_sum(tx_t_cap(msg_ty))],
        ChanTypedOp::RxCloseT => vec![hand_sum(rx_t_cap(msg_ty))],
        ChanTypedOp::TxCloseTotalT | ChanTypedOp::RxCloseTotalT => {
            vec![Type::Bool, Type::I64]
        }
        ChanTypedOp::ChanSendAfterT { .. }
        | ChanTypedOp::GpioWatchT { .. }
        | ChanTypedOp::TouchWatchT { .. }
        | ChanTypedOp::StdinWatchT { .. } => {
            let keep = chan_typed_kept(op).expect("event source keeps a cap");
            vec![Type::Cap(keep), hand_sum(tx_t_cap(msg_ty))]
        }
    }
}

/// Capability law of a v0.13 typed-channel op (see BEDROCK_CONTRACTS.md §6).
pub fn chan_typed_cap_law(op: ChanTypedOp, msg_ty: &Type) -> CapLaw {
    match op {
        ChanTypedOp::ChanNewT => CapLaw::MintDerived2 {
            parent: ResourceId::Sched,
            children: [
                ResourceId::TxT(Box::new(msg_ty.clone())),
                ResourceId::RxT(Box::new(msg_ty.clone())),
            ],
        },
        ChanTypedOp::TxDupT => CapLaw::MintDerived {
            parent: ResourceId::TxT(Box::new(msg_ty.clone())),
            child: tx_t_cap(msg_ty),
        },
        ChanTypedOp::RxDupT => CapLaw::MintDerived {
            parent: ResourceId::RxT(Box::new(msg_ty.clone())),
            child: rx_t_cap(msg_ty),
        },
        ChanTypedOp::ChanSendT | ChanTypedOp::ChanSendWaitT => {
            if msg_ty.is_linear() {
                CapLaw::Hand {
                    keep: ResourceId::TxT(Box::new(msg_ty.clone())),
                    give: msg_ty.clone(),
                }
            } else {
                CapLaw::Preserve
            }
        }
        ChanTypedOp::ChanRecvT | ChanTypedOp::ChanTryRecvT => {
            if msg_ty.is_linear() {
                CapLaw::MintDerived {
                    parent: ResourceId::RxT(Box::new(msg_ty.clone())),
                    child: msg_ty.clone(),
                }
            } else {
                CapLaw::Preserve
            }
        }
        ChanTypedOp::TxCloseT => CapLaw::Destroy {
            target: ResourceId::TxT(Box::new(msg_ty.clone())),
        },
        ChanTypedOp::RxCloseT => CapLaw::Destroy {
            target: ResourceId::RxT(Box::new(msg_ty.clone())),
        },
        ChanTypedOp::TxCloseTotalT => CapLaw::DestroyTotal {
            target: ResourceId::TxT(Box::new(msg_ty.clone())),
        },
        ChanTypedOp::RxCloseTotalT => CapLaw::DestroyTotal {
            target: ResourceId::RxT(Box::new(msg_ty.clone())),
        },
        ChanTypedOp::ChanSendAfterT { .. }
        | ChanTypedOp::GpioWatchT { .. }
        | ChanTypedOp::TouchWatchT { .. }
        | ChanTypedOp::StdinWatchT { .. } => CapLaw::Hand {
            keep: chan_typed_kept(op).expect("event source keeps a cap"),
            give: tx_t_cap(msg_ty),
        },
    }
}

/// Inputs of a v0.9b `spawn` with argument types `arg_types`: `Cap<Sched>`, then the args.
pub fn spawn_input_types(arg_types: &[Type]) -> Vec<Type> {
    let mut v = Vec::with_capacity(1 + arg_types.len());
    v.push(Type::Cap(ResourceId::Sched));
    v.extend(arg_types.iter().cloned());
    v
}

/// The result sum of a v0.9b `spawn`: `Sum[(), (arg_types..., I64 err)]`.
pub fn spawn_result_sum(arg_types: &[Type]) -> Type {
    let mut fail = arg_types.to_vec();
    fail.push(Type::I64);
    Type::Sum(vec![vec![], fail])
}

/// Outputs of a v0.9b `spawn`: `Cap<Sched>`, then [`spawn_result_sum`].
pub fn spawn_output_types(arg_types: &[Type]) -> Vec<Type> {
    vec![Type::Cap(ResourceId::Sched), spawn_result_sum(arg_types)]
}

/// v0.7b hardware contracts. Generic over the instance: the node carries `param` (pin,
/// channel, bus), so `Cap<Pin(param)>` is a static type and each pin stays single-owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PeriphOp {
    GpioSet,
    GpioGet,
    /// `(Cap<Pwm(ch)>, I64 freq_hz, I64 duty_bp) -> (Cap, Bool, I64 err)`; duty in basis
    /// points (0..=10000).
    PwmSet,
    /// `(Cap<I2c(bus)>, I64 addr, Bytes write, I64 read_len) -> (Cap, Bool, Bytes read, I64 err)`:
    /// write then read with a repeated start (register reads are `write [reg]`, `read n`).
    I2cXfer,
    /// `(Cap<Spi(dev)>, Bytes tx) -> (Cap, Bool, Bytes rx, I64 err)`: full duplex,
    /// `rx.len() == tx.len()`.
    SpiXfer,
    /// `(Cap<Audio(out)>, I64 freq_hz, I64 duration_ms, I64 volume_bp) -> (Cap, Bool, I64 err)`:
    /// play a sine tone (`freq_hz == 0` is a rest) and return once it is queued; the host owns
    /// sample rate, codec and DMA. `freq_hz` 0..=20000, `duration_ms` 0..=10000, `volume_bp`
    /// 0..=10000, else `EINVAL`.
    TonePlay,
    /// `(Cap<Led(strip)>, Bytes rgb) -> (Cap, Bool, I64 err)`: latch `rgb.len() / 3` pixels
    /// (R, G, B per pixel, from the first pixel); the host handles colour order and timing.
    /// `EINVAL` unless `rgb.len()` is a multiple of 3 and fits the strip.
    LedWrite,
    /// `(Cap<Touch(panel)>) -> (Cap, Bool ok, I64 count, I64 x, I64 y, I64 err)`: sample the
    /// panel now. `count` is the number of touch points (0 = not touched); `x`/`y` are the first
    /// point in panel pixels (0 when untouched). An `I64` count, not a `Bool`, so apps can mask
    /// with it arithmetically.
    TouchRead,
    /// `(Cap<Display(panel)>, I64 x, I64 y, I64 w, I64 h, I64 rgb565) -> (Cap, Bool ok, I64 err)`:
    /// fill a rectangle with one RGB565 colour. The rectangle is clipped to the panel (fully
    /// outside, or `w`/`h` = 0, draws nothing and succeeds); negative `w`/`h` or a colour
    /// outside 0..=0xFFFF is `EINVAL`.
    FillRect,
    /// `(Cap<Dir(n)>, Str name, I64 offset, I64 len) -> (Cap, Bool ok, Bytes data, I64 err)`:
    /// read up to `len` bytes of `name` from `offset` (short at end of file). `name` is an 8.3
    /// short name (no separators: the cap is one directory). `ENOENT` if missing; `EINVAL` for
    /// a bad name or a negative offset / length.
    FileRead,
    /// `(Cap<Dir(n)>, Str name, Bytes data) -> (Cap, Bool ok, I64 err)`: create or replace
    /// `name` with `data` (whole file).
    FileWrite,
    /// `(Cap<Display(n)>, I64 x, I64 y, Str text, I64 scale, I64 fg565, I64 bg565) -> (Cap,
    /// Bool ok, I64 err)`: draw `text` in the built-in 5x7 font, each character a 6x8 cell
    /// times `scale` (1..=8), clipped to the panel. `bg = -1` is transparent. Characters
    /// outside printable ASCII draw as `?`. `EINVAL` for a bad style or more than 255 bytes.
    DrawText,
    /// `(Cap<Display(n)>, I64 x, I64 y, Str text, I64 font, I64 size_px, I64 fg565, I64 bg565)
    /// -> (Cap, Bool ok, I64 err)`: draw `text` in a smoothed font at its real pixel size.
    /// `font` is the `ui_measure_text` id; only 1 (mono) exists for now. `size_px` is 8..=64.
    /// Line height is `ceil(1.2 * size_px)`; character `k` starts at
    /// `x + round(k * size_px * 0.602)`. `bg = -1` blends with what is already on the panel.
    /// `EINVAL` (22) for a bad font, size, colour, or text over 255 bytes. Unknown characters
    /// draw as `?`.
    DrawText2,
}

impl PeriphOp {
    pub const ALL: &'static [PeriphOp] = &[
        PeriphOp::GpioSet,
        PeriphOp::GpioGet,
        PeriphOp::PwmSet,
        PeriphOp::I2cXfer,
        PeriphOp::SpiXfer,
        PeriphOp::TonePlay,
        PeriphOp::LedWrite,
        PeriphOp::TouchRead,
        PeriphOp::FillRect,
        PeriphOp::FileRead,
        PeriphOp::FileWrite,
        PeriphOp::DrawText,
        PeriphOp::DrawText2,
    ];

    pub const fn name(&self) -> &'static str {
        match self {
            PeriphOp::GpioSet => "gpio_set",
            PeriphOp::GpioGet => "gpio_get",
            PeriphOp::PwmSet => "pwm_set",
            PeriphOp::I2cXfer => "i2c_xfer",
            PeriphOp::SpiXfer => "spi_xfer",
            PeriphOp::TonePlay => "tone_play",
            PeriphOp::LedWrite => "led_write",
            PeriphOp::TouchRead => "touch_read",
            PeriphOp::FillRect => "fill_rect",
            PeriphOp::FileRead => "file_read",
            PeriphOp::FileWrite => "file_write",
            PeriphOp::DrawText => "draw_text",
            PeriphOp::DrawText2 => "draw_text/2",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|op| op.name() == name)
    }

    pub const fn contract_id(&self) -> &'static str {
        match self {
            PeriphOp::GpioSet => "binaric.hw.gpio_set/1",
            PeriphOp::GpioGet => "binaric.hw.gpio_get/1",
            PeriphOp::PwmSet => "binaric.hw.pwm_set/1",
            PeriphOp::I2cXfer => "binaric.hw.i2c_xfer/1",
            PeriphOp::SpiXfer => "binaric.hw.spi_xfer/1",
            PeriphOp::TonePlay => "binaric.hw.tone_play/1",
            PeriphOp::LedWrite => "binaric.hw.led_write/1",
            PeriphOp::TouchRead => "binaric.hw.touch_read/1",
            PeriphOp::FillRect => "binaric.hw.fill_rect/1",
            PeriphOp::FileRead => "binaric.hw.file_read/1",
            PeriphOp::FileWrite => "binaric.hw.file_write/1",
            PeriphOp::DrawText => "binaric.hw.draw_text/1",
            PeriphOp::DrawText2 => "binaric.hw.draw_text/2",
        }
    }

    pub fn from_contract_id(cid: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|op| op.contract_id() == cid)
    }

    pub const fn wire_code(&self) -> u8 {
        match self {
            PeriphOp::GpioSet => 0,
            PeriphOp::GpioGet => 1,
            PeriphOp::PwmSet => 2,
            PeriphOp::I2cXfer => 3,
            PeriphOp::SpiXfer => 4,
            PeriphOp::TonePlay => 5,
            PeriphOp::LedWrite => 6,
            PeriphOp::TouchRead => 7,
            PeriphOp::FillRect => 8,
            PeriphOp::FileRead => 9,
            PeriphOp::FileWrite => 10,
            PeriphOp::DrawText => 11,
            PeriphOp::DrawText2 => 12,
        }
    }

    pub const fn from_wire_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(PeriphOp::GpioSet),
            1 => Some(PeriphOp::GpioGet),
            2 => Some(PeriphOp::PwmSet),
            3 => Some(PeriphOp::I2cXfer),
            4 => Some(PeriphOp::SpiXfer),
            5 => Some(PeriphOp::TonePlay),
            6 => Some(PeriphOp::LedWrite),
            7 => Some(PeriphOp::TouchRead),
            8 => Some(PeriphOp::FillRect),
            9 => Some(PeriphOp::FileRead),
            10 => Some(PeriphOp::FileWrite),
            11 => Some(PeriphOp::DrawText),
            12 => Some(PeriphOp::DrawText2),
            _ => None,
        }
    }

    /// The cap this op threads for instance `param`.
    pub const fn cap(&self, param: u16) -> ResourceId {
        match self {
            PeriphOp::GpioSet | PeriphOp::GpioGet => ResourceId::Pin(param),
            PeriphOp::PwmSet => ResourceId::Pwm(param),
            PeriphOp::I2cXfer => ResourceId::I2c(param),
            PeriphOp::SpiXfer => ResourceId::Spi(param),
            PeriphOp::TonePlay => ResourceId::Audio(param),
            PeriphOp::LedWrite => ResourceId::Led(param),
            PeriphOp::TouchRead => ResourceId::Touch(param),
            PeriphOp::FillRect | PeriphOp::DrawText | PeriphOp::DrawText2 => {
                ResourceId::Display(param)
            }
            PeriphOp::FileRead | PeriphOp::FileWrite => ResourceId::Dir(param),
        }
    }

    pub fn input_types(&self, param: u16) -> Vec<Type> {
        let cap = Type::Cap(self.cap(param));
        match self {
            PeriphOp::GpioSet => vec![cap, Type::Bool],
            PeriphOp::GpioGet => vec![cap],
            PeriphOp::PwmSet => vec![cap, Type::I64, Type::I64],
            PeriphOp::I2cXfer => vec![cap, Type::I64, Type::Bytes, Type::I64],
            PeriphOp::SpiXfer => vec![cap, Type::Bytes],
            PeriphOp::TonePlay => vec![cap, Type::I64, Type::I64, Type::I64],
            PeriphOp::LedWrite => vec![cap, Type::Bytes],
            PeriphOp::TouchRead => vec![cap],
            PeriphOp::FillRect => vec![cap, Type::I64, Type::I64, Type::I64, Type::I64, Type::I64],
            PeriphOp::FileRead => vec![cap, Type::Str, Type::I64, Type::I64],
            PeriphOp::FileWrite => vec![cap, Type::Str, Type::Bytes],
            PeriphOp::DrawText => vec![
                cap,
                Type::I64,
                Type::I64,
                Type::Str,
                Type::I64,
                Type::I64,
                Type::I64,
            ],
            PeriphOp::DrawText2 => vec![
                cap,
                Type::I64,
                Type::I64,
                Type::Str,
                Type::I64,
                Type::I64,
                Type::I64,
                Type::I64,
            ],
        }
    }

    pub fn output_types(&self, param: u16) -> Vec<Type> {
        let cap = Type::Cap(self.cap(param));
        match self {
            PeriphOp::GpioSet => vec![cap],
            PeriphOp::GpioGet => vec![cap, Type::Bool],
            PeriphOp::FileRead => vec![cap, Type::Bool, Type::Bytes, Type::I64],
            PeriphOp::PwmSet
            | PeriphOp::TonePlay
            | PeriphOp::LedWrite
            | PeriphOp::FillRect
            | PeriphOp::FileWrite
            | PeriphOp::DrawText
            | PeriphOp::DrawText2 => {
                vec![cap, Type::Bool, Type::I64]
            }
            PeriphOp::TouchRead => {
                vec![cap, Type::Bool, Type::I64, Type::I64, Type::I64, Type::I64]
            }
            PeriphOp::I2cXfer | PeriphOp::SpiXfer => {
                vec![cap, Type::Bool, Type::Bytes, Type::I64]
            }
        }
    }

    /// Every v0.7b op is `HW`; `RAW` ops (MMIO/DMA) will return `EffectMask::RAW`.
    pub const fn effect(&self) -> EffectMask {
        EffectMask::HW
    }

    /// All hardware contracts are `Preserve`: the cap comes back unchanged.
    pub const fn cap_law(&self) -> CapLaw {
        CapLaw::Preserve
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeBlueprint {
    Const(Lit),
    PrimOp(PrimOp),
    BedrockCall(BedrockId),
    PeriphCall {
        op: PeriphOp,
        param: u16,
    },
    Call {
        target: SubgraphHash,
        arg_types: Vec<Type>,
        result_types: Vec<Type>,
        effects: EffectMask,
    },
    Gamma {
        forwarded_types: Vec<Type>,
        output_types: Vec<Type>,
    },
    Theta {
        loop_types: Vec<Type>,
    },
    Inject {
        variants: Vec<Vec<Type>>,
        tag: u16,
    },
    Match {
        variants: Vec<Vec<Type>>,
        forwarded_types: Vec<Type>,
        output_types: Vec<Type>,
    },
    Par {
        branch_inputs: Vec<Vec<Type>>,
        branch_outputs: Vec<Vec<Type>>,
    },
    Spawn {
        target: SubgraphHash,
        arg_types: Vec<Type>,
        effects: EffectMask,
    },
    Seq {
        types: Vec<Type>,
    },
    ChanTyped {
        op: ChanTypedOp,
        msg_ty: Type,
    },
}

impl NodeBlueprint {
    pub fn input_types(&self) -> Vec<Type> {
        match self {
            NodeBlueprint::Const(_) => Vec::new(),
            NodeBlueprint::PrimOp(op) => op.input_types().to_vec(),
            NodeBlueprint::BedrockCall(id) => id.input_types(),
            NodeBlueprint::PeriphCall { op, param } => op.input_types(*param),
            NodeBlueprint::Call { arg_types, .. } => arg_types.clone(),
            NodeBlueprint::Gamma {
                forwarded_types, ..
            } => {
                let mut v = Vec::with_capacity(1 + forwarded_types.len());
                v.push(Type::Bool);
                v.extend(forwarded_types.iter().cloned());
                v
            }
            NodeBlueprint::Theta { loop_types } => loop_types.clone(),
            NodeBlueprint::Inject { variants, tag } => {
                variants.get(*tag as usize).cloned().unwrap_or_default()
            }
            NodeBlueprint::Match {
                variants,
                forwarded_types,
                ..
            } => {
                let mut v = Vec::with_capacity(1 + forwarded_types.len());
                v.push(Type::Sum(variants.clone()));
                v.extend(forwarded_types.iter().cloned());
                v
            }
            NodeBlueprint::Par { branch_inputs, .. } => branch_inputs.concat(),
            NodeBlueprint::Spawn { arg_types, .. } => spawn_input_types(arg_types),
            NodeBlueprint::Seq { types } => types.clone(),
            NodeBlueprint::ChanTyped { op, msg_ty } => chan_typed_input_types(*op, msg_ty),
        }
    }

    pub fn output_types(&self) -> Vec<Type> {
        match self {
            NodeBlueprint::Const(lit) => vec![lit.ty()],
            NodeBlueprint::PrimOp(op) => op.output_types().to_vec(),
            NodeBlueprint::BedrockCall(id) => id.output_types(),
            NodeBlueprint::PeriphCall { op, param } => op.output_types(*param),
            NodeBlueprint::Call { result_types, .. } => result_types.clone(),
            NodeBlueprint::Gamma { output_types, .. } => output_types.clone(),
            NodeBlueprint::Theta { loop_types } => loop_types.clone(),
            NodeBlueprint::Inject { variants, .. } => vec![Type::Sum(variants.clone())],
            NodeBlueprint::Match { output_types, .. } => output_types.clone(),
            NodeBlueprint::Par { branch_outputs, .. } => branch_outputs.concat(),
            NodeBlueprint::Spawn { arg_types, .. } => spawn_output_types(arg_types),
            NodeBlueprint::Seq { types } => types.clone(),
            NodeBlueprint::ChanTyped { op, msg_ty } => chan_typed_output_types(*op, msg_ty),
        }
    }

    /// Coarse leaf effect of this blueprint before adding child operations.
    pub fn leaf_effect(&self) -> EffectMask {
        match self {
            NodeBlueprint::BedrockCall(id) => id.effect(),
            NodeBlueprint::PeriphCall { op, .. } => op.effect(),
            NodeBlueprint::Call { effects, .. } => *effects,
            NodeBlueprint::Spawn { effects, .. } => effects.union(EffectMask::SCHED),
            NodeBlueprint::ChanTyped { op, .. } => op.effect(),
            _ => EffectMask::PURE,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    pub id: NodeId,
    pub region: RegionId,
    pub kind: NodeKind,
    pub inputs: Vec<SrcPort>,
}

impl Node {
    pub fn input_types(&self) -> Vec<Type> {
        match &self.kind {
            NodeKind::Const(_) | NodeKind::Hole(_) => Vec::new(),
            NodeKind::PrimOp(op) => op.input_types().to_vec(),
            NodeKind::BedrockCall(id) => id.input_types(),
            NodeKind::PeriphCall { op, param } => op.input_types(*param),
            NodeKind::Seq { types } => types.clone(),
            NodeKind::Call { arg_types, .. } => arg_types.clone(),
            NodeKind::Gamma {
                forwarded_types, ..
            } => {
                let mut v = Vec::with_capacity(1 + forwarded_types.len());
                v.push(Type::Bool);
                v.extend(forwarded_types.iter().cloned());
                v
            }
            NodeKind::Theta { loop_types, .. } => loop_types.clone(),
            NodeKind::Inject { variants, tag } => {
                variants.get(*tag as usize).cloned().unwrap_or_default()
            }
            NodeKind::Match {
                variants,
                forwarded_types,
                ..
            } => {
                let mut v = Vec::with_capacity(1 + forwarded_types.len());
                v.push(Type::Sum(variants.clone()));
                v.extend(forwarded_types.iter().cloned());
                v
            }
            NodeKind::Par { branch_inputs, .. } => branch_inputs.concat(),
            NodeKind::Spawn { arg_types, .. } => spawn_input_types(arg_types),
            NodeKind::ChanTyped { op, msg_ty } => chan_typed_input_types(*op, msg_ty),
        }
    }

    pub fn output_types(&self) -> Vec<Type> {
        match &self.kind {
            NodeKind::Const(lit) => vec![lit.ty()],
            NodeKind::PrimOp(op) => op.output_types().to_vec(),
            NodeKind::BedrockCall(id) => id.output_types(),
            NodeKind::PeriphCall { op, param } => op.output_types(*param),
            NodeKind::Seq { types } => types.clone(),
            NodeKind::Call { result_types, .. } => result_types.clone(),
            NodeKind::Gamma { output_types, .. } => output_types.clone(),
            NodeKind::Theta { loop_types, .. } => loop_types.clone(),
            NodeKind::Inject { variants, .. } => vec![Type::Sum(variants.clone())],
            NodeKind::Match { output_types, .. } => output_types.clone(),
            NodeKind::Par { branch_outputs, .. } => branch_outputs.concat(),
            NodeKind::Spawn { arg_types, .. } => spawn_output_types(arg_types),
            NodeKind::ChanTyped { op, msg_ty } => chan_typed_output_types(*op, msg_ty),
            NodeKind::Hole(ty) => vec![ty.clone()],
        }
    }

    pub fn is_hole(&self) -> bool {
        matches!(self.kind, NodeKind::Hole(_))
    }

    pub fn is_pure_leaf(&self) -> bool {
        matches!(self.kind, NodeKind::Const(_) | NodeKind::PrimOp(_))
    }

    pub fn child_regions(&self) -> Vec<RegionId> {
        match &self.kind {
            NodeKind::Gamma { branches, .. } => vec![branches[0], branches[1]],
            NodeKind::Theta { body, .. } => vec![*body],
            NodeKind::Match { arms, .. } => arms.clone(),
            NodeKind::Par { branches, .. } => branches.clone(),
            _ => Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Region {
    pub id: RegionId,
    pub parent: Option<NodeId>,
    pub args: Vec<Type>,
    pub results: Vec<Type>,
    pub nodes: Vec<NodeId>,
    pub result_srcs: Vec<SrcPort>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Program {
    pub declared_effects: EffectMask,
    pub body: RegionId,
    pub regions: BTreeMap<RegionId, Region>,
    pub nodes: BTreeMap<NodeId, Node>,
    pub next_region_id: u32,
    pub next_node_id: u32,
}

impl Program {
    /// Creates a new program with its root body region and fresh typed Hole nodes
    /// wired to every root result port.
    pub fn new_with_holes(
        declared_effects: EffectMask,
        args: Vec<Type>,
        results: Vec<Type>,
    ) -> Self {
        let mut regions = BTreeMap::new();
        let mut nodes = BTreeMap::new();
        let body = RegionId(0);
        let mut next_node_id = 0u32;
        let mut body_nodes = Vec::with_capacity(results.len());
        let mut result_srcs = Vec::with_capacity(results.len());

        for ty in &results {
            let hid = NodeId(next_node_id);
            next_node_id += 1;
            nodes.insert(
                hid,
                Node {
                    id: hid,
                    region: body,
                    kind: NodeKind::Hole(ty.clone()),
                    inputs: Vec::new(),
                },
            );
            body_nodes.push(hid);
            result_srcs.push(SrcPort::NodeOut(hid, 0));
        }

        regions.insert(
            body,
            Region {
                id: body,
                parent: None,
                args,
                results,
                nodes: body_nodes,
                result_srcs,
            },
        );

        Self {
            declared_effects,
            body,
            regions,
            nodes,
            next_region_id: 1,
            next_node_id,
        }
    }

    pub fn alloc_region_id(&mut self) -> RegionId {
        let id = RegionId(self.next_region_id);
        self.next_region_id += 1;
        id
    }

    pub fn alloc_node_id(&mut self) -> NodeId {
        let id = NodeId(self.next_node_id);
        self.next_node_id += 1;
        id
    }

    pub fn region_of_src(&self, src: SrcPort) -> Option<RegionId> {
        match src {
            SrcPort::RegionArg(r, idx) => self
                .regions
                .get(&r)
                .filter(|reg| (idx as usize) < reg.args.len())
                .map(|_| r),
            SrcPort::NodeOut(nid, idx) => self.nodes.get(&nid).and_then(|n| {
                if (idx as usize) < n.output_types().len() {
                    Some(n.region)
                } else {
                    None
                }
            }),
        }
    }

    pub fn region_of_dst(&self, dst: DstPort) -> Option<RegionId> {
        match dst {
            DstPort::NodeIn(nid, idx) => self.nodes.get(&nid).and_then(|n| {
                if (idx as usize) < n.inputs.len() {
                    Some(n.region)
                } else {
                    None
                }
            }),
            DstPort::RegionResult(r, idx) => self
                .regions
                .get(&r)
                .filter(|reg| (idx as usize) < reg.result_srcs.len())
                .map(|_| r),
        }
    }

    pub fn type_of_src(&self, src: SrcPort) -> Option<Type> {
        match src {
            SrcPort::RegionArg(r, idx) => self
                .regions
                .get(&r)
                .and_then(|reg| reg.args.get(idx as usize).cloned()),
            SrcPort::NodeOut(nid, idx) => self
                .nodes
                .get(&nid)
                .and_then(|n| n.output_types().get(idx as usize).cloned()),
        }
    }

    pub fn type_of_dst(&self, dst: DstPort) -> Option<Type> {
        match dst {
            DstPort::NodeIn(nid, idx) => self
                .nodes
                .get(&nid)
                .and_then(|n| n.input_types().get(idx as usize).cloned()),
            DstPort::RegionResult(r, idx) => self
                .regions
                .get(&r)
                .and_then(|reg| reg.results.get(idx as usize).cloned()),
        }
    }

    pub fn src_of_dst(&self, dst: DstPort) -> Option<SrcPort> {
        match dst {
            DstPort::NodeIn(nid, idx) => self
                .nodes
                .get(&nid)
                .and_then(|n| n.inputs.get(idx as usize).copied()),
            DstPort::RegionResult(r, idx) => self
                .regions
                .get(&r)
                .and_then(|reg| reg.result_srcs.get(idx as usize).copied()),
        }
    }

    pub fn set_src_of_dst(&mut self, dst: DstPort, src: SrcPort) -> Option<SrcPort> {
        match dst {
            DstPort::NodeIn(nid, idx) => self.nodes.get_mut(&nid).and_then(|n| {
                n.inputs
                    .get_mut(idx as usize)
                    .map(|slot| std::mem::replace(slot, src))
            }),
            DstPort::RegionResult(r, idx) => self.regions.get_mut(&r).and_then(|reg| {
                reg.result_srcs
                    .get_mut(idx as usize)
                    .map(|slot| std::mem::replace(slot, src))
            }),
        }
    }

    pub fn uses_of_src(&self, src: SrcPort) -> Vec<DstPort> {
        let Some(region_id) = self.region_of_src(src) else {
            return Vec::new();
        };
        let Some(region) = self.regions.get(&region_id) else {
            return Vec::new();
        };
        let mut uses = Vec::new();
        for &nid in &region.nodes {
            if let Some(node) = self.nodes.get(&nid) {
                for (i, &in_src) in node.inputs.iter().enumerate() {
                    if in_src == src {
                        uses.push(DstPort::NodeIn(nid, i as u16));
                    }
                }
            }
        }
        for (i, &res_src) in region.result_srcs.iter().enumerate() {
            if res_src == src {
                uses.push(DstPort::RegionResult(region_id, i as u16));
            }
        }
        uses
    }

    /// Computes the monotone effect mask of a single node, folding child regions.
    pub fn direct_node_effect(&self, node_id: NodeId) -> EffectMask {
        let Some(node) = self.nodes.get(&node_id) else {
            return EffectMask::PURE;
        };
        match &node.kind {
            NodeKind::Const(_)
            | NodeKind::PrimOp(_)
            | NodeKind::Hole(_)
            | NodeKind::Seq { .. }
            | NodeKind::Inject { .. } => EffectMask::PURE,
            NodeKind::BedrockCall(id) => id.effect(),
            NodeKind::PeriphCall { op, .. } => op.effect(),
            NodeKind::ChanTyped { op, .. } => op.effect(),
            NodeKind::Call { effects, .. } => *effects,
            NodeKind::Spawn { effects, .. } => effects.union(EffectMask::SCHED),
            NodeKind::Gamma { branches, .. } => self
                .region_effect(branches[0])
                .union(self.region_effect(branches[1])),
            NodeKind::Theta { body, .. } => self.region_effect(*body),
            NodeKind::Match { arms, .. } => arms.iter().fold(EffectMask::PURE, |acc, &rid| {
                acc.union(self.region_effect(rid))
            }),
            NodeKind::Par { branches, .. } => {
                branches.iter().fold(EffectMask::PURE, |acc, &rid| {
                    acc.union(self.region_effect(rid))
                })
            }
        }
    }

    /// Computes the bitwise OR of direct node effects within `region_id`.
    pub fn region_effect(&self, region_id: RegionId) -> EffectMask {
        let Some(region) = self.regions.get(&region_id) else {
            return EffectMask::PURE;
        };
        let mut mask = EffectMask::PURE;
        for &nid in &region.nodes {
            mask = mask.union(self.direct_node_effect(nid));
        }
        mask
    }

    pub fn linear_multiset(types: &[Type]) -> BTreeMap<ResourceId, usize> {
        let mut counts = BTreeMap::new();
        for ty in types {
            add_to_linear_multiset(ty, &mut counts);
        }
        counts
    }

    pub fn dst_ports_in_region(&self, region_id: RegionId) -> Vec<DstPort> {
        let Some(region) = self.regions.get(&region_id) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for &nid in &region.nodes {
            if let Some(node) = self.nodes.get(&nid) {
                for i in 0..node.inputs.len() {
                    out.push(DstPort::NodeIn(nid, i as u16));
                }
            }
        }
        for i in 0..region.result_srcs.len() {
            out.push(DstPort::RegionResult(region_id, i as u16));
        }
        out
    }

    /// Returns `true` if `target` is reachable from `from` via zero or more forward
    /// intra-region dataflow edges (`from ->* target`).
    /// Wiring `src_node -> dst_node` creates a cycle iff `can_reach_in_region(dst_node, src_node)`.
    pub fn can_reach_in_region(&self, from: NodeId, target: NodeId) -> bool {
        if from == target {
            return true;
        }
        let Some(from_node) = self.nodes.get(&from) else {
            return false;
        };
        let region_id = from_node.region;
        let Some(region) = self.regions.get(&region_id) else {
            return false;
        };

        // Build intra-region adjacency: producer NodeId -> consumer NodeIds.
        let mut adj: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
        for &nid in &region.nodes {
            if let Some(node) = self.nodes.get(&nid) {
                for &src in &node.inputs {
                    if let SrcPort::NodeOut(src_nid, _) = src {
                        adj.entry(src_nid).or_default().push(nid);
                    }
                }
            }
        }

        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        visited.insert(from);
        queue.push_back(from);

        while let Some(curr) = queue.pop_front() {
            if curr == target {
                return true;
            }
            if let Some(nexts) = adj.get(&curr) {
                for &next in nexts {
                    if visited.insert(next) {
                        queue.push_back(next);
                    }
                }
            }
        }
        false
    }

    /// Returns all unique `SubgraphHash` targets referenced by `NodeKind::Call` and
    /// `NodeKind::Spawn` nodes (a spawned task's graph is a dependency like a callee).
    pub fn call_targets(&self) -> BTreeSet<SubgraphHash> {
        let mut out = BTreeSet::new();
        for node in self.nodes.values() {
            if let Some(target) = node.kind.subgraph_target() {
                out.insert(target);
            }
        }
        out
    }
}

/// Accumulates the capability multiset of a single type, descending into `Type::Sum`
/// variants so a linear `Sum` message contributes the union of its arms (v0.13).
fn add_to_linear_multiset(ty: &Type, counts: &mut BTreeMap<ResourceId, usize>) {
    match ty {
        Type::Cap(res) => {
            *counts.entry(res.clone()).or_insert(0) += 1;
        }
        Type::Sum(variants) => {
            for variant in variants {
                for t in variant {
                    add_to_linear_multiset(t, counts);
                }
            }
        }
        _ => {}
    }
}
