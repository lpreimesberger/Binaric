//! v0.19b sealed key store: [`KeyProvider`] backends, [`KeyAssuranceTier`], named slots and the
//! `--key-policy` JSON manifest (SEALED_KEYS_v0.19.md section 4).
//!
//! A *slot* binds a readable name to a URI; `key_open_<alg>` resolves it through the provider
//! registered for the URI scheme and mints a session handle inside the [`crate::KeyVault`].
//! Key material never leaves the vault: the graph sees only the opaque handle and, for
//! asymmetric algorithms, the public key.
//!
//! Errno contract of every `open` path (SEALED_KEYS_v0.19.md section 3.2): `ENOENT` (2) slot not
//! configured, `EIO` (5) I/O failure reading the backing blob, `EACCES` (13) algorithm mismatch /
//! denied / tier below the floor, `EINVAL` (22) malformed slot name or key material, `ENOSYS`
//! (38) provider not available on this host.

use crate::{
    ecdsa_p384_pubkey_from_scalar, ed25519_keygen_from_seed, mldsa87_keygen_from_seed,
    mlkem1024_keygen_from_seed, VaultKey, KEY_ALG_AES_256_GCM, KEY_ALG_ECDSA_P384, KEY_ALG_ED25519,
    KEY_ALG_HMAC_SHA256, KEY_ALG_HMAC_SHA384, KEY_ALG_HMAC_SHA512, KEY_ALG_KDF_SECRET,
    KEY_ALG_ML_DSA_87, KEY_ALG_ML_KEM_1024,
};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::io::Read;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

pub const EPERM: i64 = 1;
pub const ENOENT: i64 = 2;
pub const EIO: i64 = 5;
pub const EEXIST: i64 = 17;
pub const EACCES: i64 = 13;
pub const EINVAL: i64 = 22;
pub const ENOSYS: i64 = 38;

/// Largest key file `file://` will read. Anything bigger is `EINVAL` (never read in full).
pub const MAX_KEY_FILE_BYTES: usize = 1024;
/// Largest `--key-policy` manifest accepted.
pub const MAX_POLICY_FILE_BYTES: usize = 1 << 20;

/// How strongly a slot's backing store protects its key (SEALED_KEYS_v0.19.md section 4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyAssuranceTier {
    /// Software RAM vault or `file://` fixture (dev/CI/test vectors).
    Software = 0,
    /// Key sealed to hardware and unsealed only inside zeroized process/enclave memory.
    HardwareSealed = 1,
    /// The operation executes natively inside hardware (TPM HMAC, HSM, attested enclave).
    HardwareNative = 2,
}

impl KeyAssuranceTier {
    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::Software),
            1 => Some(Self::HardwareSealed),
            2 => Some(Self::HardwareNative),
            _ => None,
        }
    }

    /// The CLI / JSON spelling: `software`, `hw-sealed`, `hw-native`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Software => "software",
            Self::HardwareSealed => "hw-sealed",
            Self::HardwareNative => "hw-native",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "software" => Some(Self::Software),
            "hw-sealed" => Some(Self::HardwareSealed),
            "hw-native" => Some(Self::HardwareNative),
            _ => None,
        }
    }
}

/// Where a vault handle came from. Decides what `key_release` / `key_destroy` do to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyOrigin {
    /// `keygen_*`, `ml_kem_1024_encap/decap`, `hkdf_*`: the handle is the only copy.
    Ephemeral,
    /// `key_open_*`: a session handle onto the persistent slot `slot`.
    Persistent { slot: String },
}

/// Maps a `KeyAlg::name()` spelling to its wire code.
pub fn key_alg_from_name(name: &str) -> Option<u16> {
    match name {
        "ml_dsa_87" => Some(KEY_ALG_ML_DSA_87),
        "ed25519" => Some(KEY_ALG_ED25519),
        "aes_256_gcm" => Some(KEY_ALG_AES_256_GCM),
        "hmac_sha256" => Some(KEY_ALG_HMAC_SHA256),
        "hmac_sha384" => Some(KEY_ALG_HMAC_SHA384),
        "hmac_sha512" => Some(KEY_ALG_HMAC_SHA512),
        "ml_kem_1024" => Some(KEY_ALG_ML_KEM_1024),
        "kdf_secret" => Some(KEY_ALG_KDF_SECRET),
        "ecdsa_p384" => Some(KEY_ALG_ECDSA_P384),
        _ => None,
    }
}

/// Inclusive `(min, max)` length in bytes of the seed / key a `file://` slot must supply.
pub const fn seed_len_range(alg: u16) -> Option<(usize, usize)> {
    match alg {
        KEY_ALG_ML_DSA_87 | KEY_ALG_ED25519 | KEY_ALG_AES_256_GCM | KEY_ALG_HMAC_SHA256 => {
            Some((32, 32))
        }
        KEY_ALG_HMAC_SHA384 | KEY_ALG_ECDSA_P384 => Some((48, 48)),
        KEY_ALG_HMAC_SHA512 | KEY_ALG_ML_KEM_1024 => Some((64, 64)),
        KEY_ALG_KDF_SECRET => Some((32, 64)),
        _ => None,
    }
}

/// `[A-Za-z0-9._-]{1,64}`.
pub fn valid_slot_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// One configured slot: a readable name bound to a backing URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySlotConfig {
    pub name: String,
    pub uri: String,
    /// Expected `KeyAlg` wire code. `None` (the `--key-slot name=uri` form) accepts whichever
    /// algorithm the first `key_open_*` asks for, subject to the provider's own checks.
    pub alg: Option<u16>,
    /// Per-slot assurance floor; the effective floor is `max(this, --min-key-tier)`.
    pub min_tier: KeyAssuranceTier,
    /// Policy floor (`"require_auth": true` in `--key-policy`): the provider must refuse a
    /// backing blob that is not protected by an authValue (`EACCES`).
    pub require_auth: bool,
}

impl KeySlotConfig {
    /// `(scheme, rest)` of the URI.
    pub fn scheme_and_rest(&self) -> (&str, &str) {
        split_uri(&self.uri).unwrap_or(("", ""))
    }
}

fn split_uri(uri: &str) -> Option<(&str, &str)> {
    uri.split_once("://")
}

/// Key material a provider hands to the vault. Opaque outside this crate.
pub struct OpenedKey {
    pub(crate) key: VaultKey,
    /// Public key for asymmetric algorithms (empty otherwise).
    pub public_key: Vec<u8>,
}

/// A key whose operations execute inside hardware (`HardwareNative`): the raw key never enters
/// host RAM. Dropping it releases the hardware handle (`TPM2_FlushContext`).
pub trait NativeHmac: Send + Sync {
    /// The HMAC `KeyAlg` wire code this key serves.
    fn alg(&self) -> u16;
    /// MAC of `msg`; `Err(errno)` on failure.
    fn tag(&self, msg: &[u8]) -> Result<Vec<u8>, i64>;
}

/// v0.20a: a hardware-resident ECDSA P-384 key (`HardwareNative`): the private scalar never
/// enters host RAM. It signs a host-computed SHA-384 digest; dropping the last reference
/// releases the hardware handle (`TPM2_FlushContext`). Also the signing interface behind
/// `tls_accept_with_key` (software keys implement it too, via [`crate::SoftEcdsaP384`]).
pub trait P384Signer: Send + Sync {
    /// The 97-byte uncompressed SEC1 public key (`0x04 || x || y`).
    fn public_key(&self) -> Vec<u8>;
    /// ECDSA over `digest` (the SHA-384 of the message): 96-byte raw `r || s` (48 B BE each).
    fn sign_digest(&self, digest: &[u8; 48]) -> Result<Vec<u8>, i64>;
}

fn fixed<const N: usize>(seed: &[u8]) -> Result<Zeroizing<[u8; N]>, i64> {
    let mut out = Zeroizing::new([0u8; N]);
    if seed.len() != N {
        return Err(EINVAL);
    }
    out.copy_from_slice(seed);
    Ok(out)
}

impl OpenedKey {
    /// A hardware-resident ECDSA P-384 key (no scalar in RAM).
    pub fn native_ecdsa_p384(key: Arc<dyn P384Signer>) -> Self {
        let public_key = key.public_key();
        Self {
            key: VaultKey::NativeEcdsaP384(key),
            public_key,
        }
    }

    /// A hardware-resident HMAC key (no key bytes in RAM).
    pub fn native_hmac(key: Box<dyn NativeHmac>) -> Self {
        Self {
            key: VaultKey::Native(key),
            public_key: Vec::new(),
        }
    }

    /// Expands `seed` into the key of `alg`: the 32-byte FIPS 204 `xi` (`ml_dsa_87`), the
    /// 32-byte Ed25519 seed, the raw AES-256 / HMAC key, the 64-byte FIPS 203 `d || z`
    /// (`ml_kem_1024`), or a 32..=64-byte KDF secret. Any other length is `EINVAL`.
    pub fn from_seed(alg: u16, seed: &[u8]) -> Result<Self, i64> {
        let (lo, hi) = seed_len_range(alg).ok_or(EINVAL)?;
        if seed.len() < lo || seed.len() > hi {
            return Err(EINVAL);
        }
        Ok(match alg {
            KEY_ALG_ML_DSA_87 => {
                let xi = fixed::<32>(seed)?;
                let (pk, sk) = mldsa87_keygen_from_seed(&xi);
                Self {
                    key: VaultKey::MlDsa87(sk),
                    public_key: pk,
                }
            }
            KEY_ALG_ED25519 => {
                let sk = fixed::<32>(seed)?;
                let (pk, _) = ed25519_keygen_from_seed(&sk);
                Self {
                    key: VaultKey::Ed25519(sk),
                    public_key: pk,
                }
            }
            KEY_ALG_AES_256_GCM => Self {
                key: VaultKey::Aes256Gcm(fixed::<32>(seed)?),
                public_key: Vec::new(),
            },
            KEY_ALG_HMAC_SHA256 => Self {
                key: VaultKey::HmacSha256(fixed::<32>(seed)?),
                public_key: Vec::new(),
            },
            KEY_ALG_HMAC_SHA384 => Self {
                key: VaultKey::HmacSha384(fixed::<48>(seed)?),
                public_key: Vec::new(),
            },
            KEY_ALG_HMAC_SHA512 => Self {
                key: VaultKey::HmacSha512(fixed::<64>(seed)?),
                public_key: Vec::new(),
            },
            KEY_ALG_ML_KEM_1024 => {
                let dz = fixed::<64>(seed)?;
                let (ek, dk) = mlkem1024_keygen_from_seed(&dz);
                Self {
                    key: VaultKey::MlKem1024(dk),
                    public_key: ek,
                }
            }
            KEY_ALG_KDF_SECRET => Self {
                key: VaultKey::KdfSecret(Zeroizing::new(seed.to_vec())),
                public_key: Vec::new(),
            },
            KEY_ALG_ECDSA_P384 => {
                // 48 B big-endian scalar, strictly in 1..n-1 (else EINVAL, never a panic).
                let sk = fixed::<48>(seed)?;
                let pk = ecdsa_p384_pubkey_from_scalar(&sk)?;
                Self {
                    key: VaultKey::EcdsaP384(sk),
                    public_key: pk,
                }
            }
            _ => return Err(EINVAL),
        })
    }
}

/// A key backend, selected by URI scheme. `tpm2://` is served by [`crate::tpm2::Tpm2KeyProvider`];
/// the other reserved hardware schemes by [`UnavailableKeyProvider`].
pub trait KeyProvider: Send + Sync {
    /// URI schemes (the part before `://`) this provider serves.
    fn schemes(&self) -> &'static [&'static str];

    /// Checks the URI of a slot at configuration time (after the scheme is known to be ours).
    /// `Err(errno)` rejects the slot; the usual code is `EINVAL`.
    fn validate(&self, scheme: &str, rest: &str) -> Result<(), i64>;

    /// Assurance tier of `slot` as served by this provider.
    fn tier(&self, slot: &KeySlotConfig) -> KeyAssuranceTier;

    /// Opens the key of algorithm `alg` behind `slot` into RAM (or, for a hardware provider,
    /// into a session handle). Called with the slot already checked against the algorithm and
    /// tier floors.
    fn open(&self, slot: &KeySlotConfig, alg: u16) -> Result<OpenedKey, i64>;

    /// Whether this backend can honor a slot's `require_auth` floor (only TPM slots can). A
    /// manifest that sets it on any other backend is rejected at load.
    fn supports_require_auth(&self) -> bool {
        false
    }

    /// Called whenever a session handle opened from `slot` is released, destroyed or reclaimed
    /// (the `TPM2_FlushContext` / HSM session-close hook). The RAM copy is zeroized by the
    /// vault itself; the default does nothing.
    fn flush(&self, slot: &KeySlotConfig) {
        let _ = slot;
    }
}

/// Ephemeral-slot seeds by label.
type EphemeralSeeds = BTreeMap<String, (u16, Zeroizing<Vec<u8>>)>;

/// `software://ephemeral/<label>` and `file://<path>`: both `Software` tier.
#[derive(Default)]

pub struct SoftwareKeyProvider {
    /// Ephemeral-slot seeds by label: `(alg, seed)`, generated on first open and retained for
    /// the life of the provider (the process, for the global store).
    ephemeral: Mutex<EphemeralSeeds>,
}

impl SoftwareKeyProvider {
    fn open_ephemeral(&self, label: &str, alg: u16) -> Result<OpenedKey, i64> {
        let (_, hi) = seed_len_range(alg).ok_or(EINVAL)?;
        let mut map = self.ephemeral.lock().map_err(|_| EIO)?;
        if let Some((bound, seed)) = map.get(label) {
            if *bound != alg {
                return Err(EACCES);
            }
            return OpenedKey::from_seed(alg, seed);
        }
        let mut seed = Zeroizing::new(vec![0u8; hi]);
        OsRng.try_fill_bytes(&mut seed).map_err(|_| EIO)?;
        let opened = OpenedKey::from_seed(alg, &seed)?;
        map.insert(label.to_string(), (alg, seed));
        Ok(opened)
    }

    fn open_file(&self, path: &str, alg: u16) -> Result<OpenedKey, i64> {
        let (lo, hi) = seed_len_range(alg).ok_or(EINVAL)?;
        let raw = read_key_file(path)?;
        let seed = parse_key_material(&raw, lo, hi)?;
        OpenedKey::from_seed(alg, &seed)
    }
}

/// Reads at most [`MAX_KEY_FILE_BYTES`] from exactly `path` (a regular file; symlinks resolve
/// as the OS resolves them, nothing else is consulted). Larger files, directories and special
/// files are `EINVAL`; every I/O failure is `EIO`.
fn read_key_file(path: &str) -> Result<Zeroizing<Vec<u8>>, i64> {
    // Windows does not even open a directory.
    if cfg!(windows) && std::path::Path::new(path).is_dir() {
        return Err(EINVAL);
    }
    let file = std::fs::File::open(path).map_err(|_| EIO)?;
    let meta = file.metadata().map_err(|_| EIO)?;
    if !meta.is_file() || meta.len() > MAX_KEY_FILE_BYTES as u64 {
        return Err(EINVAL);
    }
    // Pre-sized so the buffer never reallocates (a realloc would leave an un-zeroized copy).
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_KEY_FILE_BYTES + 1));
    file.take(MAX_KEY_FILE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| EIO)?;
    if buf.len() > MAX_KEY_FILE_BYTES {
        return Err(EINVAL);
    }
    Ok(buf)
}

/// The `file://` encoding rule. After trimming ASCII whitespace (space, `\t`, `\r`, `\n`) from
/// BOTH ends, a non-empty even-length run of only ASCII hex digits is hex and must decode to a
/// length in `lo..=hi`. Anything else is raw bytes (never trimmed) whose full length must lie in
/// `lo..=hi`. There is no other tolerance: no `0x` prefix, no inner whitespace, no base64.
pub fn parse_key_material(data: &[u8], lo: usize, hi: usize) -> Result<Zeroizing<Vec<u8>>, i64> {
    let is_ws = |b: &u8| matches!(*b, b' ' | b'\t' | b'\r' | b'\n');
    let start = data.iter().position(|b| !is_ws(b)).unwrap_or(data.len());
    let end = data
        .iter()
        .rposition(|b| !is_ws(b))
        .map_or(start, |i| i + 1);
    let trimmed = &data[start..end];
    if !trimmed.is_empty()
        && trimmed.len().is_multiple_of(2)
        && trimmed.iter().all(|b| b.is_ascii_hexdigit())
    {
        let n = trimmed.len() / 2;
        if n < lo || n > hi {
            return Err(EINVAL);
        }
        let nib = |b: u8| match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            _ => b - b'A' + 10,
        };
        let mut out = Zeroizing::new(Vec::with_capacity(n));
        for pair in trimmed.as_chunks::<2>().0 {
            out.push(nib(pair[0]) << 4 | nib(pair[1]));
        }
        return Ok(out);
    }
    if data.len() < lo || data.len() > hi {
        return Err(EINVAL);
    }
    Ok(Zeroizing::new(data.to_vec()))
}

impl KeyProvider for SoftwareKeyProvider {
    fn schemes(&self) -> &'static [&'static str] {
        &["software", "file"]
    }

    fn validate(&self, scheme: &str, rest: &str) -> Result<(), i64> {
        match scheme {
            "software" => match rest.strip_prefix("ephemeral/") {
                Some(label) if valid_slot_name(label) => Ok(()),
                _ => Err(EINVAL),
            },
            "file" if !rest.is_empty() && !rest.contains('\0') => Ok(()),
            _ => Err(EINVAL),
        }
    }

    fn tier(&self, _slot: &KeySlotConfig) -> KeyAssuranceTier {
        KeyAssuranceTier::Software
    }

    fn open(&self, slot: &KeySlotConfig, alg: u16) -> Result<OpenedKey, i64> {
        match slot.scheme_and_rest() {
            ("software", rest) => match rest.strip_prefix("ephemeral/") {
                Some(label) => self.open_ephemeral(label, alg),
                None => Err(EINVAL),
            },
            ("file", path) => self.open_file(path, alg),
            _ => Err(EINVAL),
        }
    }
}

/// The reserved hardware / remote schemes (`pkcs11`, `enclave`, `kms`): accepted by
/// configuration, but every open answers `ENOSYS` until a real provider is registered over
/// them. (`tpm2` and `tpm2+swtpm` are served by [`crate::tpm2::Tpm2KeyProvider`] since 19c.)
pub struct UnavailableKeyProvider {
    schemes: &'static [&'static str],
}

impl UnavailableKeyProvider {
    pub const fn new(schemes: &'static [&'static str]) -> Self {
        Self { schemes }
    }
}

impl KeyProvider for UnavailableKeyProvider {
    fn schemes(&self) -> &'static [&'static str] {
        self.schemes
    }

    fn validate(&self, _scheme: &str, _rest: &str) -> Result<(), i64> {
        Ok(())
    }

    /// The tier these backends will claim once implemented, so a `--min-key-tier` floor never
    /// masks `ENOSYS` with `EACCES`.
    fn tier(&self, _slot: &KeySlotConfig) -> KeyAssuranceTier {
        KeyAssuranceTier::HardwareNative
    }

    fn open(&self, _slot: &KeySlotConfig, _alg: u16) -> Result<OpenedKey, i64> {
        Err(ENOSYS)
    }
}

/// The slot table, tier floor and provider registry shared by every vault of one host.
pub struct KeyStore {
    slots: BTreeMap<String, KeySlotConfig>,
    providers: BTreeMap<&'static str, Arc<dyn KeyProvider>>,
    min_tier: KeyAssuranceTier,
    granted: bool,
}

impl Default for KeyStore {
    fn default() -> Self {
        let mut s = Self {
            slots: BTreeMap::new(),
            providers: BTreeMap::new(),
            min_tier: KeyAssuranceTier::Software,
            granted: false,
        };
        s.register_provider(Arc::new(SoftwareKeyProvider::default()));
        s.register_provider(Arc::new(UnavailableKeyProvider::new(&[
            "pkcs11", "enclave", "kms",
        ])));
        s.register_provider(Arc::new(crate::tpm2::Tpm2KeyProvider::default()));
        s
    }
}

impl KeyStore {
    /// Registers `provider` for each scheme it serves, replacing whatever served it before
    /// (the extension point 19c uses for `tpm2://`).
    pub fn register_provider(&mut self, provider: Arc<dyn KeyProvider>) {
        for scheme in provider.schemes() {
            self.providers.insert(scheme, Arc::clone(&provider));
        }
    }

    /// Grants the `Cap<KeyStore>` surface (opens answer `EACCES` until this is called).
    pub fn allow(&mut self) {
        self.granted = true;
    }

    pub fn is_granted(&self) -> bool {
        self.granted
    }

    /// Raises the assurance floor to at least `tier`; a floor is never lowered.
    pub fn raise_min_tier(&mut self, tier: KeyAssuranceTier) {
        self.min_tier = self.min_tier.max(tier);
    }

    pub fn min_tier(&self) -> KeyAssuranceTier {
        self.min_tier
    }

    pub fn slot(&self, name: &str) -> Option<&KeySlotConfig> {
        self.slots.get(name)
    }

    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    /// Binds slot `name` to `uri`. `EINVAL` for a bad name, an unknown URI scheme or a URI the
    /// provider rejects; `EEXIST` for a name already bound. Grants the keystore.
    pub fn configure_slot(
        &mut self,
        name: &str,
        uri: &str,
        alg: Option<u16>,
        min_tier: KeyAssuranceTier,
    ) -> Result<(), i64> {
        self.configure_slot_ext(name, uri, alg, min_tier, false)
    }

    /// [`KeyStore::configure_slot`] with the `require_auth` floor (`EINVAL` when the slot's
    /// backend cannot enforce it).
    pub fn configure_slot_ext(
        &mut self,
        name: &str,
        uri: &str,
        alg: Option<u16>,
        min_tier: KeyAssuranceTier,
        require_auth: bool,
    ) -> Result<(), i64> {
        if !valid_slot_name(name) {
            return Err(EINVAL);
        }
        let (scheme, rest) = split_uri(uri).ok_or(EINVAL)?;
        let provider = self.providers.get(scheme).ok_or(EINVAL)?;
        provider.validate(scheme, rest)?;
        if require_auth && !provider.supports_require_auth() {
            return Err(EINVAL);
        }
        if self.slots.contains_key(name) {
            return Err(EEXIST);
        }
        self.slots.insert(
            name.to_string(),
            KeySlotConfig {
                name: name.to_string(),
                uri: uri.to_string(),
                alg,
                min_tier,
                require_auth,
            },
        );
        self.granted = true;
        Ok(())
    }

    /// Resolves and opens slot `name` as algorithm `alg`.
    pub(crate) fn open(&self, name: &str, alg: u16) -> Result<OpenedKey, i64> {
        if !self.granted {
            return Err(EACCES);
        }
        if !valid_slot_name(name) {
            return Err(EINVAL);
        }
        let slot = self.slots.get(name).ok_or(ENOENT)?;
        if slot.alg.is_some_and(|a| a != alg) {
            return Err(EACCES);
        }
        let (scheme, _) = slot.scheme_and_rest();
        let provider = self.providers.get(scheme).ok_or(ENOSYS)?;
        if provider.tier(slot) < self.min_tier.max(slot.min_tier) {
            return Err(EACCES);
        }
        provider.open(slot, alg)
    }

    /// Tells the provider behind `slot` that a session handle went away.
    pub(crate) fn flush(&self, name: &str) {
        if let Some(slot) = self.slots.get(name) {
            if let Some(p) = self.providers.get(slot.scheme_and_rest().0) {
                p.flush(slot);
            }
        }
    }

    /// Applies a `--key-policy` manifest (see [`KeyPolicyFile`]). Validates everything before
    /// changing anything, so a rejected manifest leaves the store untouched.
    pub fn load_policy_bytes(&mut self, raw: &[u8]) -> Result<(), String> {
        let policy: KeyPolicyFile =
            serde_json::from_slice(raw).map_err(|e| format!("invalid key policy JSON: {e}"))?;
        let floor = match &policy.min_key_tier {
            Some(t) => Some(KeyAssuranceTier::from_name(t).ok_or_else(|| {
                format!("key policy: unknown min_key_tier '{t}' (software|hw-sealed|hw-native)")
            })?),
            None => None,
        };
        let mut staged = Vec::with_capacity(policy.slots.len());
        let mut seen = std::collections::BTreeSet::new();
        for s in &policy.slots {
            if !valid_slot_name(&s.name) {
                return Err(format!(
                    "key policy: invalid slot name '{}' (allowed: [A-Za-z0-9._-]{{1,64}})",
                    s.name
                ));
            }
            if !seen.insert(s.name.clone()) || self.slots.contains_key(&s.name) {
                return Err(format!("key policy: duplicate slot '{}'", s.name));
            }
            let alg = key_alg_from_name(&s.alg).ok_or_else(|| {
                format!("key policy: slot '{}' has unknown alg '{}'", s.name, s.alg)
            })?;
            let tier = match &s.tier {
                Some(t) => KeyAssuranceTier::from_name(t).ok_or_else(|| {
                    format!(
                        "key policy: slot '{}' has unknown tier '{t}' (software|hw-sealed|hw-native)",
                        s.name
                    )
                })?,
                None => KeyAssuranceTier::Software,
            };
            let (scheme, rest) = split_uri(&s.uri).ok_or_else(|| {
                format!(
                    "key policy: slot '{}' uri '{}' has no scheme",
                    s.name, s.uri
                )
            })?;
            let provider = self.providers.get(scheme).ok_or_else(|| {
                format!(
                    "key policy: slot '{}' has unsupported uri scheme '{scheme}'",
                    s.name
                )
            })?;
            provider.validate(scheme, rest).map_err(|e| {
                format!(
                    "key policy: slot '{}' uri '{}' rejected (errno {e})",
                    s.name, s.uri
                )
            })?;
            if s.require_auth && !provider.supports_require_auth() {
                return Err(format!(
                    "key policy: slot '{}': require_auth is only valid for tpm2 slots",
                    s.name
                ));
            }
            staged.push((s.name.clone(), s.uri.clone(), alg, tier, s.require_auth));
        }
        if let Some(f) = floor {
            self.raise_min_tier(f);
        }
        for (name, uri, alg, tier, require_auth) in staged {
            self.configure_slot_ext(&name, &uri, Some(alg), tier, require_auth)
                .map_err(|e| format!("key policy: slot '{name}': errno {e}"))?;
        }
        self.granted = true;
        Ok(())
    }

    /// Reads and applies a `--key-policy <path.json>` manifest.
    pub fn load_policy_file(&mut self, path: &str) -> Result<(), String> {
        let f = std::fs::File::open(path)
            .map_err(|e| format!("failed to read key policy '{path}': {e}"))?;
        let mut raw = Vec::new();
        f.take(MAX_POLICY_FILE_BYTES as u64 + 1)
            .read_to_end(&mut raw)
            .map_err(|e| format!("failed to read key policy '{path}': {e}"))?;
        if raw.len() > MAX_POLICY_FILE_BYTES {
            return Err(format!("key policy '{path}' is larger than 1 MiB"));
        }
        self.load_policy_bytes(&raw)
    }
}

/// The `--key-policy` manifest. Unknown fields are rejected at every level.
///
/// ```json
/// {
///   "min_key_tier": "software",
///   "slots": [
///     { "name": "jwt-2026-q1", "uri": "file:///etc/binaric/jwt.key", "alg": "hmac_sha384" },
///     { "name": "dev-kem", "uri": "software://ephemeral/dev", "alg": "ml_kem_1024", "tier": "software" },
///     { "name": "vault", "uri": "tpm2:///dev/tpmrm0?blob=/etc/binaric/vault.btpm&auth=file:/run/secrets/vault.pass",
///       "alg": "ml_dsa_87", "tier": "hw-sealed", "require_auth": true }
///   ]
/// }
/// ```
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPolicyFile {
    /// Optional global assurance floor (`software` | `hw-sealed` | `hw-native`).
    #[serde(default)]
    pub min_key_tier: Option<String>,
    pub slots: Vec<KeyPolicySlot>,
}

/// One slot of a [`KeyPolicyFile`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPolicySlot {
    /// `[A-Za-z0-9._-]{1,64}`.
    pub name: String,
    /// `software://ephemeral/<label>`, `file://<path>`, or a reserved hardware scheme.
    pub uri: String,
    /// Expected algorithm, as `KeyAlg::name()` (`ml_dsa_87`, `hmac_sha384`, ...).
    pub alg: String,
    /// Optional per-slot assurance floor; the slot opens only on a backend at least this strong.
    #[serde(default)]
    pub tier: Option<String>,
    /// Optional `true`: refuse (`EACCES` at open) any TPM blob that is not protected by an
    /// authValue (`auth_required` false or absent), so a no-auth blob cannot be swapped in for
    /// a protected one. TPM slots only; default `false`.
    #[serde(default)]
    pub require_auth: bool,
}

/// The key-store host flags, parsed identically by `binaric run`, `binaric-runtime` and (through
/// the C FFI) compiled native ELFs: `--key-slot <name>=<uri>` (repeatable), `--key-policy
/// <path.json>`, `--min-key-tier <tier>`, `--allow-keystore`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyFlags {
    pub slots: Vec<(String, String)>,
    pub policy: Option<String>,
    /// `None` is the default floor (`software`).
    pub min_tier: Option<KeyAssuranceTier>,
    pub allow: bool,
}

impl KeyFlags {
    /// Parses one `--key-slot` value (`name=uri`, split at the first `=`) and records it.
    pub fn add_slot_arg(&mut self, raw: &str) -> Result<(), String> {
        let (name, uri) = raw
            .split_once('=')
            .ok_or_else(|| format!("invalid --key-slot '{raw}' (expected <name>=<uri>)"))?;
        if !valid_slot_name(name) {
            return Err(format!(
                "invalid --key-slot name '{name}' (allowed: [A-Za-z0-9._-]{{1,64}})"
            ));
        }
        self.slots.push((name.to_string(), uri.to_string()));
        Ok(())
    }

    pub fn set_min_tier_arg(&mut self, raw: &str) -> Result<(), String> {
        let t = KeyAssuranceTier::from_name(raw).ok_or_else(|| {
            format!("invalid --min-key-tier '{raw}' (expected software|hw-sealed|hw-native)")
        })?;
        self.min_tier = Some(self.min_tier.map_or(t, |old| old.max(t)));
        Ok(())
    }

    /// `true` when any flag that grants `Cap<KeyStore>` was given (`--key-slot`, `--key-policy`
    /// or `--allow-keystore`). `--min-key-tier` alone grants nothing.
    pub fn grants_keystore(&self) -> bool {
        self.allow || self.policy.is_some() || !self.slots.is_empty()
    }

    /// Applies every flag to `vault`. Does nothing (and so grants nothing) when no granting
    /// flag was given.
    pub fn apply(&self, vault: &mut crate::KeyVault) -> Result<(), String> {
        if let Some(t) = self.min_tier {
            vault.set_min_tier(t);
        }
        if let Some(p) = &self.policy {
            vault.load_policy_file(p)?;
        }
        for (name, uri) in &self.slots {
            vault.configure_slot(name, uri).map_err(|e| {
                format!(
                    "--key-slot {name}={uri}: {} (errno {e})",
                    match e {
                        EINVAL => "invalid slot name, malformed uri or unknown uri scheme",
                        EEXIST => "slot already configured",
                        _ => "rejected",
                    }
                )
            })?;
        }
        if self.allow {
            vault.allow_keystore();
        }
        Ok(())
    }
}
