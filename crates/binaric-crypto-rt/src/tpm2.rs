//! v0.19c pure-Rust TCG TPM 2.0 client, `.btpm` blobs and the `tpm2://` / `tpm2+swtpm://`
//! [`KeyProvider`] (SEALED_KEYS_v0.19.md section 5).
//!
//! No `libtss2`, no C FFI: big-endian command frames are marshaled by hand and exchanged over
//! `/dev/tpmrm0` (raw frames to the kernel resource manager) or an `swtpm` TCP / Unix socket.
//!
//! # Command subset
//!
//! `Startup` (emulators only), `GetCapability`, `CreatePrimary` (owner hierarchy, transient,
//! empty auth), `Create`, `Load`, `Unseal`, `FlushContext`, `HMAC_Start` + `SequenceUpdate` +
//! `SequenceComplete`, `PCR_Read`, `StartAuthSession` (policy and trial), `PolicyPCR`, `PolicyAuthValue` and
//! `PolicyGetDigest`. Nothing here ever writes NV, evicts, extends a PCR, changes an
//! authorization value or touches the dictionary-attack parameters.
//!
//! # Errno contract
//!
//! [`TpmError::errno`] maps every failure onto the `key_open_*` error set
//! (SEALED_KEYS_v0.19.md section 3.2):
//!
//! | TPM condition | errno |
//! | --- | --- |
//! | SRK Name differs from the blob's pin, authorization / policy / PCR / lockout / hierarchy / disabled (`AUTH_FAIL`, `BAD_AUTH`, `POLICY_FAIL`, `POLICY`, `PCR`, `PCR_CHANGED`, `LOCKOUT`, ...) or a PCR policy that does not match the live PCRs | `EACCES` (13) |
//! | any other format-1 (parameter / handle / session) error: bad value, size, scheme, hash, curve, integrity, ... | `EINVAL` (22) |
//! | `COMMAND_CODE` (command not implemented) | `ENOSYS` (38) |
//! | session integrity failure (response HMAC mismatch), transport I/O failure, malformed / oversize / truncated response, resource exhaustion, `FAILURE`, `RETRY`, any other warning | `EIO` (5) |
//!
//! # Parameter encryption (v0.19d)
//!
//! Sealed secrets never cross the TPM interface in the clear. `Create` (sealing a seed or an
//! imported HMAC key, `inSensitive`) and `Unseal` (`outData`) carry an extra salted, unbound
//! HMAC session (`StartAuthSession(tpmKey = SRK, bind = TPM_RH_NULL, TPM_SE_HMAC, AES-CFB,
//! SHA-256)`) with the `decrypt` / `encrypt` attribute, and the response HMAC is verified on
//! every reply: a mismatch is `EIO` and nothing is decrypted. The salt is an ephemeral ECDH
//! secret run through KDFe (ECC SRK) or an RSA-OAEP secret (RSA SRK). The SRK Name is pinned
//! in `.btpm` schema 2 (`srk_name_hex`) and a mismatch is `EACCES`. The session fails closed:
//! there is no fallback to clear parameters. Design and limits: BEDROCK_CONTRACTS.md.
//!
//! # authValues (v0.19e)
//!
//! `key create --auth` protects an object with `H(passphrase)`. The value travels only inside
//! `inSensitive.userAuth` (under the decrypt session) and afterwards only as part of the HMAC /
//! CFB key (`sessionKey || authValue`) of a salted HMAC or policy session; a password session is
//! never used for such an object. Wrong passphrase and DA lockout are `EACCES` (`TPM_RC_AUTH_FAIL`,
//! `TPM_RC_BAD_AUTH`, `TPM_RC_LOCKOUT`).

use crate::keystore::{
    key_alg_from_name, parse_key_material, seed_len_range, valid_slot_name, KeyAssuranceTier,
    KeyProvider, KeySlotConfig, NativeHmac, OpenedKey, P384Signer, EACCES, EINVAL, EIO, ENOSYS,
};
use crate::tpm2_sess as sess;
use crate::{
    ecdsa_p384_keygen, KEY_ALG_AES_256_GCM, KEY_ALG_ECDSA_P384, KEY_ALG_HMAC_SHA256,
    KEY_ALG_HMAC_SHA384, KEY_ALG_HMAC_SHA512, KEY_ALG_KDF_SECRET, KEY_ALG_ML_DSA_87,
    KEY_ALG_ML_KEM_1024,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------------------------
// constants
// ---------------------------------------------------------------------------------------------

pub const ST_NO_SESSIONS: u16 = 0x8001;
pub const ST_SESSIONS: u16 = 0x8002;

const CC_STARTUP: u32 = 0x0000_0144;
const CC_CREATE_PRIMARY: u32 = 0x0000_0131;
const CC_CREATE: u32 = 0x0000_0153;
const CC_LOAD: u32 = 0x0000_0157;
const CC_UNSEAL: u32 = 0x0000_015E;
const CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
const CC_HMAC_START: u32 = 0x0000_015B;
const CC_SEQUENCE_UPDATE: u32 = 0x0000_015C;
const CC_SEQUENCE_COMPLETE: u32 = 0x0000_013E;
const CC_PCR_READ: u32 = 0x0000_017E;
const CC_START_AUTH_SESSION: u32 = 0x0000_0176;
const CC_POLICY_PCR: u32 = 0x0000_017F;
const CC_POLICY_GET_DIGEST: u32 = 0x0000_0189;
const CC_POLICY_AUTH_VALUE: u32 = 0x0000_016B;
const CC_GET_CAPABILITY: u32 = 0x0000_017A;
const CC_SIGN: u32 = 0x0000_015D;

pub const RH_OWNER: u32 = 0x4000_0001;
pub const RH_NULL: u32 = 0x4000_0007;
pub const RS_PW: u32 = 0x4000_0009;

pub const ALG_RSA: u16 = 0x0001;
pub const ALG_SHA1: u16 = 0x0004;
pub const ALG_HMAC: u16 = 0x0005;
pub const ALG_AES: u16 = 0x0006;
pub const ALG_KEYEDHASH: u16 = 0x0008;
pub const ALG_SHA256: u16 = 0x000B;
pub const ALG_SHA384: u16 = 0x000C;
pub const ALG_SHA512: u16 = 0x000D;
pub const ALG_NULL: u16 = 0x0010;
pub const ALG_ECC: u16 = 0x0023;
pub const ALG_CFB: u16 = 0x0043;
pub const ALG_ECDSA: u16 = 0x0018;
/// `TPM_ST_HASHCHECK`: the tag of the (null) validation ticket of an unrestricted `TPM2_Sign`.
const ST_HASHCHECK: u16 = 0x8024;

pub const ECC_NIST_P384: u16 = 0x0004;

const CAP_ALGS: u32 = 0;
const CAP_HANDLES: u32 = 1;
const CAP_PCRS: u32 = 5;
const CAP_PROPERTIES: u32 = 6;
const CAP_ECC_CURVES: u32 = 8;

const PT_INPUT_BUFFER: u32 = 0x10D;
const PT_MAX_COMMAND_SIZE: u32 = 0x11E;
const PT_MAX_DIGEST: u32 = 0x120;
const PT_FAMILY: u32 = 0x100;
/// `TPM_PT_PERMANENT`: bit 9 is `inLockout`.
const PT_PERMANENT: u32 = 0x200;
/// `TPM_PT_LOCKOUT_COUNTER`: the dictionary-attack `failedTries` counter.
const PT_LOCKOUT_COUNTER: u32 = 0x20E;
const PERMANENT_IN_LOCKOUT: u32 = 1 << 9;

pub const HR_TRANSIENT: u32 = 0x8000_0000;
pub const HR_LOADED_SESSION: u32 = 0x0200_0000;
pub const HR_SAVED_SESSION: u32 = 0x0300_0000;

const SE_HMAC: u8 = 0x00;
const SE_POLICY: u8 = 0x01;
const SE_TRIAL: u8 = 0x03;

const ATTR_CONTINUE: u8 = 0x01;
const ATTR_DECRYPT: u8 = 0x20;
const ATTR_ENCRYPT: u8 = 0x40;
/// authHash of the parameter-encryption session.
const ENC_AUTH_HASH: u16 = ALG_SHA256;

/// Largest frame (command or response) accepted in either direction.
pub const MAX_FRAME: usize = 8192;
/// `TPM_PT_INPUT_BUFFER` is never trusted above this (`MAX_DIGEST_BUFFER` of every TPM profile).
const MAX_INPUT_BUFFER: u32 = 1024;
/// Highest PCR index (the PC client profile has 24 PCRs).
pub const MAX_PCR: u8 = 23;
/// Largest `.btpm` file read.
pub const MAX_BLOB_BYTES: usize = 64 * 1024;

/// SRK profiles in order of preference (SEALED_KEYS_v0.19.md section 5; the middle one is a
/// documented extension for chips that have P-384 and AES-256 but no SHA-384).
pub const SRK_PROFILES: [&str; 3] = [
    "ecc-p384-sha384-aes256",
    "ecc-p384-sha256-aes256",
    "rsa2048-sha256-aes128",
];

// TPMA_OBJECT bits.
const OA_FIXED_TPM: u32 = 1 << 1;
const OA_FIXED_PARENT: u32 = 1 << 4;
const OA_SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
const OA_USER_WITH_AUTH: u32 = 1 << 6;
const OA_NO_DA: u32 = 1 << 10;
const OA_RESTRICTED: u32 = 1 << 16;
const OA_DECRYPT: u32 = 1 << 17;
const OA_SIGN: u32 = 1 << 18;

// ---------------------------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------------------------

/// A structured TPM / transport failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TpmError {
    /// Transport I/O failure (open, read, write, connect, timeout).
    Io(String),
    /// A response (or a value inside it) was truncated, oversize or inconsistent.
    Malformed(&'static str),
    /// The TPM answered with a non-zero response code.
    Rc { rc: u32, cc: u32 },
    /// The object's PCR policy does not match the live PCRs (no authorization was attempted).
    PolicyMismatch,
    /// The TPM does not offer what the operation needs.
    Unsupported(String),
    /// A response failed session integrity verification (HMAC, tag, nonce or attributes):
    /// the reply was altered or did not come from the session's TPM. Nothing was decrypted.
    Integrity(&'static str),
    /// The recreated SRK's Name differs from the one pinned in the blob: an unknown or
    /// substituted storage key. No salt was ever sent to it.
    SrkMismatch,
}

impl std::fmt::Display for TpmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TpmError::Io(e) => write!(f, "TPM transport error: {e}"),
            TpmError::Malformed(w) => write!(f, "malformed TPM response: {w}"),
            TpmError::Rc { rc, cc } => {
                write!(f, "TPM returned {} for command 0x{cc:08x}", rc_name(*rc))
            }
            TpmError::PolicyMismatch => write!(f, "PCR policy does not match the live PCR values"),
            TpmError::Unsupported(s) => write!(f, "TPM does not support: {s}"),
            TpmError::Integrity(w) => write!(f, "TPM response failed session integrity: {w}"),
            TpmError::SrkMismatch => {
                write!(f, "SRK Name does not match the one pinned in the blob")
            }
        }
    }
}

impl std::error::Error for TpmError {}

impl TpmError {
    /// The `key_open_*` errno (see the module docs for the table).
    pub fn errno(&self) -> i64 {
        match self {
            TpmError::PolicyMismatch | TpmError::SrkMismatch => EACCES,
            TpmError::Rc { rc, .. } => rc_errno(*rc),
            TpmError::Unsupported(_)
            | TpmError::Io(_)
            | TpmError::Malformed(_)
            | TpmError::Integrity(_) => EIO,
        }
    }

    /// `TPM_RC_LOCKOUT`: the dictionary-attack lockout is active.
    pub fn is_lockout(&self) -> bool {
        matches!(self, TpmError::Rc { rc: 0x921, .. })
    }

    /// `TPM_RC_AUTH_FAIL` / `TPM_RC_BAD_AUTH`: the authValue was wrong.
    pub fn is_auth_failure(&self) -> bool {
        matches!(self, TpmError::Rc { rc, .. } if is_fmt1(*rc) && matches!(fmt1_base(*rc), 0x8E | 0xA2))
    }

    /// The raw response code, when there is one.
    pub fn rc(&self) -> Option<u32> {
        match self {
            TpmError::Rc { rc, .. } => Some(*rc),
            _ => None,
        }
    }
}

fn is_fmt1(rc: u32) -> bool {
    rc & 0x80 != 0
}

/// Format-one base code (`0x80 | error number`), parameter / handle / session bits stripped.
fn fmt1_base(rc: u32) -> u32 {
    0x80 | (rc & 0x3F)
}

fn rc_errno(rc: u32) -> i64 {
    if is_fmt1(rc) {
        return match fmt1_base(rc) {
            // AUTH_FAIL, BAD_AUTH, POLICY_FAIL, POLICY_CC, EXPIRED, PP, HIERARCHY
            0x8E | 0xA2 | 0x9D | 0xA4 | 0xA3 | 0x90 | 0x85 => EACCES,
            // HANDLE (a stale / foreign handle is an internal error, not caller input)
            0x8B => EIO,
            _ => EINVAL,
        };
    }
    match rc {
        // AUTH_TYPE, AUTH_MISSING, POLICY, PCR, PCR_CHANGED, DISABLED, EXCLUSIVE,
        // AUTH_UNAVAILABLE, LOCKOUT
        0x124 | 0x125 | 0x126 | 0x127 | 0x128 | 0x120 | 0x121 | 0x12F | 0x921 => EACCES,
        0x143 => ENOSYS,
        _ => EIO,
    }
}

/// `TPM_RC_*` name for diagnostics (falls back to hex).
pub fn rc_name(rc: u32) -> String {
    if is_fmt1(rc) {
        let base = match fmt1_base(rc) {
            0x81 => "ASYMMETRIC",
            0x82 => "ATTRIBUTES",
            0x83 => "HASH",
            0x84 => "VALUE",
            0x85 => "HIERARCHY",
            0x87 => "KEY_SIZE",
            0x88 => "MGF",
            0x89 => "MODE",
            0x8A => "TYPE",
            0x8B => "HANDLE",
            0x8C => "KDF",
            0x8D => "RANGE",
            0x8E => "AUTH_FAIL",
            0x8F => "NONCE",
            0x90 => "PP",
            0x92 => "SCHEME",
            0x95 => "SIZE",
            0x96 => "SYMMETRIC",
            0x97 => "TAG",
            0x98 => "SELECTOR",
            0x9A => "INSUFFICIENT",
            0x9B => "SIGNATURE",
            0x9C => "KEY",
            0x9D => "POLICY_FAIL",
            0x9F => "INTEGRITY",
            0xA0 => "TICKET",
            0xA1 => "RESERVED_BITS",
            0xA2 => "BAD_AUTH",
            0xA3 => "EXPIRED",
            0xA4 => "POLICY_CC",
            0xA5 => "BINDING",
            0xA6 => "CURVE",
            0xA7 => "ECC_POINT",
            _ => "FMT1",
        };
        let loc = if rc & 0x40 != 0 {
            format!("(parameter {})", (rc >> 8) & 0xF)
        } else if rc & 0x800 != 0 {
            format!("(session {})", (rc >> 8) & 0x7)
        } else {
            format!("(handle {})", (rc >> 8) & 0x7)
        };
        return format!("TPM_RC_{base}{loc} [0x{rc:03x}]");
    }
    let n = {
        match rc {
            0 => "SUCCESS",
            0x100 => "INITIALIZE",
            0x101 => "FAILURE",
            0x103 => "SEQUENCE",
            0x10B => "PRIVATE",
            0x119 => "HMAC",
            0x120 => "DISABLED",
            0x121 => "EXCLUSIVE",
            0x124 => "AUTH_TYPE",
            0x125 => "AUTH_MISSING",
            0x126 => "POLICY",
            0x127 => "PCR",
            0x128 => "PCR_CHANGED",
            0x12F => "AUTH_UNAVAILABLE",
            0x142 => "COMMAND_SIZE",
            0x143 => "COMMAND_CODE",
            0x144 => "AUTHSIZE",
            0x901 => "CONTEXT_GAP",
            0x902 => "OBJECT_MEMORY",
            0x903 => "SESSION_MEMORY",
            0x904 => "MEMORY",
            0x905 => "SESSION_HANDLES",
            0x906 => "OBJECT_HANDLES",
            0x908 => "YIELDED",
            0x909 => "CANCELED",
            0x90A => "TESTING",
            0x921 => "LOCKOUT",
            0x922 => "RETRY",
            _ => return format!("TPM_RC 0x{rc:03x}"),
        }
    };
    format!("TPM_RC_{n} [0x{rc:03x}]")
}

/// Parameter-class failures of `CreatePrimary` that mean "this template is not available".
fn is_template_unsupported(rc: u32) -> bool {
    is_fmt1(rc)
        && matches!(
            fmt1_base(rc),
            0x81 | 0x82
                | 0x83
                | 0x84
                | 0x87
                | 0x89
                | 0x8A
                | 0x8C
                | 0x8D
                | 0x92
                | 0x95
                | 0x96
                | 0xA6
        )
}

type TpmResult<T> = Result<T, TpmError>;

// ---------------------------------------------------------------------------------------------
// authorization passphrase sources
// ---------------------------------------------------------------------------------------------

/// Largest passphrase read from any source.
pub const MAX_PASSPHRASE_BYTES: usize = 1024;

/// Where an object's passphrase comes from. Never a literal: a passphrase on a command line or
/// in a slot URI would sit in `ps`, shell history and the blob's neighbours.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthSource {
    /// `env:VAR`: the environment variable's bytes, verbatim.
    Env(String),
    /// `file:PATH`: the file's bytes (a regular file of at most 1024 bytes); one trailing
    /// `\n` or `\r\n` is removed.
    File(String),
    /// `-`: standard input to EOF (CLI only), one trailing newline removed.
    Stdin,
}

/// A failed [`AuthSource::read`]: the errno the open path answers with and a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSourceError {
    pub errno: i64,
    pub msg: String,
}

impl std::fmt::Display for AuthSourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.msg)
    }
}

impl AuthSource {
    /// Parses `env:VAR`, `file:PATH` or (when `allow_stdin`) `-`. Anything else, notably a
    /// literal passphrase, is rejected.
    pub fn parse(spec: &str, allow_stdin: bool) -> Result<AuthSource, String> {
        if spec == "-" {
            return if allow_stdin {
                Ok(AuthSource::Stdin)
            } else {
                Err("an auth source of '-' (stdin) is only valid on the command line".into())
            };
        }
        if let Some(var) = spec.strip_prefix("env:") {
            if var.is_empty() || var.contains('=') || var.contains('\0') || var.contains('&') {
                return Err("env: auth source requires a valid environment variable name".into());
            }
            return Ok(AuthSource::Env(var.to_string()));
        }
        if let Some(path) = spec.strip_prefix("file:") {
            let path = path.strip_prefix("//").unwrap_or(path);
            if path.is_empty() || path.contains('\0') {
                return Err("file: auth source requires a path".into());
            }
            return Ok(AuthSource::File(path.to_string()));
        }
        Err("auth source must be env:VAR, file:PATH or - (stdin); a literal passphrase is never accepted".into())
    }

    /// Reads the passphrase (zeroizing). Empty is rejected: it would equal "no auth".
    pub fn read(&self) -> Result<Zeroizing<Vec<u8>>, AuthSourceError> {
        let err = |errno, msg: String| AuthSourceError { errno, msg };
        let mut buf = match self {
            AuthSource::Env(var) => match std::env::var_os(var) {
                #[cfg(unix)]
                Some(v) => {
                    use std::os::unix::ffi::OsStringExt;
                    Zeroizing::new(v.into_vec())
                }
                #[cfg(not(unix))]
                Some(v) => match v.into_string() {
                    Ok(s) => Zeroizing::new(s.into_bytes()),
                    Err(_) => {
                        return Err(err(
                            EINVAL,
                            format!(
                                "auth source env:{var}: environment variable is not valid UTF-8"
                            ),
                        ))
                    }
                },
                None => {
                    return Err(err(
                        EACCES,
                        format!("auth source env:{var}: environment variable is not set"),
                    ))
                }
            },
            AuthSource::File(path) => {
                let f = std::fs::File::open(path)
                    .map_err(|e| err(EIO, format!("auth source file:{path}: {e}")))?;
                let meta = f
                    .metadata()
                    .map_err(|e| err(EIO, format!("auth source file:{path}: {e}")))?;
                if !meta.is_file() || meta.len() > MAX_PASSPHRASE_BYTES as u64 {
                    return Err(err(
                        EINVAL,
                        format!(
                            "auth source file:{path}: not a regular file of at most 1024 bytes"
                        ),
                    ));
                }
                let mut b = Zeroizing::new(Vec::with_capacity(MAX_PASSPHRASE_BYTES + 1));
                f.take(MAX_PASSPHRASE_BYTES as u64 + 1)
                    .read_to_end(&mut b)
                    .map_err(|e| err(EIO, format!("auth source file:{path}: {e}")))?;
                b
            }
            AuthSource::Stdin => {
                let mut b = Zeroizing::new(Vec::with_capacity(MAX_PASSPHRASE_BYTES + 1));
                std::io::stdin()
                    .take(MAX_PASSPHRASE_BYTES as u64 + 1)
                    .read_to_end(&mut b)
                    .map_err(|e| err(EIO, format!("auth source stdin: {e}")))?;
                b
            }
        };
        if !matches!(self, AuthSource::Env(_)) && buf.last() == Some(&b'\n') {
            buf.pop();
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
        }
        if buf.len() > MAX_PASSPHRASE_BYTES {
            return Err(err(EINVAL, "passphrase is longer than 1024 bytes".into()));
        }
        if buf.is_empty() {
            return Err(err(EINVAL, "passphrase is empty".into()));
        }
        Ok(buf)
    }
}

/// The authValue of an object from its passphrase: `H_nameAlg(passphrase)`, which is exactly
/// the digest size of the object's nameAlg (the TPM rejects a longer authValue). No slow KDF:
/// an attacker cannot test guesses offline (the value never leaves the TPM and is not stored in
/// the blob); every guess is a TPM authorization the dictionary-attack protection counts and
/// rate-limits.
pub fn derive_auth_value(name_alg: u16, passphrase: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(sess::hash(name_alg, &[passphrase]))
}

// ---------------------------------------------------------------------------------------------
// bounded marshal / unmarshal
// ---------------------------------------------------------------------------------------------

/// Big-endian writer. Backed by a zeroizing buffer: commands can carry sealed secrets.
struct W(Zeroizing<Vec<u8>>);

impl W {
    fn new() -> Self {
        W(Zeroizing::new(Vec::with_capacity(256)))
    }
    fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }
    fn u16(&mut self, v: u16) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    fn raw(&mut self, b: &[u8]) -> &mut Self {
        self.0.extend_from_slice(b);
        self
    }
    /// `TPM2B`: `u16` size then the bytes. Callers never pass more than `u16::MAX`.
    fn b2(&mut self, b: &[u8]) -> &mut Self {
        debug_assert!(b.len() <= u16::MAX as usize);
        self.u16(b.len() as u16);
        self.raw(b)
    }
}

/// Bounded big-endian reader: every read checks the remaining length.
struct R<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> R<'a> {
    fn new(buf: &'a [u8]) -> Self {
        R { buf, pos: 0 }
    }
    fn left(&self) -> usize {
        self.buf.len() - self.pos
    }
    fn take(&mut self, n: usize) -> TpmResult<&'a [u8]> {
        if n > self.left() {
            return Err(TpmError::Malformed("truncated structure"));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn u8(&mut self) -> TpmResult<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> TpmResult<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> TpmResult<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn b2(&mut self) -> TpmResult<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
    /// A count that is about to drive a loop: it cannot exceed what is left to read.
    fn count(&mut self, min_item: usize) -> TpmResult<usize> {
        let n = self.u32()? as usize;
        match n.checked_mul(min_item.max(1)) {
            Some(t) if t <= self.left() => Ok(n),
            _ => Err(TpmError::Malformed("count exceeds response")),
        }
    }
}

/// One entry of a command's authorization area.
struct AuthEntry {
    handle: u32,
    nonce: Vec<u8>,
    attrs: u8,
    /// Empty for password and policy sessions; the command HMAC for an HMAC session.
    hmac: Vec<u8>,
}

impl AuthEntry {
    fn password() -> Self {
        AuthEntry {
            handle: RS_PW,
            nonce: Vec::new(),
            attrs: 0,
            hmac: Vec::new(),
        }
    }
}

fn build_cmd(cc: u32, handles: &[u32], auth: &[AuthEntry], params: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut w = W::new();
    w.u16(if auth.is_empty() {
        ST_NO_SESSIONS
    } else {
        ST_SESSIONS
    });
    w.u32(0); // size, patched below
    w.u32(cc);
    for h in handles {
        w.u32(*h);
    }
    if !auth.is_empty() {
        let mut a = W::new();
        for e in auth {
            a.u32(e.handle).b2(&e.nonce).u8(e.attrs).b2(&e.hmac);
        }
        w.u32(a.0.len() as u32);
        w.raw(&a.0);
    }
    w.raw(params);
    let n = w.0.len() as u32;
    w.0[2..6].copy_from_slice(&n.to_be_bytes());
    w.0
}

/// A parsed response frame.
struct Resp {
    tag: u16,
    body: Zeroizing<Vec<u8>>,
}

impl Resp {
    /// `(response handles, parameter area, response authorization area)`.
    fn split_full(&self, nhandles: usize) -> TpmResult<(Vec<u32>, &[u8], &[u8])> {
        if self.tag != ST_SESSIONS {
            return Err(TpmError::Integrity("response carries no session area"));
        }
        let mut r = R::new(&self.body);
        let mut hs = Vec::with_capacity(nhandles);
        for _ in 0..nhandles {
            hs.push(r.u32()?);
        }
        let n = r.u32()? as usize;
        let p = r.take(n)?;
        let a = r.take(r.left())?;
        Ok((hs, p, a))
    }

    /// `(response handles, parameter area)`.
    fn split(&self, nhandles: usize) -> TpmResult<(Vec<u32>, &[u8])> {
        let mut r = R::new(&self.body);
        let mut hs = Vec::with_capacity(nhandles);
        for _ in 0..nhandles {
            hs.push(r.u32()?);
        }
        if self.tag == ST_SESSIONS {
            let n = r.u32()? as usize;
            let p = r.take(n)?;
            Ok((hs, p))
        } else {
            let rest = r.take(r.left())?;
            Ok((hs, rest))
        }
    }
}

fn parse_frame(raw: Zeroizing<Vec<u8>>, cc: u32) -> TpmResult<Resp> {
    if raw.len() < 10 {
        return Err(TpmError::Malformed("response shorter than a header"));
    }
    let tag = u16::from_be_bytes([raw[0], raw[1]]);
    let size = u32::from_be_bytes([raw[2], raw[3], raw[4], raw[5]]) as usize;
    let rc = u32::from_be_bytes([raw[6], raw[7], raw[8], raw[9]]);
    if size != raw.len() {
        return Err(TpmError::Malformed(
            "response size field disagrees with frame",
        ));
    }
    if tag != ST_NO_SESSIONS && tag != ST_SESSIONS {
        return Err(TpmError::Malformed("unknown response tag"));
    }
    if rc != 0 {
        return Err(TpmError::Rc { rc, cc });
    }
    Ok(Resp {
        tag,
        body: Zeroizing::new(raw[10..].to_vec()),
    })
}

// ---------------------------------------------------------------------------------------------
// endpoints and transport
// ---------------------------------------------------------------------------------------------

/// Where a TPM is reached.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Endpoint {
    /// `/dev/tpmrm0` (kernel resource manager; raw frames).
    Device(String),
    /// `swtpm` data socket, `host:port`.
    Tcp(String),
    /// `swtpm` data socket, Unix path.
    Unix(String),
}

/// A parsed `tpm2://` / `tpm2+swtpm://` URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendUri {
    pub endpoint: Endpoint,
    /// `tpm2+swtpm://` (marked `emulated: true` in blobs and reports).
    pub emulated: bool,
    /// `?blob=<path>`.
    pub blob: Option<String>,
    /// `&auth=env:VAR` / `&auth=file:PATH`: where the blob's passphrase is read at open (never a
    /// literal; `-` is not valid in a URI).
    pub auth: Option<AuthSource>,
}

/// Parses the full URI (`tpm2:///dev/tpmrm0?blob=/p.btpm`, `tpm2+swtpm://127.0.0.1:2321?blob=..`,
/// `tpm2+swtpm:///run/swtpm.sock?blob=..`, each optionally with `&auth=env:VAR|file:PATH`).
/// `EINVAL` on anything else (a literal `auth=` value included).
pub fn parse_backend(uri: &str) -> Result<BackendUri, i64> {
    let (scheme, rest) = uri.split_once("://").ok_or(EINVAL)?;
    parse_backend_parts(scheme, rest)
}

fn parse_backend_parts(scheme: &str, rest: &str) -> Result<BackendUri, i64> {
    let emulated = match scheme {
        "tpm2" => false,
        "tpm2+swtpm" => true,
        _ => return Err(EINVAL),
    };
    if rest.contains('\0') {
        return Err(EINVAL);
    }
    let (target, query) = match rest.split_once('?') {
        Some((t, q)) => (t, Some(q)),
        None => (rest, None),
    };
    let mut blob = None;
    let mut auth = None;
    if let Some(q) = query {
        for kv in q.split('&') {
            match kv.split_once('=') {
                Some(("blob", v)) if !v.is_empty() && blob.is_none() => blob = Some(v.to_string()),
                Some(("auth", v)) if auth.is_none() => {
                    auth = Some(AuthSource::parse(v, false).map_err(|_| EINVAL)?);
                }
                _ => return Err(EINVAL),
            }
        }
    }
    let endpoint = if !emulated {
        if !target.starts_with('/') || target.len() < 2 {
            return Err(EINVAL);
        }
        Endpoint::Device(target.to_string())
    } else if target.starts_with('/') {
        if target.len() < 2 {
            return Err(EINVAL);
        }
        Endpoint::Unix(target.to_string())
    } else {
        let (host, port) = target.rsplit_once(':').ok_or(EINVAL)?;
        if host.is_empty() || host.contains('/') || port.parse::<u16>().is_err() {
            return Err(EINVAL);
        }
        Endpoint::Tcp(target.to_string())
    };
    Ok(BackendUri {
        endpoint,
        emulated,
        blob,
        auth,
    })
}

enum Conn {
    Tcp(std::net::TcpStream),
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Conn::Tcp(s) => s.read(buf),
            #[cfg(unix)]
            Conn::Unix(s) => s.read(buf),
        }
    }
}
impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Conn::Tcp(s) => s.write(buf),
            #[cfg(unix)]
            Conn::Unix(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Conn::Tcp(s) => s.flush(),
            #[cfg(unix)]
            Conn::Unix(s) => s.flush(),
        }
    }
}

const SOCKET_TIMEOUT: Duration = Duration::from_secs(120);

fn io_err(what: &str, e: std::io::Error) -> TpmError {
    TpmError::Io(format!("{what}: {e}"))
}

/// Capabilities the client needs, probed once per [`Tpm`].
#[derive(Debug, Clone)]
pub struct Caps {
    /// `TPM_PT_FAMILY_INDICATOR` (`0x322E3000` is "2.0").
    pub family: u32,
    pub algs: BTreeSet<u16>,
    pub curves: BTreeSet<u16>,
    pub input_buffer: u32,
    pub max_digest: u32,
    pub max_command: u32,
    /// Allocated PCR banks: hash alg to the 3-byte (or longer) PCR select bitmap.
    pub pcr_banks: BTreeMap<u16, Vec<u8>>,
}

impl Caps {
    pub fn has_alg(&self, a: u16) -> bool {
        self.algs.contains(&a)
    }

    /// Whether `TPM2_Create` can make a native HMAC key of `hash` here.
    pub fn hmac_native(&self, hash: u16) -> bool {
        self.has_alg(ALG_KEYEDHASH) && self.has_alg(ALG_HMAC) && self.has_alg(hash)
    }

    /// Whether `TPM2_Create` can make a native ECDSA P-384 / SHA-384 signing key here (the
    /// TPM must implement ECC, the NIST P-384 curve, ECDSA and SHA-384). Otherwise
    /// `ecdsa_p384` falls back to a sealed scalar (`hw-sealed`).
    pub fn ecdsa_p384_native(&self) -> bool {
        self.has_alg(ALG_ECC)
            && self.curves.contains(&ECC_NIST_P384)
            && self.has_alg(ALG_ECDSA)
            && self.has_alg(ALG_SHA384)
    }

    /// Whether the SRK profile's template can plausibly be created (the TPM has the algorithms
    /// and curve; the final word is `CreatePrimary` itself).
    pub fn srk_plausible(&self, profile: &str) -> bool {
        match profile {
            "ecc-p384-sha384-aes256" => {
                self.has_alg(ALG_ECC)
                    && self.curves.contains(&ECC_NIST_P384)
                    && self.has_alg(ALG_SHA384)
                    && self.has_alg(ALG_AES)
                    && self.has_alg(ALG_CFB)
            }
            "ecc-p384-sha256-aes256" => {
                self.has_alg(ALG_ECC)
                    && self.curves.contains(&ECC_NIST_P384)
                    && self.has_alg(ALG_SHA256)
                    && self.has_alg(ALG_AES)
                    && self.has_alg(ALG_CFB)
            }
            "rsa2048-sha256-aes128" => {
                self.has_alg(ALG_RSA)
                    && self.has_alg(ALG_SHA256)
                    && self.has_alg(ALG_AES)
                    && self.has_alg(ALG_CFB)
            }
            _ => false,
        }
    }

    /// Maximum data bytes per `SequenceUpdate` / `SequenceComplete` so the whole command frame
    /// (header, handle, authorization area, `TPM2B` size, `SequenceComplete` hierarchy)
    /// stays within `TPM_PT_INPUT_BUFFER` (capped at 1024).
    pub fn seq_chunk(&self) -> usize {
        const OVERHEAD: u32 = 10 + 4 + 4 + 9 + 2 + 4;
        let ib = self.input_buffer.clamp(OVERHEAD + 1, MAX_INPUT_BUFFER);
        (ib - OVERHEAD) as usize
    }

    /// The PCR bank a policy over `pcrs` should use: SHA-384 when allocated, else SHA-256.
    pub fn choose_pcr_bank(&self, pcrs: &[u8]) -> Option<u16> {
        let covers = |bank: u16| {
            self.has_alg(bank)
                && self.pcr_banks.get(&bank).is_some_and(|sel| {
                    pcrs.iter().all(|&p| {
                        sel.get(usize::from(p / 8))
                            .is_some_and(|b| b & (1 << (p % 8)) != 0)
                    })
                })
        };
        [ALG_SHA384, ALG_SHA256].into_iter().find(|&b| covers(b))
    }
}

/// A connection to a TPM. Commands are serialized; sockets reconnect per command (swtpm keeps
/// objects across connections), the device keeps one descriptor so the kernel resource manager
/// context (and with it every transient object) lives exactly as long as this value.
pub struct Tpm {
    ep: Endpoint,
    emulated: bool,
    dev: Mutex<Option<std::fs::File>>,
    caps: OnceLock<Caps>,
}

impl Tpm {
    /// Connects to `ep`. Emulators get `TPM2_Startup(CLEAR)` (`TPM_RC_INITIALIZE` means it was
    /// already started and is fine); a real device never receives `Startup`.
    pub fn connect(ep: Endpoint, emulated: bool) -> TpmResult<Arc<Tpm>> {
        let tpm = Arc::new(Tpm {
            ep,
            emulated,
            dev: Mutex::new(None),
            caps: OnceLock::new(),
        });
        if emulated {
            let mut w = W::new();
            w.u16(0); // TPM_SU_CLEAR
            match tpm.run(CC_STARTUP, &[], &[], &w.0) {
                Ok(_) | Err(TpmError::Rc { rc: 0x100, .. }) => {}
                Err(e) => return Err(e),
            }
        } else {
            // Open eagerly so an absent / forbidden device fails here.
            let mut g = tpm.dev.lock().unwrap_or_else(|e| e.into_inner());
            tpm.ensure_device(&mut g)?;
        }
        Ok(tpm)
    }

    pub fn from_uri(uri: &BackendUri) -> TpmResult<Arc<Tpm>> {
        Tpm::connect(uri.endpoint.clone(), uri.emulated)
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.ep
    }

    pub fn is_emulated(&self) -> bool {
        self.emulated
    }

    fn ensure_device(&self, g: &mut Option<std::fs::File>) -> TpmResult<()> {
        if let (Endpoint::Device(path), None) = (&self.ep, &*g) {
            let f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .map_err(|e| io_err(&format!("open {path}"), e))?;
            *g = Some(f);
        }
        Ok(())
    }

    fn dial(&self) -> TpmResult<Conn> {
        let conn = match &self.ep {
            Endpoint::Tcp(addr) => {
                let s = std::net::TcpStream::connect(addr)
                    .map_err(|e| io_err(&format!("connect {addr}"), e))?;
                // A loopback connect to an unused ephemeral port can connect the socket to
                // itself; that is never a TPM.
                if s.local_addr().ok() == s.peer_addr().ok() {
                    return Err(TpmError::Io(format!("connect {addr}: self-connect")));
                }
                s.set_read_timeout(Some(SOCKET_TIMEOUT)).ok();
                s.set_write_timeout(Some(SOCKET_TIMEOUT)).ok();
                s.set_nodelay(true).ok();
                Conn::Tcp(s)
            }
            #[cfg(unix)]
            Endpoint::Unix(path) => {
                let s = std::os::unix::net::UnixStream::connect(path)
                    .map_err(|e| io_err(&format!("connect {path}"), e))?;
                s.set_read_timeout(Some(SOCKET_TIMEOUT)).ok();
                s.set_write_timeout(Some(SOCKET_TIMEOUT)).ok();
                Conn::Unix(s)
            }
            #[cfg(not(unix))]
            Endpoint::Unix(path) => {
                return Err(TpmError::Io(format!(
                    "connect {path}: Unix domain sockets are not supported on this platform"
                )));
            }
            Endpoint::Device(_) => return Err(TpmError::Malformed("device has no socket")),
        };
        Ok(conn)
    }

    /// One command frame out, one response frame back. The response is size-checked against
    /// [`MAX_FRAME`] before any body is read.
    pub fn transact(&self, cmd: &[u8]) -> TpmResult<Zeroizing<Vec<u8>>> {
        #[allow(unused_mut)]
        let mut resp = self.transact_raw(cmd)?;
        #[cfg(feature = "test-hooks")]
        test_hooks::observe(cmd, &mut resp);
        Ok(resp)
    }

    fn transact_raw(&self, cmd: &[u8]) -> TpmResult<Zeroizing<Vec<u8>>> {
        if cmd.len() < 10 || cmd.len() > MAX_FRAME {
            return Err(TpmError::Malformed("command frame size out of bounds"));
        }
        let mut guard = self.dev.lock().unwrap_or_else(|e| e.into_inner());
        match &self.ep {
            Endpoint::Device(path) => {
                self.ensure_device(&mut guard)?;
                let f = guard.as_mut().ok_or(TpmError::Malformed("device closed"))?;
                f.write_all(cmd)
                    .map_err(|e| io_err(&format!("write {path}"), e))?;
                let mut buf = Zeroizing::new(vec![0u8; MAX_FRAME]);
                let mut n = f
                    .read(&mut buf)
                    .map_err(|e| io_err(&format!("read {path}"), e))?;
                if n < 10 {
                    return Err(TpmError::Malformed("short read from device"));
                }
                let size = u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]) as usize;
                if !(10..=MAX_FRAME).contains(&size) {
                    return Err(TpmError::Malformed("response size out of bounds"));
                }
                while n < size {
                    let m = f
                        .read(&mut buf[n..size])
                        .map_err(|e| io_err(&format!("read {path}"), e))?;
                    if m == 0 {
                        return Err(TpmError::Malformed("truncated response"));
                    }
                    n += m;
                }
                if n != size {
                    return Err(TpmError::Malformed("response longer than its size field"));
                }
                buf.truncate(size);
                Ok(buf)
            }
            _ => {
                let mut c = self.dial()?;
                c.write_all(cmd).map_err(|e| io_err("write to swtpm", e))?;
                let mut hdr = [0u8; 10];
                c.read_exact(&mut hdr)
                    .map_err(|e| io_err("read from swtpm", e))?;
                let size = u32::from_be_bytes([hdr[2], hdr[3], hdr[4], hdr[5]]) as usize;
                if !(10..=MAX_FRAME).contains(&size) {
                    return Err(TpmError::Malformed("response size out of bounds"));
                }
                let mut buf = Zeroizing::new(vec![0u8; size]);
                buf[..10].copy_from_slice(&hdr);
                c.read_exact(&mut buf[10..])
                    .map_err(|e| io_err("read from swtpm", e))?;
                Ok(buf)
            }
        }
    }

    fn run(&self, cc: u32, handles: &[u32], auth: &[AuthEntry], params: &[u8]) -> TpmResult<Resp> {
        let cmd = build_cmd(cc, handles, auth, params);
        // `TPM_RC_RETRY`: the TPM could not start the command (it could not persist the
        // dictionary-attack counter yet, for instance). It executed nothing, so the identical
        // frame is simply sent again, as every TSS does.
        let mut attempt = 0u32;
        loop {
            match parse_frame(self.transact(&cmd)?, cc) {
                Err(TpmError::Rc { rc: 0x922, .. }) if attempt < 8 => {
                    attempt += 1;
                    std::thread::sleep(Duration::from_millis(10 * u64::from(attempt)));
                }
                r => return r,
            }
        }
    }

    // ---- capabilities ----------------------------------------------------------------------

    fn get_capability(&self, cap: u32, property: u32, count: u32) -> TpmResult<(bool, Vec<u8>)> {
        let mut w = W::new();
        w.u32(cap).u32(property).u32(count);
        let resp = self.run(CC_GET_CAPABILITY, &[], &[], &w.0)?;
        let mut r = R::new(&resp.body);
        let more = r.u8()? != 0;
        if r.u32()? != cap {
            return Err(TpmError::Malformed("capability type mismatch"));
        }
        let rest = r.take(r.left())?.to_vec();
        Ok((more, rest))
    }

    /// Transient / session handle list starting at `first` (`HR_TRANSIENT`,
    /// `HR_LOADED_SESSION`, `HR_SAVED_SESSION`).
    pub fn list_handles(&self, first: u32) -> TpmResult<Vec<u32>> {
        let mut out = Vec::new();
        let mut prop = first;
        for _ in 0..8 {
            let (more, data) = self.get_capability(CAP_HANDLES, prop, 64)?;
            let mut r = R::new(&data);
            let n = r.count(4)?;
            let mut last = None;
            for _ in 0..n {
                let h = r.u32()?;
                out.push(h);
                last = Some(h);
            }
            match (more, last) {
                (true, Some(h)) => prop = h.wrapping_add(1),
                _ => return Ok(out),
            }
        }
        Err(TpmError::Malformed("handle list does not terminate"))
    }

    /// One `TPM_PT_*` property value (`GetCapability(TPM_CAP_TPM_PROPERTIES)`).
    fn property(&self, prop: u32) -> TpmResult<u32> {
        let (_, data) = self.get_capability(CAP_PROPERTIES, prop, 1)?;
        let mut r = R::new(&data);
        let n = r.count(8)?;
        for _ in 0..n {
            let p = r.u32()?;
            let v = r.u32()?;
            if p == prop {
                return Ok(v);
            }
        }
        Err(TpmError::Unsupported(format!("TPM property 0x{prop:x}")))
    }

    /// `TPM_PT_LOCKOUT_COUNTER`: the dictionary-attack failed-tries counter. A failed
    /// authorization against a DA-protected object increments it.
    pub fn lockout_counter(&self) -> TpmResult<u32> {
        self.property(PT_LOCKOUT_COUNTER)
    }

    /// Whether the dictionary-attack lockout is active (`TPM_PT_PERMANENT.inLockout`).
    pub fn in_lockout(&self) -> TpmResult<bool> {
        Ok(self.property(PT_PERMANENT)? & PERMANENT_IN_LOCKOUT != 0)
    }

    /// Fails with `TPM_RC_LOCKOUT` (without sending any authorization) while the lockout is on.
    fn require_not_locked(&self) -> TpmResult<()> {
        if self.in_lockout()? {
            return Err(TpmError::Rc {
                rc: 0x921,
                cc: CC_GET_CAPABILITY,
            });
        }
        Ok(())
    }

    /// Probes (once) and returns the capabilities.
    pub fn caps(&self) -> TpmResult<&Caps> {
        if let Some(c) = self.caps.get() {
            return Ok(c);
        }
        let mut algs = BTreeSet::new();
        let mut prop = 0u32;
        for _ in 0..16 {
            let (more, data) = self.get_capability(CAP_ALGS, prop, 128)?;
            let mut r = R::new(&data);
            let n = r.count(6)?;
            let mut last = None;
            for _ in 0..n {
                let a = r.u16()?;
                r.u32()?;
                algs.insert(a);
                last = Some(a);
            }
            match (more, last) {
                (true, Some(a)) => prop = u32::from(a) + 1,
                _ => break,
            }
        }
        let mut curves = BTreeSet::new();
        if algs.contains(&ALG_ECC) {
            let (_, data) = self.get_capability(CAP_ECC_CURVES, 0, 64)?;
            let mut r = R::new(&data);
            let n = r.count(2)?;
            for _ in 0..n {
                curves.insert(r.u16()?);
            }
        }
        let mut props = BTreeMap::new();
        let mut prop = PT_FAMILY;
        for _ in 0..8 {
            let (more, data) = self.get_capability(CAP_PROPERTIES, prop, 64)?;
            let mut r = R::new(&data);
            let n = r.count(8)?;
            let mut last = None;
            for _ in 0..n {
                let p = r.u32()?;
                let v = r.u32()?;
                props.insert(p, v);
                last = Some(p);
            }
            match (more, last) {
                (true, Some(p)) => prop = p + 1,
                _ => break,
            }
        }
        let mut pcr_banks = BTreeMap::new();
        {
            let (_, data) = self.get_capability(CAP_PCRS, 0, 16)?;
            let mut r = R::new(&data);
            let n = r.count(3)?;
            for _ in 0..n {
                let h = r.u16()?;
                let sz = usize::from(r.u8()?);
                let sel = r.take(sz)?.to_vec();
                pcr_banks.insert(h, sel);
            }
        }
        let caps = Caps {
            family: props.get(&PT_FAMILY).copied().unwrap_or(0),
            algs,
            curves,
            input_buffer: props.get(&PT_INPUT_BUFFER).copied().unwrap_or(1024),
            max_digest: props.get(&PT_MAX_DIGEST).copied().unwrap_or(32),
            max_command: props.get(&PT_MAX_COMMAND_SIZE).copied().unwrap_or(4096),
            pcr_banks,
        };
        let _ = self.caps.set(caps);
        self.caps.get().ok_or(TpmError::Malformed("caps unset"))
    }

    // ---- objects ---------------------------------------------------------------------------

    fn flush_raw(&self, h: u32) -> TpmResult<()> {
        let mut w = W::new();
        w.u32(h);
        self.run(CC_FLUSH_CONTEXT, &[], &[], &w.0).map(|_| ())
    }

    /// `CreatePrimary` of the SRK for `profile`, owner hierarchy, empty auth. Deterministic: the
    /// same profile on the same TPM always yields the same key.
    pub fn create_primary(self: &Arc<Self>, profile: &str) -> TpmResult<Handle> {
        let template = srk_template(profile)
            .ok_or_else(|| TpmError::Unsupported(format!("unknown SRK profile '{profile}'")))?;
        let mut w = W::new();
        w.u16(4).u16(0).u16(0); // TPM2B_SENSITIVE_CREATE: empty userAuth, empty data
        w.b2(&template);
        w.b2(&[]); // outsideInfo
        w.u32(0); // creationPCR
        let resp = self.run(
            CC_CREATE_PRIMARY,
            &[RH_OWNER],
            &[AuthEntry::password()],
            &w.0,
        )?;
        let (hs, p) = resp.split(1)?;
        // The Name is computed from the returned public area, never taken from the reply.
        let public = R::new(p).b2()?;
        let srk = SrkPub::parse(profile, public)?;
        let mut h = Handle::new(self, hs[0]);
        h.name = srk.name.clone();
        h.srk = Some(Arc::new(srk));
        Ok(h)
    }

    /// [`Tpm::create_primary`], then require the SRK's Name to equal `pin` (when given)
    /// before the handle is returned: nothing is ever salted to an unpinned SRK.
    pub fn create_primary_pinned(
        self: &Arc<Self>,
        profile: &str,
        pin: Option<&[u8]>,
    ) -> TpmResult<Handle> {
        let h = self.create_primary(profile)?;
        match pin {
            Some(p) if p != h.name.as_slice() => Err(TpmError::SrkMismatch),
            _ => Ok(h),
        }
    }

    /// Creates the first SRK profile this TPM accepts, or the given one. Returns
    /// `(profile, handle)`.
    pub fn create_srk_auto(self: &Arc<Self>) -> TpmResult<(&'static str, Handle)> {
        let caps = self.caps()?;
        let mut last = TpmError::Unsupported("no SRK profile available".into());
        for p in SRK_PROFILES {
            if !caps.srk_plausible(p) {
                continue;
            }
            match self.create_primary(p) {
                Ok(h) => return Ok((p, h)),
                Err(TpmError::Rc { rc, cc }) if is_template_unsupported(rc) => {
                    last = TpmError::Rc { rc, cc };
                }
                Err(e) => return Err(e),
            }
        }
        Err(last)
    }

    /// `TPM2_Create` under `parent`. `public` is the full `TPMT_PUBLIC`, `data` the sensitive
    /// data (empty for `sensitiveDataOrigin` objects). Non-empty `data` travels inside a
    /// salted parameter-encryption session (`decrypt` on `inSensitive`). Returns
    /// `(TPM2B_PRIVATE, TPM2B_PUBLIC)` each including its size prefix.
    fn create_object(
        self: &Arc<Self>,
        parent: &Handle,
        public: &[u8],
        data: &[u8],
        user_auth: &[u8],
    ) -> TpmResult<Created> {
        let mut sens = W::new();
        sens.b2(user_auth).b2(data); // userAuth, data
        let mut w = W::new();
        w.b2(&sens.0);
        w.b2(public);
        w.b2(&[]); // outsideInfo
        w.u32(0); // creationPCR
        let mut enc = if data.is_empty() && user_auth.is_empty() {
            None // nothing secret on the wire: the TPM generates the key
        } else {
            // The decrypt attribute covers the whole inSensitive buffer: userAuth and data.
            let s = self.start_enc_session(parent)?;
            if s.is_none() && !user_auth.is_empty() {
                // Fail closed: an authValue never crosses the interface in clear, not even
                // with the test-only switch that turns parameter encryption off.
                return Err(TpmError::Unsupported(
                    "refusing to send an authValue without parameter encryption".into(),
                ));
            }
            s
        };
        let params = match enc.as_mut() {
            Some(s) => {
                let (_, p) = self.run_enc(
                    CC_CREATE,
                    &[parent.h],
                    &[&parent.name],
                    &[AuthEntry::password()],
                    &w.0,
                    s,
                    true,
                    false,
                    0,
                )?;
                p
            }
            None => {
                let resp = self.run(CC_CREATE, &[parent.h], &[AuthEntry::password()], &w.0)?;
                let (_, p) = resp.split(0)?;
                Zeroizing::new(p.to_vec())
            }
        };
        let mut r = R::new(&params);
        let private = r.b2()?;
        let public = r.b2()?;
        let mut pr = W::new();
        pr.b2(private);
        let mut pu = W::new();
        pu.b2(public);
        Ok(Created {
            private: pr.0.to_vec(),
            public: pu.0.to_vec(),
        })
    }

    /// Seals `data` (at most 128 bytes) under `parent`, optionally bound to a PCR policy digest.
    pub fn create_sealed(
        self: &Arc<Self>,
        parent: &Handle,
        data: &[u8],
        policy: Option<&[u8]>,
    ) -> TpmResult<Created> {
        self.create_sealed_auth(parent, data, policy, None)
    }

    /// [`Tpm::create_sealed`] with an authValue (`Some`): the object then has `userWithAuth`
    /// (without a policy) and does NOT have `noDA`, so the TPM's dictionary-attack protection
    /// throttles guessing. With a policy, `policy` must already include `PolicyAuthValue`
    /// ([`Tpm::trial_policy_digest_auth`]). The authValue rides in `inSensitive.userAuth`
    /// under the decrypt session.
    pub fn create_sealed_auth(
        self: &Arc<Self>,
        parent: &Handle,
        data: &[u8],
        policy: Option<&[u8]>,
        auth_value: Option<&[u8]>,
    ) -> TpmResult<Created> {
        if data.is_empty() || data.len() > 128 {
            return Err(TpmError::Unsupported(
                "sealed data must be 1..=128 bytes".into(),
            ));
        }
        let mut attrs = OA_FIXED_TPM | OA_FIXED_PARENT;
        if auth_value.is_none() {
            attrs |= OA_NO_DA;
        }
        if policy.is_none() {
            attrs |= OA_USER_WITH_AUTH;
        }
        let mut t = W::new();
        t.u16(ALG_KEYEDHASH).u16(ALG_SHA256).u32(attrs);
        t.b2(policy.unwrap_or(&[]));
        t.u16(ALG_NULL); // TPMT_KEYEDHASH_SCHEME: sealed data, no scheme
        t.b2(&[]); // unique
        self.create_object(parent, &t.0, data, auth_value.unwrap_or(&[]))
    }

    /// Creates a keyed-hash HMAC key of `hash` under `parent`. With `key == None` the TPM
    /// generates the key (`sensitiveDataOrigin`: it never leaves the TPM). `Some(key)` imports
    /// caller-chosen key bytes (known-answer tests only).
    pub fn create_hmac(
        self: &Arc<Self>,
        parent: &Handle,
        hash: u16,
        policy: Option<&[u8]>,
        key: Option<&[u8]>,
    ) -> TpmResult<Created> {
        self.create_hmac_auth(parent, hash, policy, key, None)
    }

    /// [`Tpm::create_hmac`] with an authValue (`Some`): `userWithAuth` (without a policy), no
    /// `noDA`; see [`Tpm::create_sealed_auth`].
    pub fn create_hmac_auth(
        self: &Arc<Self>,
        parent: &Handle,
        hash: u16,
        policy: Option<&[u8]>,
        key: Option<&[u8]>,
        auth_value: Option<&[u8]>,
    ) -> TpmResult<Created> {
        let mut attrs = OA_FIXED_TPM | OA_FIXED_PARENT | OA_SIGN;
        if auth_value.is_none() {
            attrs |= OA_NO_DA;
        }
        if key.is_none() {
            attrs |= OA_SENSITIVE_DATA_ORIGIN;
        }
        if policy.is_none() {
            attrs |= OA_USER_WITH_AUTH;
        }
        let mut t = W::new();
        t.u16(ALG_KEYEDHASH).u16(ALG_SHA256).u32(attrs);
        t.b2(policy.unwrap_or(&[]));
        t.u16(ALG_HMAC).u16(hash);
        t.b2(&[]);
        self.create_object(parent, &t.0, key.unwrap_or(&[]), auth_value.unwrap_or(&[]))
    }

    /// Creates a native ECDSA P-384 / SHA-384 signing key under `parent` (v0.20a): an
    /// unrestricted, non-decrypting signing key the TPM generates (`sensitiveDataOrigin`, the
    /// scalar never leaves it). With an authValue (`Some`): `userWithAuth` (without a policy)
    /// and no `noDA`, as for [`Tpm::create_hmac_auth`]; the authValue rides in
    /// `inSensitive.userAuth` under the decrypt session.
    pub fn create_ecdsa_p384_auth(
        self: &Arc<Self>,
        parent: &Handle,
        policy: Option<&[u8]>,
        auth_value: Option<&[u8]>,
    ) -> TpmResult<Created> {
        let mut attrs = OA_FIXED_TPM | OA_FIXED_PARENT | OA_SENSITIVE_DATA_ORIGIN | OA_SIGN;
        if auth_value.is_none() {
            attrs |= OA_NO_DA;
        }
        if policy.is_none() {
            attrs |= OA_USER_WITH_AUTH;
        }
        let mut t = W::new();
        t.u16(ALG_ECC).u16(ALG_SHA256).u32(attrs);
        t.b2(policy.unwrap_or(&[]));
        // TPMS_ECC_PARMS: no symmetric, scheme ECDSA / SHA-384, NIST P-384, no KDF.
        t.u16(ALG_NULL);
        t.u16(ALG_ECDSA).u16(ALG_SHA384);
        t.u16(ECC_NIST_P384);
        t.u16(ALG_NULL);
        // unique: empty x and y (the TPM fills them in).
        t.b2(&[]).b2(&[]);
        self.create_object(parent, &t.0, &[], auth_value.unwrap_or(&[]))
    }

    /// `TPM2_Sign` of a host-computed SHA-384 `digest` with a native ECDSA P-384 key, with a
    /// null validation ticket (the key is unrestricted). Returns the normalized 96-byte raw
    /// `r || s` (each TPM2B left-padded to 48 bytes).
    pub fn sign_ecdsa_p384(
        self: &Arc<Self>,
        key: &Handle,
        digest: &[u8; 48],
        gate: UseGate<'_>,
    ) -> TpmResult<Vec<u8>> {
        let mut w = W::new();
        w.b2(digest);
        w.u16(ALG_ECDSA).u16(ALG_SHA384); // inScheme: the key's own scheme
        w.u16(ST_HASHCHECK).u32(RH_NULL).b2(&[]); // null validation ticket
        let p = match gate {
            UseGate::Legacy(auth) => {
                let (session, entry) = self.authorize(auth)?;
                let result = self.run(CC_SIGN, &[key.h], &[entry], &w.0);
                if let Some(mut s) = session {
                    if matches!(result, Ok(_) | Err(TpmError::Integrity(_))) {
                        s.disarm();
                    }
                }
                let resp = result?;
                let (_, p) = resp.split(0)?;
                Zeroizing::new(p.to_vec())
            }
            UseGate::Session(s) => {
                self.prepare_use(s)?;
                let r = self.run_enc(
                    CC_SIGN,
                    &[key.h],
                    &[&key.name],
                    &[],
                    &w.0,
                    s,
                    false,
                    false,
                    0,
                );
                s.spent = true;
                r?.1
            }
        };
        let mut r = R::new(&p);
        if r.u16()? != ALG_ECDSA || r.u16()? != ALG_SHA384 {
            return Err(TpmError::Malformed("unexpected TPMT_SIGNATURE scheme"));
        }
        let (rr, ss) = (r.b2()?, r.b2()?);
        if rr.len() > 48 || ss.len() > 48 || rr.is_empty() || ss.is_empty() {
            return Err(TpmError::Malformed("ECDSA signature component size"));
        }
        let mut out = vec![0u8; 96];
        out[48 - rr.len()..48].copy_from_slice(rr);
        out[96 - ss.len()..].copy_from_slice(ss);
        Ok(out)
    }

    /// `TPM2_Load` of a `(TPM2B_PRIVATE, TPM2B_PUBLIC)` pair under `parent`.
    pub fn load(
        self: &Arc<Self>,
        parent: &Handle,
        private: &[u8],
        public: &[u8],
    ) -> TpmResult<Handle> {
        let mut w = W::new();
        w.raw(private).raw(public);
        let resp = self.run(CC_LOAD, &[parent.h], &[AuthEntry::password()], &w.0)?;
        let (hs, _) = resp.split(1)?;
        let mut h = Handle::new(self, hs[0]);
        h.name = name_of_public(public).ok_or(TpmError::Malformed("unnameable public area"))?;
        Ok(h)
    }

    // ---- parameter-encryption session -----------------------------------------------------

    /// Starts the salted, unbound HMAC session that encrypts secret parameters
    /// (`StartAuthSession(tpmKey = srk, bind = TPM_RH_NULL, TPM_SE_HMAC)`, AES-256-CFB when the
    /// TPM accepts it, else AES-128-CFB, authHash SHA-256). `srk` must be a primary from
    /// [`Tpm::create_primary`]. Fails closed: there is no clear-parameter fallback. Returns
    /// `None` only under the `test-hooks` feature when a test switched encryption off.
    pub fn start_enc_session(self: &Arc<Self>, srk: &Handle) -> TpmResult<Option<EncSession>> {
        #[cfg(feature = "test-hooks")]
        if test_hooks::encryption_disabled() {
            return Ok(None);
        }
        self.start_session_loop(srk, SE_HMAC, &[]).map(Some)
    }

    /// Starts the salted session that AUTHORIZES an object protected by `auth_value` and also
    /// encrypts its secret response parameters: a `TPM_SE_HMAC` session, or, with `policy`, a
    /// `TPM_SE_POLICY` session that has run `PolicyPCR` and then `PolicyAuthValue`. In both
    /// cases the authValue is never sent: it only keys the command / response HMACs and the
    /// CFB cipher (`sessionKey || authValue`, Part 1 sections 19.6 and 21.3), on top of the
    /// salted `sessionKey`, so a bus observer cannot even mount an offline guess against the
    /// HMACs. Fails closed (never an unsalted fallback, and the test-only switch that turns
    /// parameter encryption off does not apply).
    ///
    /// With `policy` (`PcrPolicy` and the object's authPolicy digest) the session's digest must
    /// equal `digest` before this returns (`PolicyMismatch` otherwise, no authorization made).
    /// A policy session's digest is spent by each successful authorization, so before the next
    /// use the same `PolicyPCR` + `PolicyAuthValue` pair is replayed and compared again (a
    /// PCR change since open is caught there, again before any authorization is attempted).
    pub fn start_auth_session(
        self: &Arc<Self>,
        srk: &Handle,
        policy: Option<(&PcrPolicy, &[u8])>,
        auth_value: &[u8],
    ) -> TpmResult<EncSession> {
        if auth_value.is_empty() {
            return Err(TpmError::Unsupported("empty authValue".into()));
        }
        let kind = if policy.is_some() { SE_POLICY } else { SE_HMAC };
        let mut s = self.start_session_loop(srk, kind, auth_value)?;
        if let Some((pol, digest)) = policy {
            s.policy = Some((pol.clone(), digest.to_vec()));
            self.arm_policy(&s)?;
        }
        Ok(s)
    }

    /// Runs `PolicyPCR` then `PolicyAuthValue` on `s` and requires the resulting digest to be
    /// the object's.
    fn arm_policy(&self, s: &EncSession) -> TpmResult<()> {
        let Some((pol, digest)) = &s.policy else {
            return Ok(());
        };
        let mut pp = W::new();
        pp.b2(&[]).raw(&Self::pcr_selection(pol.bank, &pol.pcrs));
        self.run(CC_POLICY_PCR, &[s.handle.h], &[], &pp.0)?;
        self.run(CC_POLICY_AUTH_VALUE, &[s.handle.h], &[], &[])?;
        if self.policy_digest(&s.handle)? != *digest {
            return Err(TpmError::PolicyMismatch);
        }
        Ok(())
    }

    /// Re-arms a policy session whose previous authorization consumed its digest.
    fn prepare_use(&self, s: &mut EncSession) -> TpmResult<()> {
        if s.policy.is_some() && s.spent {
            self.arm_policy(s)?;
            s.spent = false;
        }
        Ok(())
    }

    fn start_session_loop(
        self: &Arc<Self>,
        srk: &Handle,
        kind: u8,
        auth_value: &[u8],
    ) -> TpmResult<EncSession> {
        let pubinfo = srk
            .srk
            .clone()
            .ok_or_else(|| TpmError::Unsupported("session salt needs an SRK handle".into()))?;
        let mut last = TpmError::Unsupported("no AES-CFB parameter cipher".into());
        for bits in [256u16, 128] {
            match self.start_enc_session_with(srk, &pubinfo, bits, kind, auth_value) {
                Ok(s) => return Ok(s),
                Err(TpmError::Rc { rc, cc }) if is_template_unsupported(rc) => {
                    last = TpmError::Rc { rc, cc };
                }
                Err(e) => return Err(e),
            }
        }
        Err(last)
    }

    fn start_enc_session_with(
        self: &Arc<Self>,
        srk: &Handle,
        pubinfo: &SrkPub,
        sym_bits: u16,
        kind: u8,
        auth_value: &[u8],
    ) -> TpmResult<EncSession> {
        let salt = match &pubinfo.key {
            SrkKey::Ecc { x, y } => sess::ecc_p384_salt(pubinfo.name_alg, x, y),
            SrkKey::Rsa { n, e } => sess::rsa_salt(pubinfo.name_alg, n, *e),
        }
        .map_err(|e| TpmError::Unsupported(format!("session salt: {e}")))?;
        let salt_method = match pubinfo.key {
            SrkKey::Ecc { .. } => "ecdh-p384+kdfe",
            SrkKey::Rsa { .. } => "rsa-oaep",
        };
        let mut nonce_caller = [0u8; 32];
        OsRng
            .try_fill_bytes(&mut nonce_caller)
            .map_err(|_| TpmError::Io("rng".into()))?;
        let mut w = W::new();
        w.b2(&nonce_caller).b2(&salt.encrypted);
        w.u8(kind);
        w.u16(ALG_AES).u16(sym_bits).u16(ALG_CFB);
        w.u16(ENC_AUTH_HASH);
        let resp = self.run(CC_START_AUTH_SESSION, &[srk.h, RH_NULL], &[], &w.0)?;
        let (hs, p) = resp.split(1)?;
        let session = Handle::new(self, hs[0]);
        let nonce_tpm = R::new(p).b2()?.to_vec();
        if nonce_tpm.len() < 16 {
            return Err(TpmError::Integrity("session nonce shorter than 16 bytes"));
        }
        let key = sess::session_key(ENC_AUTH_HASH, &salt.salt, &nonce_tpm, &nonce_caller);
        Ok(EncSession {
            handle: session,
            key,
            auth: Zeroizing::new(auth_value.to_vec()),
            policy: None,
            spent: false,
            nonce_tpm,
            sym_bits,
            salt_method,
        })
    }

    /// Runs a command carrying `s` as an extra HMAC session (after the authorization
    /// sessions in `auth`), `decrypt` / `encrypt` selecting parameter encryption of the first
    /// command / response parameter (a `TPM2B`). Verifies the response HMAC before anything is
    /// decrypted; any mismatch is [`TpmError::Integrity`]. Returns the response handles and
    /// the (decrypted) parameter area.
    #[allow(clippy::too_many_arguments)]
    fn run_enc(
        &self,
        cc: u32,
        handles: &[u32],
        names: &[&[u8]],
        auth: &[AuthEntry],
        params: &[u8],
        s: &mut EncSession,
        decrypt: bool,
        encrypt: bool,
        nresp_handles: usize,
    ) -> TpmResult<(Vec<u32>, Zeroizing<Vec<u8>>)> {
        // HMAC and CFB key: sessionKey || authValue (authValue empty unless `s` also
        // authorizes an authValue-protected entity: then it is the only authorization).
        let hkey = sess::keyed(&s.key, &s.auth);
        let mut nonce_caller = [0u8; 32];
        OsRng
            .try_fill_bytes(&mut nonce_caller)
            .map_err(|_| TpmError::Io("rng".into()))?;
        let mut attrs = ATTR_CONTINUE;
        let mut cparams = Zeroizing::new(params.to_vec());
        if decrypt {
            attrs |= ATTR_DECRYPT;
            let n = first_tpm2b_len(&cparams)?;
            // command key: nonceNewer = nonceCaller, nonceOlder = nonceTPM
            if !sess::cfb_param(
                ENC_AUTH_HASH,
                &hkey,
                &nonce_caller,
                &s.nonce_tpm,
                s.sym_bits,
                true,
                &mut cparams[2..2 + n],
            ) {
                return Err(TpmError::Unsupported("AES-CFB parameter cipher".into()));
            }
        }
        if encrypt {
            attrs |= ATTR_ENCRYPT;
        }
        let ccb = cc.to_be_bytes();
        let mut cp: Vec<&[u8]> = vec![&ccb];
        cp.extend_from_slice(names);
        cp.push(&cparams);
        let cp_hash = sess::hash(ENC_AUTH_HASH, &cp);
        let cmd_hmac = sess::hmac(
            ENC_AUTH_HASH,
            &hkey,
            &[&cp_hash, &nonce_caller, &s.nonce_tpm, &[attrs]],
        );
        let mut all: Vec<AuthEntry> = auth
            .iter()
            .map(|e| AuthEntry {
                handle: e.handle,
                nonce: e.nonce.clone(),
                attrs: e.attrs,
                hmac: e.hmac.clone(),
            })
            .collect();
        all.push(AuthEntry {
            handle: s.handle.h,
            nonce: nonce_caller.to_vec(),
            attrs,
            hmac: cmd_hmac,
        });
        let resp = self.run(cc, handles, &all, &cparams)?;
        let (hs, rparams, rauth) = resp.split_full(nresp_handles)?;
        // One response entry per command session, in order; ours is the last.
        let mut r = R::new(rauth);
        let mut ours = None;
        for _ in 0..all.len() {
            ours = Some((r.b2()?, r.u8()?, r.b2()?));
        }
        let (nonce_new, rattrs, rhmac) = ours.ok_or(TpmError::Malformed("no session response"))?;
        if r.left() != 0 || nonce_new.len() < 16 {
            self.flush_response_handles(&hs);
            return Err(TpmError::Integrity("bad session response structure"));
        }
        let rp_hash = sess::hash(ENC_AUTH_HASH, &[&0u32.to_be_bytes(), &ccb, rparams]);
        if !sess::hmac_verify(
            ENC_AUTH_HASH,
            &hkey,
            &[&rp_hash, nonce_new, &nonce_caller, &[rattrs]],
            rhmac,
        ) {
            self.flush_response_handles(&hs);
            return Err(TpmError::Integrity("response HMAC mismatch"));
        }
        s.nonce_tpm = nonce_new.to_vec();
        let mut out = Zeroizing::new(rparams.to_vec());
        if encrypt {
            let n = first_tpm2b_len(&out)?;
            // response key: nonceNewer = nonceTPM (new), nonceOlder = nonceCaller
            if !sess::cfb_param(
                ENC_AUTH_HASH,
                &hkey,
                &s.nonce_tpm,
                &nonce_caller,
                s.sym_bits,
                false,
                &mut out[2..2 + n],
            ) {
                out.fill(0);
                return Err(TpmError::Unsupported("AES-CFB parameter cipher".into()));
            }
        }
        Ok((hs, out))
    }

    /// Best-effort flush of handles a response created but whose integrity check failed.
    fn flush_response_handles(&self, hs: &[u32]) {
        for h in hs {
            let _ = self.flush_raw(*h);
        }
    }

    // ---- policy ----------------------------------------------------------------------------

    fn pcr_selection(bank: u16, pcrs: &[u8]) -> Vec<u8> {
        let mut sel = [0u8; 3];
        for &p in pcrs {
            sel[usize::from(p / 8)] |= 1 << (p % 8);
        }
        let mut w = W::new();
        w.u32(1).u16(bank).u8(3).raw(&sel);
        w.0.to_vec()
    }

    /// `StartAuthSession` (policy or trial, SHA-256) followed by `PolicyPCR` over `pol`.
    fn start_policy(
        self: &Arc<Self>,
        pol: &PcrPolicy,
        trial: bool,
        with_auth_value: bool,
    ) -> TpmResult<(Handle, Vec<u8>)> {
        let mut nonce = [0u8; 16];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| TpmError::Io("rng".into()))?;
        let mut w = W::new();
        w.b2(&nonce).b2(&[]);
        w.u8(if trial { SE_TRIAL } else { SE_POLICY });
        w.u16(ALG_NULL); // no parameter encryption (documented gap)
        w.u16(ALG_SHA256);
        let resp = self.run(CC_START_AUTH_SESSION, &[RH_NULL, RH_NULL], &[], &w.0)?;
        let (hs, _) = resp.split(1)?;
        let session = Handle::new(self, hs[0]);
        let mut pp = W::new();
        pp.b2(&[]).raw(&Self::pcr_selection(pol.bank, &pol.pcrs));
        self.run(CC_POLICY_PCR, &[session.h], &[], &pp.0)?;
        if with_auth_value {
            // After PolicyPCR: policyDigest = H(policyDigest || TPM_CC_PolicyAuthValue).
            self.run(CC_POLICY_AUTH_VALUE, &[session.h], &[], &[])?;
        }
        Ok((session, nonce.to_vec()))
    }

    fn policy_digest(&self, session: &Handle) -> TpmResult<Vec<u8>> {
        let resp = self.run(CC_POLICY_GET_DIGEST, &[session.h], &[], &[])?;
        let (_, p) = resp.split(0)?;
        Ok(R::new(p).b2()?.to_vec())
    }

    /// The authPolicy digest a `PolicyPCR` over `pol` currently produces (trial session; the
    /// object created with it unseals only while those PCRs keep their values).
    pub fn trial_policy_digest(self: &Arc<Self>, pol: &PcrPolicy) -> TpmResult<Vec<u8>> {
        self.trial_policy_digest_auth(pol, false)
    }

    /// [`Tpm::trial_policy_digest`], optionally followed by `PolicyAuthValue` (the policy of an
    /// object that needs both the PCRs and its authValue: `PolicyPCR` first, `PolicyAuthValue`
    /// second).
    pub fn trial_policy_digest_auth(
        self: &Arc<Self>,
        pol: &PcrPolicy,
        with_auth_value: bool,
    ) -> TpmResult<Vec<u8>> {
        let (session, _) = self.start_policy(pol, true, with_auth_value)?;
        self.policy_digest(&session)
    }

    /// Whether the live PCRs satisfy `auth` right now (a policy session is opened, compared and
    /// flushed; no authorization is attempted). `Err(PolicyMismatch)` when they do not.
    pub fn check_policy(self: &Arc<Self>, auth: &ObjAuth) -> TpmResult<()> {
        let (session, _) = self.start_policy(&auth.pol, false, auth.with_auth_value)?;
        if self.policy_digest(&session)? == auth.digest {
            Ok(())
        } else {
            Err(TpmError::PolicyMismatch)
        }
    }

    /// Opens a policy session satisfied by the live PCRs, after checking its digest equals
    /// `expected` (so a changed PCR is reported as [`TpmError::PolicyMismatch`] without any
    /// authorization attempt). Returns the session and its auth entry.
    fn authorize(
        self: &Arc<Self>,
        auth: Option<&ObjAuth>,
    ) -> TpmResult<(Option<Handle>, AuthEntry)> {
        let Some(a) = auth else {
            return Ok((None, AuthEntry::password()));
        };
        if a.with_auth_value {
            // Objects with an authValue are only ever authorized through a salted session.
            return Err(TpmError::Unsupported(
                "an authValue-protected object needs an authorization session".into(),
            ));
        }
        let (session, nonce) = self.start_policy(&a.pol, false, false)?;
        if self.policy_digest(&session)? != a.digest {
            return Err(TpmError::PolicyMismatch);
        }
        let entry = AuthEntry {
            handle: session.h,
            nonce,
            attrs: 0, // continueSession = 0: the TPM closes the session with the command
            hmac: Vec::new(),
        };
        Ok((Some(session), entry))
    }

    // ---- use -------------------------------------------------------------------------------

    /// `TPM2_Unseal`. With `enc` (a session from [`Tpm::start_enc_session`] made while the
    /// object's parent was loaded) `outData` is returned encrypted and the response HMAC is
    /// verified; `None` is reachable only under the `test-hooks` feature.
    pub fn unseal(
        self: &Arc<Self>,
        obj: &Handle,
        auth: Option<&ObjAuth>,
        enc: Option<&mut EncSession>,
    ) -> TpmResult<Zeroizing<Vec<u8>>> {
        let (session, entry) = self.authorize(auth)?;
        let result = match enc {
            Some(s) => self
                .run_enc(
                    CC_UNSEAL,
                    &[obj.h],
                    &[&obj.name],
                    &[entry],
                    &[],
                    s,
                    false,
                    true,
                    0,
                )
                .map(|(_, p)| p),
            None => self.run(CC_UNSEAL, &[obj.h], &[entry], &[]).and_then(|r| {
                let (_, p) = r.split(0)?;
                Ok(Zeroizing::new(p.to_vec()))
            }),
        };
        if let Some(mut s) = session {
            // The TPM consumed the policy session whenever it executed the command.
            if matches!(result, Ok(_) | Err(TpmError::Integrity(_))) {
                s.disarm();
            }
        }
        let p = result?;
        Ok(Zeroizing::new(R::new(&p).b2()?.to_vec()))
    }

    /// `TPM2_Unseal` of an authValue-protected object, authorized by `s` (from
    /// [`Tpm::start_auth_session`]): `s` is the only session, carries the authValue in its HMAC
    /// key, and encrypts `outData`. The response HMAC is verified before decryption.
    pub fn unseal_authorized(
        self: &Arc<Self>,
        obj: &Handle,
        s: &mut EncSession,
    ) -> TpmResult<Zeroizing<Vec<u8>>> {
        self.prepare_use(s)?;
        let (_, p) = self.run_enc(
            CC_UNSEAL,
            &[obj.h],
            &[&obj.name],
            &[],
            &[],
            s,
            false,
            true,
            0,
        )?;
        s.spent = true;
        Ok(Zeroizing::new(R::new(&p).b2()?.to_vec()))
    }

    /// Streaming HMAC through the TPM: `HMAC_Start`, chunked `SequenceUpdate`,
    /// `SequenceComplete`. `msg` may be any length.
    pub fn hmac(
        self: &Arc<Self>,
        key: &Handle,
        hash: u16,
        msg: &[u8],
        auth: Option<&ObjAuth>,
    ) -> TpmResult<Vec<u8>> {
        self.hmac_run(key, hash, msg, UseGate::Legacy(auth))
    }

    /// [`Tpm::hmac`] for an authValue-protected key: `HMAC_Start` is authorized by `s` (from
    /// [`Tpm::start_auth_session`]); the session is reused across calls (`continueSession`).
    pub fn hmac_authorized(
        self: &Arc<Self>,
        key: &Handle,
        hash: u16,
        msg: &[u8],
        s: &mut EncSession,
    ) -> TpmResult<Vec<u8>> {
        self.hmac_run(key, hash, msg, UseGate::Session(s))
    }

    fn hmac_run(
        self: &Arc<Self>,
        key: &Handle,
        hash: u16,
        msg: &[u8],
        gate: UseGate<'_>,
    ) -> TpmResult<Vec<u8>> {
        let chunk = self.caps()?.seq_chunk();
        let mut w = W::new();
        w.b2(&[]).u16(hash); // sequence auth (empty), hash alg
        let mut seq = match gate {
            UseGate::Legacy(auth) => {
                let (session, entry) = self.authorize(auth)?;
                let resp = self.run(CC_HMAC_START, &[key.h], &[entry], &w.0)?;
                if let Some(mut s) = session {
                    s.disarm();
                }
                let (hs, _) = resp.split(1)?;
                Handle::new(self, hs[0])
            }
            UseGate::Session(s) => {
                self.prepare_use(s)?;
                let (hs, _) = self.run_enc(
                    CC_HMAC_START,
                    &[key.h],
                    &[&key.name],
                    &[],
                    &w.0,
                    s,
                    false,
                    false,
                    1,
                )?;
                s.spent = true;
                Handle::new(self, hs[0])
            }
        };
        let mut rest = msg;
        while rest.len() > chunk {
            let (head, tail) = rest.split_at(chunk);
            let mut w = W::new();
            w.b2(head);
            self.run(CC_SEQUENCE_UPDATE, &[seq.h], &[AuthEntry::password()], &w.0)?;
            rest = tail;
        }
        let mut w = W::new();
        w.b2(rest).u32(RH_NULL);
        let resp = self.run(
            CC_SEQUENCE_COMPLETE,
            &[seq.h],
            &[AuthEntry::password()],
            &w.0,
        )?;
        seq.disarm(); // the TPM consumed the sequence object
        let (_, p) = resp.split(0)?;
        Ok(R::new(p).b2()?.to_vec())
    }

    /// Reads one PCR from `bank`.
    pub fn pcr_read(&self, bank: u16, pcr: u8) -> TpmResult<Vec<u8>> {
        if pcr > MAX_PCR {
            return Err(TpmError::Unsupported("PCR index above 23".into()));
        }
        let resp = self.run(CC_PCR_READ, &[], &[], &Self::pcr_selection(bank, &[pcr]))?;
        let (_, p) = resp.split(0)?;
        let mut r = R::new(p);
        r.u32()?; // pcrUpdateCounter
        let n = r.count(3)?;
        for _ in 0..n {
            r.u16()?;
            let sz = usize::from(r.u8()?);
            r.take(sz)?;
        }
        let nd = r.count(2)?;
        if nd != 1 {
            return Err(TpmError::Unsupported(format!(
                "PCR {pcr} is not allocated in bank 0x{bank:04x}"
            )));
        }
        Ok(r.b2()?.to_vec())
    }
}

/// How a key's command (`HMAC_Start`, `Sign`) is authorized.
pub enum UseGate<'a> {
    /// Password session (no policy) or an unsalted PCR policy session: empty authValue.
    Legacy(Option<&'a ObjAuth>),
    /// A salted session carrying the authValue.
    Session(&'a mut EncSession),
}

/// `(TPM2B_PRIVATE, TPM2B_PUBLIC)`, each with its size prefix.
#[derive(Debug, Clone)]
pub struct Created {
    pub private: Vec<u8>,
    pub public: Vec<u8>,
}

/// A PCR selection and bank bound into an object's policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcrPolicy {
    pub bank: u16,
    pub pcrs: Vec<u8>,
}

/// An object's PCR policy and the authPolicy digest it must reproduce.
#[derive(Debug, Clone)]
pub struct ObjAuth {
    pub pol: PcrPolicy,
    pub digest: Vec<u8>,
    /// The policy continues with `PolicyAuthValue` (the object also has an authValue).
    pub with_auth_value: bool,
}

static LIVE_HANDLES: AtomicUsize = AtomicUsize::new(0);
static FLUSH_FAILURES: AtomicUsize = AtomicUsize::new(0);

/// Process-wide count of transient objects, sessions and sequences this client holds right now
/// (created or loaded, not yet flushed or consumed). A leak check that does not depend on what
/// the TPM reports: a kernel resource manager context-saves objects, so
/// `TPM2_GetCapability(HANDLES)` on it does not list them.
pub fn live_handle_count() -> usize {
    LIVE_HANDLES.load(Ordering::SeqCst)
}

/// Process-wide count of `FlushContext` calls the TPM refused (a handle that was not live).
pub fn flush_failure_count() -> usize {
    FLUSH_FAILURES.load(Ordering::SeqCst)
}

/// A live transient object or session. Flushed on drop, on every path.
pub struct Handle {
    tpm: Arc<Tpm>,
    h: u32,
    armed: bool,
    /// The object's Name (primaries and loaded objects; empty for sessions and sequences).
    name: Vec<u8>,
    /// Public key facts of an SRK, for salting a session to it.
    srk: Option<Arc<SrkPub>>,
}

impl Handle {
    fn new(tpm: &Arc<Tpm>, h: u32) -> Self {
        LIVE_HANDLES.fetch_add(1, Ordering::SeqCst);
        Handle {
            tpm: Arc::clone(tpm),
            h,
            armed: true,
            name: Vec::new(),
            srk: None,
        }
    }
    /// The object's Name (`nameAlg || H(publicArea)`), empty for sessions.
    pub fn name(&self) -> &[u8] {
        &self.name
    }
    /// The raw TPM handle value.
    pub fn raw(&self) -> u32 {
        self.h
    }
    /// The TPM already consumed this handle (a `continueSession=0` session, a completed
    /// sequence): nothing to flush.
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if self.armed && self.tpm.flush_raw(self.h).is_err() {
            FLUSH_FAILURES.fetch_add(1, Ordering::SeqCst);
        }
        LIVE_HANDLES.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A salted, unbound HMAC or policy session used for parameter encryption and, when it carries
/// an authValue ([`Tpm::start_auth_session`]), for authorization. Flushed on drop.
pub struct EncSession {
    handle: Handle,
    /// `sessionKey`.
    key: Zeroizing<Vec<u8>>,
    /// authValue of the entity this session authorizes (trailing zeros not yet removed; see
    /// [`sess::keyed`]); empty for an encrypt-only session.
    auth: Zeroizing<Vec<u8>>,
    /// Policy session: the PCR policy and the authPolicy digest it must reproduce.
    policy: Option<(PcrPolicy, Vec<u8>)>,
    /// A policy session's digest was consumed by an authorization (re-arm before the next).
    spent: bool,
    nonce_tpm: Vec<u8>,
    sym_bits: u16,
    salt_method: &'static str,
}

impl EncSession {
    /// `aes-256-cfb` or `aes-128-cfb`.
    pub fn cipher(&self) -> &'static str {
        if self.sym_bits == 256 {
            "aes-256-cfb"
        } else {
            "aes-128-cfb"
        }
    }
    /// `ecdh-p384+kdfe` or `rsa-oaep`.
    pub fn salt_method(&self) -> &'static str {
        self.salt_method
    }
}

enum SrkKey {
    Ecc { x: Vec<u8>, y: Vec<u8> },
    Rsa { n: Vec<u8>, e: u32 },
}

/// Public facts of a created SRK.
pub struct SrkPub {
    name_alg: u16,
    name: Vec<u8>,
    key: SrkKey,
}

/// Name of a `TPM2B_PUBLIC`: `nameAlg || H_nameAlg(TPMT_PUBLIC)` (Part 1 section 16).
fn name_of_public(tpm2b: &[u8]) -> Option<Vec<u8>> {
    let mut r = R::new(tpm2b);
    let inner = r.b2().ok()?;
    if r.left() != 0 || inner.len() < 4 {
        return None;
    }
    let alg = u16::from_be_bytes([inner[2], inner[3]]);
    let d = sess::hash(alg, &[inner]);
    if d.is_empty() {
        return None;
    }
    let mut n = alg.to_be_bytes().to_vec();
    n.extend_from_slice(&d);
    Some(n)
}

impl SrkPub {
    /// Parses the `TPMT_PUBLIC` bytes `inner` of an SRK made from `profile`'s template.
    fn parse(profile: &str, inner: &[u8]) -> TpmResult<SrkPub> {
        let bad = TpmError::Malformed("SRK public area");
        let mut sized = W::new();
        sized.b2(inner);
        let name = name_of_public(&sized.0).ok_or(TpmError::Malformed("SRK public area name"))?;
        let mut r = R::new(inner);
        let ty = r.u16()?;
        let name_alg = r.u16()?;
        r.u32()?;
        r.b2()?; // authPolicy
        if r.u16()? != ALG_AES {
            return Err(bad);
        }
        r.u16()?;
        r.u16()?;
        if r.u16()? != ALG_NULL {
            return Err(bad);
        }
        let key = match (profile.starts_with("ecc"), ty) {
            (true, ALG_ECC) => {
                if r.u16()? != ECC_NIST_P384 || r.u16()? != ALG_NULL {
                    return Err(bad);
                }
                let x = r.b2()?.to_vec();
                let y = r.b2()?.to_vec();
                SrkKey::Ecc { x, y }
            }
            (false, ALG_RSA) => {
                r.u16()?; // keyBits
                let e = r.u32()?;
                SrkKey::Rsa {
                    n: r.b2()?.to_vec(),
                    e,
                }
            }
            _ => return Err(bad),
        };
        Ok(SrkPub {
            name_alg,
            name,
            key,
        })
    }
}

/// Length of the buffer of the leading `TPM2B` of `p` (bounds-checked).
fn first_tpm2b_len(p: &[u8]) -> TpmResult<usize> {
    if p.len() < 2 {
        return Err(TpmError::Malformed("no leading TPM2B parameter"));
    }
    let n = usize::from(u16::from_be_bytes([p[0], p[1]]));
    if 2 + n > p.len() {
        return Err(TpmError::Malformed("leading TPM2B overruns parameters"));
    }
    Ok(n)
}

/// TEST ONLY (cargo feature `test-hooks`): a thread-local wire tap, response tamper and
/// session-off switch for the swtpm suite. The feature is enabled solely through the root
/// crate's `[dev-dependencies]`, so `cargo build` of the CLI or `libbinaric_crypto_rt.a`
/// never contains this module; the hooks are inert unless a test arms them on its own thread.
#[cfg(feature = "test-hooks")]
pub mod test_hooks {
    use std::cell::RefCell;

    /// One raw command / response exchange.
    #[derive(Clone)]
    pub struct Frame {
        pub cmd: Vec<u8>,
        pub resp: Vec<u8>,
    }

    type Tamper = Box<dyn FnMut(u32, &mut Vec<u8>)>;

    #[derive(Default)]
    struct State {
        tap: Option<Vec<Frame>>,
        no_encryption: bool,
        tamper: Option<Tamper>,
    }

    thread_local! {
        static STATE: RefCell<State> = RefCell::new(State::default());
    }

    /// Starts recording every frame exchanged on this thread.
    pub fn start_tap() {
        STATE.with(|s| s.borrow_mut().tap = Some(Vec::new()));
    }

    /// Stops recording and returns the frames.
    pub fn take_tap() -> Vec<Frame> {
        STATE.with(|s| s.borrow_mut().tap.take().unwrap_or_default())
    }

    /// Makes [`super::Tpm::start_enc_session`] return `None`: secrets then travel in clear.
    pub fn set_encryption_disabled(off: bool) {
        STATE.with(|s| s.borrow_mut().no_encryption = off);
    }

    /// `f(command code, response frame)` may alter every response (after the tap sees the
    /// original). `None` removes it.
    pub fn set_response_tamper(f: Option<Tamper>) {
        STATE.with(|s| s.borrow_mut().tamper = f);
    }

    pub(super) fn encryption_disabled() -> bool {
        STATE.with(|s| s.borrow().no_encryption)
    }

    pub(super) fn observe(cmd: &[u8], resp: &mut Vec<u8>) {
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            if let Some(t) = s.tap.as_mut() {
                t.push(Frame {
                    cmd: cmd.to_vec(),
                    resp: resp.clone(),
                });
            }
            let cc = u32::from_be_bytes([cmd[6], cmd[7], cmd[8], cmd[9]]);
            if let Some(f) = s.tamper.as_mut() {
                f(cc, resp);
            }
        });
    }
}

fn srk_template(profile: &str) -> Option<Vec<u8>> {
    let attrs = OA_FIXED_TPM
        | OA_FIXED_PARENT
        | OA_SENSITIVE_DATA_ORIGIN
        | OA_USER_WITH_AUTH
        | OA_NO_DA
        | OA_RESTRICTED
        | OA_DECRYPT;
    let mut t = W::new();
    match profile {
        "ecc-p384-sha384-aes256" | "ecc-p384-sha256-aes256" => {
            let name = if profile.contains("sha384") {
                ALG_SHA384
            } else {
                ALG_SHA256
            };
            t.u16(ALG_ECC).u16(name).u32(attrs).b2(&[]);
            t.u16(ALG_AES).u16(256).u16(ALG_CFB); // symmetric
            t.u16(ALG_NULL); // scheme
            t.u16(ECC_NIST_P384);
            t.u16(ALG_NULL); // kdf
            t.b2(&[]).b2(&[]); // unique x, y
        }
        "rsa2048-sha256-aes128" => {
            t.u16(ALG_RSA).u16(ALG_SHA256).u32(attrs).b2(&[]);
            t.u16(ALG_AES).u16(128).u16(ALG_CFB);
            t.u16(ALG_NULL); // scheme
            t.u16(2048).u32(0); // keyBits, exponent (default)
            t.b2(&[]); // unique
        }
        _ => return None,
    }
    Some(t.0.to_vec())
}

// ---------------------------------------------------------------------------------------------
// .btpm blobs
// ---------------------------------------------------------------------------------------------

/// The `.btpm` on-disk blob (JSON, `schema_version` 3; 1 and 2 are read-only legacy: 1 has no
/// SRK pin, 1 and 2 have no `auth_required` and mean `false`). Holds only TPM-wrapped objects
/// and public data; never a plaintext key, seed or authValue. Unknown fields are rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Btpm {
    pub schema_version: u32,
    pub slot: String,
    /// `KeyAlg::name()`.
    pub alg: String,
    /// `hw-native` or `hw-sealed`.
    pub tier: String,
    pub srk_profile: String,
    /// Name (`nameAlg || H(public area)`, hex) of the SRK the object was created under.
    /// Required in schema 2 and forbidden in schema 1. Every open / attest recreates the SRK
    /// and refuses (`EACCES`) before salting a session to a key with any other Name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srk_name_hex: Option<String>,
    /// The object has an authValue (made with `key create --auth`) that must be supplied at
    /// open. Required in schema 3, forbidden in 1 and 2 (read as `false`). The authValue itself
    /// is never stored anywhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_required: Option<bool>,
    /// Sorted, deduplicated PCR indices (empty = no policy).
    pub pcr_selection: Vec<u8>,
    /// PCR bank hash the policy was built over (`sha256` / `sha384`); present iff
    /// `pcr_selection` is non-empty. (Extension of the spec schema: the bank is part of the
    /// policy and the chip decides it.)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcr_bank: Option<String>,
    pub emulated: bool,
    /// Public key (asymmetric algorithms only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pubkey_hex: Option<String>,
    pub tpm2b_public_hex: String,
    pub tpm2b_private_hex: String,
}

/// A blob rejection: the `key_open_*` errno plus a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobError {
    pub errno: i64,
    pub msg: String,
}

impl BlobError {
    fn new(errno: i64, msg: impl Into<String>) -> Self {
        BlobError {
            errno,
            msg: msg.into(),
        }
    }
}

impl std::fmt::Display for BlobError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (errno {})", self.msg, self.errno)
    }
}

pub fn hex_encode(b: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(&mut s, "{x:02x}");
    }
    s
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
        .collect()
}

fn bank_alg(name: &str) -> Option<u16> {
    match name {
        "sha256" => Some(ALG_SHA256),
        "sha384" => Some(ALG_SHA384),
        _ => None,
    }
}

fn bank_name(alg: u16) -> &'static str {
    if alg == ALG_SHA384 {
        "sha384"
    } else {
        "sha256"
    }
}

/// `(hash alg, tag length)` of an HMAC `KeyAlg`.
fn hmac_params(alg: u16) -> Option<(u16, usize)> {
    match alg {
        KEY_ALG_HMAC_SHA256 => Some((ALG_SHA256, 32)),
        KEY_ALG_HMAC_SHA384 => Some((ALG_SHA384, 48)),
        KEY_ALG_HMAC_SHA512 => Some((ALG_SHA512, 64)),
        _ => None,
    }
}

/// Algorithms the TPM backend serves (the spec's set; `ed25519` is not part of 19c).
fn tpm_alg_supported(alg: u16) -> bool {
    matches!(
        alg,
        KEY_ALG_ML_DSA_87
            | KEY_ALG_ML_KEM_1024
            | KEY_ALG_AES_256_GCM
            | KEY_ALG_KDF_SECRET
            | KEY_ALG_ECDSA_P384
            | KEY_ALG_HMAC_SHA256
            | KEY_ALG_HMAC_SHA384
            | KEY_ALG_HMAC_SHA512
    )
}

fn alg_has_pubkey(alg: u16) -> bool {
    matches!(
        alg,
        KEY_ALG_ML_DSA_87 | KEY_ALG_ML_KEM_1024 | KEY_ALG_ECDSA_P384
    )
}

fn alg_pubkey_len(alg: u16) -> usize {
    match alg {
        KEY_ALG_ML_DSA_87 => 2592,
        KEY_ALG_ECDSA_P384 => 97,
        _ => 1568,
    }
}

/// The 97-byte uncompressed SEC1 public key of a `TPM2B_PUBLIC` holding an ECC P-384 key
/// (`TPMS_ECC_PARMS` then `TPMS_ECC_POINT`); `None` for anything else or an invalid point.
fn ecc_p384_pubkey_of_public(tpm2b: &[u8]) -> Option<Vec<u8>> {
    let mut r = R::new(tpm2b);
    let inner = r.b2().ok()?;
    if r.left() != 0 {
        return None;
    }
    let mut r = R::new(inner);
    if r.u16().ok()? != ALG_ECC {
        return None;
    }
    r.u16().ok()?; // nameAlg
    r.u32().ok()?; // objectAttributes
    r.b2().ok()?; // authPolicy
    if r.u16().ok()? != ALG_NULL {
        return None; // symmetric
    }
    if r.u16().ok()? != ALG_ECDSA {
        return None; // scheme
    }
    r.u16().ok()?; // scheme hash
    if r.u16().ok()? != ECC_NIST_P384 {
        return None;
    }
    if r.u16().ok()? != ALG_NULL {
        return None; // kdf
    }
    let (x, y) = (r.b2().ok()?, r.b2().ok()?);
    if r.left() != 0 || x.len() > 48 || y.len() > 48 || x.is_empty() || y.is_empty() {
        return None;
    }
    let mut pk = vec![0u8; 97];
    pk[0] = 0x04;
    pk[49 - x.len()..49].copy_from_slice(x);
    pk[97 - y.len()..].copy_from_slice(y);
    p384::ecdsa::VerifyingKey::from_sec1_bytes(&pk).ok()?;
    Some(pk)
}

/// `(type, nameAlg, attributes, authPolicy)` of a `TPM2B_PUBLIC`.
fn parse_public_header(tpm2b: &[u8]) -> Option<(u16, u16, u32, Vec<u8>)> {
    let mut r = R::new(tpm2b);
    let inner = r.b2().ok()?;
    if r.left() != 0 {
        return None;
    }
    let mut r = R::new(inner);
    let ty = r.u16().ok()?;
    let name = r.u16().ok()?;
    let attrs = r.u32().ok()?;
    let policy = r.b2().ok()?.to_vec();
    Some((ty, name, attrs, policy))
}

fn is_tpm2b(b: &[u8]) -> bool {
    b.len() >= 2 && usize::from(u16::from_be_bytes([b[0], b[1]])) == b.len() - 2
}

impl Btpm {
    /// Strict validation (`EINVAL` on any violation).
    pub fn validate(&self) -> Result<(), BlobError> {
        let bad = |m: &str| Err(BlobError::new(EINVAL, format!("invalid .btpm: {m}")));
        if !(1..=3).contains(&self.schema_version) {
            return bad(&format!("unknown schema_version {}", self.schema_version));
        }
        if !valid_slot_name(&self.slot) {
            return bad("slot name must be [A-Za-z0-9._-]{1,64}");
        }
        let Some(alg) = key_alg_from_name(&self.alg).filter(|a| tpm_alg_supported(*a)) else {
            return bad(&format!("unsupported alg '{}'", self.alg));
        };
        let Some(tier) = KeyAssuranceTier::from_name(&self.tier) else {
            return bad("tier must be hw-native or hw-sealed");
        };
        match (
            tier,
            hmac_params(alg).is_some() || alg == KEY_ALG_ECDSA_P384,
        ) {
            (KeyAssuranceTier::HardwareNative, true) | (KeyAssuranceTier::HardwareSealed, _) => {}
            _ => return bad("tier is not valid for this alg"),
        }
        if !SRK_PROFILES.contains(&self.srk_profile.as_str()) {
            return bad("unknown srk_profile");
        }
        match (self.schema_version, &self.srk_name_hex) {
            (1, None) => {}
            (1, Some(_)) => return bad("srk_name_hex is not part of schema_version 1"),
            (_, None) => return bad("schema_version 2 and 3 require srk_name_hex"),
            (_, Some(h)) => {
                let alg = if self.srk_profile.contains("sha384") {
                    ALG_SHA384
                } else {
                    ALG_SHA256
                };
                let dlen = sess::digest_len(alg).unwrap_or(32);
                match hex_decode(h) {
                    Some(b) if b.len() == 2 + dlen && b[..2] == alg.to_be_bytes() => {}
                    _ => return bad("srk_name_hex is not the Name of this SRK profile's nameAlg"),
                }
            }
        }
        match (self.schema_version, self.auth_required) {
            (1 | 2, None) | (3, Some(_)) => {}
            (3, None) => return bad("schema_version 3 requires auth_required"),
            _ => return bad("auth_required is only part of schema_version 3"),
        }
        if self.pcr_selection.windows(2).any(|w| w[0] >= w[1])
            || self.pcr_selection.iter().any(|p| *p > MAX_PCR)
        {
            return bad("pcr_selection must be strictly increasing PCR indices 0..=23");
        }
        match (&self.pcr_bank, self.pcr_selection.is_empty()) {
            (None, true) => {}
            (Some(b), false) if bank_alg(b).is_some() => {}
            _ => return bad("pcr_bank must be sha256|sha384 exactly when pcr_selection is set"),
        }
        match (&self.pubkey_hex, alg_has_pubkey(alg)) {
            (Some(h), true) => match hex_decode(h) {
                Some(b) if b.len() == alg_pubkey_len(alg) => {}
                _ => return bad("pubkey_hex is malformed or has the wrong length"),
            },
            (None, false) => {}
            _ => return bad("pubkey_hex is required for asymmetric algs and forbidden otherwise"),
        }
        let public = hex_decode(&self.tpm2b_public_hex);
        let private = hex_decode(&self.tpm2b_private_hex);
        let (Some(public), Some(private)) = (public, private) else {
            return bad("tpm2b hex fields are malformed");
        };
        if !is_tpm2b(&public) || !is_tpm2b(&private) || public.len() > 1024 || private.len() > 2048
        {
            return bad("tpm2b fields are not size-prefixed structures within bounds");
        }
        let Some((ty, name, attrs, policy)) = parse_public_header(&public) else {
            return bad("tpm2b_public is not a TPMT_PUBLIC");
        };
        if alg == KEY_ALG_ECDSA_P384 && tier == KeyAssuranceTier::HardwareNative {
            if ty != ALG_ECC || name != ALG_SHA256 {
                return bad("a native ecdsa_p384 object must be a SHA-256-named ECC object");
            }
            if attrs & OA_SIGN == 0 || attrs & (OA_RESTRICTED | OA_DECRYPT) != 0 {
                return bad("a native ecdsa_p384 object must be an unrestricted signing key");
            }
            match (
                ecc_p384_pubkey_of_public(&public),
                self.pubkey_hex.as_deref().and_then(hex_decode),
            ) {
                (Some(a), Some(b)) if a == b => {}
                _ => return bad("pubkey_hex is not the public key of the ECC object"),
            }
        } else if ty != ALG_KEYEDHASH || name != ALG_SHA256 {
            return bad("object must be a SHA-256-named keyed-hash object");
        }
        if attrs & (OA_FIXED_TPM | OA_FIXED_PARENT) != (OA_FIXED_TPM | OA_FIXED_PARENT) {
            return bad("object is not fixedTPM|fixedParent");
        }
        if policy.is_empty() != self.pcr_selection.is_empty() {
            return bad("object authPolicy and pcr_selection disagree");
        }
        if self.schema_version == 3 {
            // Objects made without auth always have noDA; objects made with auth never do. A
            // blob whose flag disagrees with its object would make the client send an
            // authorization the TPM counts as a failed try.
            let no_da = attrs & OA_NO_DA != 0;
            if self.auth_needed() {
                if no_da {
                    return bad("auth_required but the object has noDA (no lockout protection)");
                }
                if policy.is_empty() && attrs & OA_USER_WITH_AUTH == 0 {
                    return bad("auth_required but the object lacks userWithAuth");
                }
            } else if !no_da {
                return bad("the object is DA-protected, so auth_required must be true");
            }
        }
        Ok(())
    }

    pub fn alg_code(&self) -> Option<u16> {
        key_alg_from_name(&self.alg)
    }

    pub fn tier_value(&self) -> KeyAssuranceTier {
        KeyAssuranceTier::from_name(&self.tier).unwrap_or(KeyAssuranceTier::HardwareSealed)
    }

    pub fn public_bytes(&self) -> Vec<u8> {
        hex_decode(&self.tpm2b_public_hex).unwrap_or_default()
    }

    pub fn private_bytes(&self) -> Vec<u8> {
        hex_decode(&self.tpm2b_private_hex).unwrap_or_default()
    }

    /// Whether opening needs the passphrase (`false` for schema 1 and 2).
    pub fn auth_needed(&self) -> bool {
        self.auth_required == Some(true)
    }

    /// The pinned SRK Name (`None` for a schema 1 blob).
    pub fn srk_pin(&self) -> Option<Vec<u8>> {
        self.srk_name_hex.as_deref().and_then(hex_decode)
    }

    /// `ObjAuth` for the blob's PCR policy (`None` when unbound).
    pub fn obj_auth(&self) -> Option<ObjAuth> {
        let bank = bank_alg(self.pcr_bank.as_deref()?)?;
        let digest = parse_public_header(&self.public_bytes())?.3;
        Some(ObjAuth {
            pol: PcrPolicy {
                bank,
                pcrs: self.pcr_selection.clone(),
            },
            digest,
            with_auth_value: self.auth_needed(),
        })
    }

    /// Parses and validates `.btpm` JSON bytes.
    pub fn parse(raw: &[u8]) -> Result<Btpm, BlobError> {
        if raw.len() > MAX_BLOB_BYTES {
            return Err(BlobError::new(EINVAL, "blob larger than 64 KiB"));
        }
        let b: Btpm = serde_json::from_slice(raw)
            .map_err(|e| BlobError::new(EINVAL, format!("invalid .btpm JSON: {e}")))?;
        b.validate()?;
        Ok(b)
    }

    /// Reads a `.btpm` file (`EIO` when unreadable, `EINVAL` when malformed).
    pub fn read(path: &str) -> Result<Btpm, BlobError> {
        let f = std::fs::File::open(path)
            .map_err(|e| BlobError::new(EIO, format!("cannot read blob '{path}': {e}")))?;
        let mut raw = Vec::new();
        f.take(MAX_BLOB_BYTES as u64 + 1)
            .read_to_end(&mut raw)
            .map_err(|e| BlobError::new(EIO, format!("cannot read blob '{path}': {e}")))?;
        Btpm::parse(&raw)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_default() + "\n"
    }

    /// SHA-256 of the public key (asymmetric algorithms).
    pub fn pubkey_sha256_hex(&self) -> Option<String> {
        let pk = hex_decode(self.pubkey_hex.as_deref()?)?;
        Some(hex_encode(&Sha256::digest(&pk)))
    }

    /// The `binaric key info` document. Needs no TPM.
    pub fn info(&self) -> serde_json::Value {
        let mut v = serde_json::json!({
            "schema_version": self.schema_version,
            "slot": self.slot,
            "alg": self.alg,
            "tier": self.tier,
            "srk_profile": self.srk_profile,
            "srk_pinned": self.srk_name_hex.is_some(),
            "srk_name_hex": self.srk_name_hex,
            "auth_required": self.auth_needed(),
            "pcr_selection": self.pcr_selection,
            "pcr_bank": self.pcr_bank,
            "emulated": self.emulated,
            "pubkey_len": self.pubkey_hex.as_ref().map(|h| h.len() / 2),
        });
        if let Some(h) = self.pubkey_sha256_hex() {
            v["pubkey_sha256"] = h.into();
        }
        v
    }
}

// ---------------------------------------------------------------------------------------------
// the provider
// ---------------------------------------------------------------------------------------------

/// How a loaded native key is authorized at each `HMAC_Start`.
enum KeyGate {
    /// Empty authValue: password session or unsalted PCR policy session per use.
    Plain(Option<ObjAuth>),
    /// A salted HMAC (or policy) session started at open, carrying the authValue, kept for the
    /// life of the key and serialized by the mutex. A PCR change after open makes the TPM
    /// answer `TPM_RC_PCR_CHANGED` (`EACCES`).
    Authed(Mutex<EncSession>),
}

/// A native-HMAC key resident in the TPM for the life of the vault handle.
struct TpmHmacKey {
    key: Handle,
    alg: u16,
    hash: u16,
    gate: KeyGate,
}

impl NativeHmac for TpmHmacKey {
    fn alg(&self) -> u16 {
        self.alg
    }

    fn tag(&self, msg: &[u8]) -> Result<Vec<u8>, i64> {
        match &self.gate {
            KeyGate::Plain(auth) => self.key.tpm.hmac(&self.key, self.hash, msg, auth.as_ref()),
            KeyGate::Authed(m) => {
                let mut s = m.lock().map_err(|_| EIO)?;
                self.key
                    .tpm
                    .hmac_authorized(&self.key, self.hash, msg, &mut s)
            }
        }
        .map_err(|e| e.errno())
    }
}

/// A native ECDSA P-384 key resident in the TPM for the life of the vault handle (and of any
/// `tls_accept_with_key` handshake that borrowed it). Signs a host-computed SHA-384 digest with
/// `TPM2_Sign`; the signature is re-verified host-side against the public key before it is
/// returned (a TPM fault never yields a bad signature).
struct TpmEcdsaKey {
    key: Handle,
    public_key: Vec<u8>,
    gate: KeyGate,
}

impl P384Signer for TpmEcdsaKey {
    fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    fn sign_digest(&self, digest: &[u8; 48]) -> Result<Vec<u8>, i64> {
        use p384::ecdsa::signature::hazmat::PrehashVerifier;
        let sig = match &self.gate {
            KeyGate::Plain(auth) => {
                self.key
                    .tpm
                    .sign_ecdsa_p384(&self.key, digest, UseGate::Legacy(auth.as_ref()))
            }
            KeyGate::Authed(m) => {
                let mut s = m.lock().map_err(|_| EIO)?;
                self.key
                    .tpm
                    .sign_ecdsa_p384(&self.key, digest, UseGate::Session(&mut s))
            }
        }
        .map_err(|e| e.errno())?;
        let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(&self.public_key).map_err(|_| EIO)?;
        let parsed = p384::ecdsa::Signature::from_slice(&sig).map_err(|_| EIO)?;
        vk.verify_prehash(digest, &parsed).map_err(|_| EIO)?;
        Ok(sig)
    }
}

/// `tpm2://` and `tpm2+swtpm://` slots.
#[derive(Default)]
pub struct Tpm2KeyProvider {
    conns: Mutex<BTreeMap<(Endpoint, bool), Weak<Tpm>>>,
    /// Blob parsed by `tier()` and consumed by the next `open()` of the same slot, so the
    /// tier floor is checked against exactly the blob that is then opened.
    pending: Mutex<BTreeMap<String, Btpm>>,
}

impl Tpm2KeyProvider {
    fn connection(&self, uri: &BackendUri) -> Result<Arc<Tpm>, i64> {
        let key = (uri.endpoint.clone(), uri.emulated);
        let mut map = self.conns.lock().map_err(|_| EIO)?;
        if let Some(t) = map.get(&key).and_then(Weak::upgrade) {
            return Ok(t);
        }
        let t = Tpm::from_uri(uri).map_err(|e| e.errno())?;
        map.retain(|_, w| w.strong_count() > 0);
        map.insert(key, Arc::downgrade(&t));
        Ok(t)
    }

    fn slot_blob(&self, slot: &KeySlotConfig) -> Result<(BackendUri, Btpm), i64> {
        let (scheme, rest) = slot.scheme_and_rest();
        let uri = parse_backend_parts(scheme, rest)?;
        let path = uri.blob.as_deref().ok_or(EINVAL)?;
        let blob = Btpm::read(path).map_err(|e| e.errno)?;
        Ok((uri, blob))
    }
}

impl KeyProvider for Tpm2KeyProvider {
    fn schemes(&self) -> &'static [&'static str] {
        &["tpm2", "tpm2+swtpm"]
    }

    fn validate(&self, scheme: &str, rest: &str) -> Result<(), i64> {
        let uri = parse_backend_parts(scheme, rest)?;
        if uri.blob.is_none() {
            return Err(EINVAL);
        }
        Ok(())
    }

    fn supports_require_auth(&self) -> bool {
        true
    }

    /// The tier recorded in the slot's blob. An unreadable or malformed blob reports the
    /// highest tier so the floor check never masks the real `EIO` / `EINVAL` from `open`.
    fn tier(&self, slot: &KeySlotConfig) -> KeyAssuranceTier {
        match self.slot_blob(slot) {
            Ok((_, blob)) => {
                let t = blob.tier_value();
                if let Ok(mut p) = self.pending.lock() {
                    p.insert(slot.name.clone(), blob);
                }
                t
            }
            Err(_) => KeyAssuranceTier::HardwareNative,
        }
    }

    fn open(&self, slot: &KeySlotConfig, alg: u16) -> Result<OpenedKey, i64> {
        let cached = self
            .pending
            .lock()
            .ok()
            .and_then(|mut p| p.remove(&slot.name));
        let (uri, blob) = match cached {
            Some(b) => {
                let (scheme, rest) = slot.scheme_and_rest();
                (parse_backend_parts(scheme, rest)?, b)
            }
            None => self.slot_blob(slot)?,
        };
        if !tpm_alg_supported(alg) {
            return Err(ENOSYS);
        }
        // Spec section 3.2: algorithm mismatch / denied is EACCES. The blob is bound to its
        // slot name and to the backend kind it was created on.
        if blob.alg_code() != Some(alg) || blob.slot != slot.name || blob.emulated != uri.emulated {
            return Err(EACCES);
        }
        if slot.require_auth && !blob.auth_needed() {
            eprintln!(
                "binaric: key slot '{}': policy requires an authValue-protected blob (require_auth) but this blob has none; refusing (errno 13)",
                slot.name
            );
            return Err(EACCES);
        }
        // The passphrase is resolved before the TPM is touched: a blob that needs one and has
        // none configured is refused without any authorization attempt (nothing for the
        // dictionary-attack counter to count).
        let auth_value = if blob.auth_needed() {
            let Some(src) = &uri.auth else {
                eprintln!(
                    "binaric: key slot '{}': the blob needs a passphrase but the slot has no auth source; add &auth=env:VAR or &auth=file:PATH to the slot uri (errno 13)",
                    slot.name
                );
                return Err(EACCES);
            };
            let pass = src.read().map_err(|e| {
                eprintln!("binaric: key slot '{}': {e} (errno {})", slot.name, e.errno);
                e.errno
            })?;
            Some(derive_auth_value(blob_name_alg(&blob), &pass))
        } else {
            None
        };
        let tpm = self.connection(&uri)?;
        open_blob(
            &tpm,
            &blob,
            alg,
            auth_value.as_deref().map(Vec::as_slice),
            &slot.name,
        )
    }
}

/// nameAlg of the blob's object (SHA-256 for every blob this client makes).
fn blob_name_alg(blob: &Btpm) -> u16 {
    parse_public_header(&blob.public_bytes()).map_or(ALG_SHA256, |h| h.1)
}

/// Logs the reason of an authorization failure (the errno alone cannot tell lockout from a
/// wrong passphrase) and maps the error.
fn explain(slot: &str, e: &TpmError) -> i64 {
    if e.is_lockout() {
        eprintln!(
            "binaric: key slot '{slot}': the TPM is in dictionary-attack lockout (TPM_RC_LOCKOUT); it refuses authorization until its recovery time passes or the TPM owner resets the lockout (errno 13)"
        );
    } else if e.is_auth_failure() {
        eprintln!(
            "binaric: key slot '{slot}': the TPM rejected the passphrase (TPM_RC_AUTH_FAIL); the failed try counts toward the dictionary-attack lockout (errno 13)"
        );
    }
    e.errno()
}

/// How a loaded object is used.
enum Gate {
    /// Empty authValue: an unsalted PCR policy session (if any), plus a separate salted
    /// encrypt-only session for a sealed seed.
    Plain {
        auth: Option<ObjAuth>,
        enc: Option<EncSession>,
    },
    /// An authValue: one salted session authorizes and encrypts.
    Authed(EncSession),
}

/// Builds the gate for `blob` while `srk` is loaded. With an authValue: refuses while the TPM
/// is in lockout (no authorization is sent), starts the salted HMAC / policy session and, for a
/// PCR-bound object, rejects (`PolicyMismatch`) before any authorization when the session's
/// policy digest differs from the object's.
fn make_gate(
    tpm: &Arc<Tpm>,
    srk: &Handle,
    blob: &Btpm,
    native: bool,
    auth_value: Option<&[u8]>,
) -> TpmResult<Gate> {
    match auth_value {
        Some(av) => {
            tpm.require_not_locked()?;
            let auth = blob.obj_auth();
            let s = tpm.start_auth_session(
                srk,
                auth.as_ref().map(|a| (&a.pol, a.digest.as_slice())),
                av,
            )?;
            Ok(Gate::Authed(s))
        }
        None => {
            // A native key never leaves the TPM: no secret to protect, no session slot spent.
            let enc = if native {
                None
            } else {
                tpm.start_enc_session(srk)?
            };
            Ok(Gate::Plain {
                auth: blob.obj_auth(),
                enc,
            })
        }
    }
}

/// Recreates the SRK (checking it against the blob's pin), loads the blob's object and turns
/// it into an [`OpenedKey`]. A sealed seed comes back through a salted parameter-encryption
/// session; with `auth_value` that same salted session authorizes the use (the authValue only
/// ever keys its HMACs) and every failure path flushes it.
fn open_blob(
    tpm: &Arc<Tpm>,
    blob: &Btpm,
    alg: u16,
    auth_value: Option<&[u8]>,
    slot: &str,
) -> Result<OpenedKey, i64> {
    let caps = tpm.caps().map_err(|e| e.errno())?;
    if !caps.srk_plausible(&blob.srk_profile) {
        return Err(EIO);
    }
    let is_native = blob.tier_value() == KeyAssuranceTier::HardwareNative;
    let native = hmac_params(alg).filter(|_| is_native);
    let native_ecdsa = alg == KEY_ALG_ECDSA_P384 && is_native;
    let (object, mut gate) = {
        let srk = tpm
            .create_primary_pinned(&blob.srk_profile, blob.srk_pin().as_deref())
            .map_err(|e| e.errno())?;
        let gate = make_gate(
            tpm,
            &srk,
            blob,
            native.is_some() || native_ecdsa,
            auth_value,
        )
        .map_err(|e| explain(slot, &e))?;
        let object = tpm
            .load(&srk, &blob.private_bytes(), &blob.public_bytes())
            .map_err(|e| e.errno())?;
        (object, gate)
        // `srk` flushed here; only the child (and the session) stay loaded.
    };
    if let Gate::Plain { auth: Some(a), .. } = &gate {
        // Fail at open (not at first use) when the PCRs moved.
        tpm.check_policy(a).map_err(|e| e.errno())?;
    }
    if native_ecdsa {
        let public_key = ecc_p384_pubkey_of_public(&blob.public_bytes()).ok_or(EINVAL)?;
        if let Gate::Authed(s) = &mut gate {
            // Authorized lazily, like a native HMAC key: probe once now so a wrong passphrase
            // (or a lockout) fails the open rather than the first signature.
            tpm.sign_ecdsa_p384(&object, &[0u8; 48], UseGate::Session(s))
                .map_err(|e| explain(slot, &e))?;
        }
        return Ok(OpenedKey::native_ecdsa_p384(Arc::new(TpmEcdsaKey {
            key: object,
            public_key,
            gate: match gate {
                Gate::Plain { auth, .. } => KeyGate::Plain(auth),
                Gate::Authed(s) => KeyGate::Authed(Mutex::new(s)),
            },
        })));
    }
    if let Some((hash, _)) = native {
        if let Gate::Authed(s) = &mut gate {
            // A native key is authorized lazily, at its first tag. Probe once now, so a wrong
            // passphrase (or a lockout) fails the open exactly as it does for a sealed key.
            tpm.hmac_authorized(&object, hash, b"", s)
                .map_err(|e| explain(slot, &e))?;
        }
        return Ok(OpenedKey::native_hmac(Box::new(TpmHmacKey {
            key: object,
            alg,
            hash,
            gate: match gate {
                Gate::Plain { auth, .. } => KeyGate::Plain(auth),
                Gate::Authed(s) => KeyGate::Authed(Mutex::new(s)),
            },
        })));
    }
    let seed = match &mut gate {
        Gate::Plain { auth, enc } => tpm.unseal(&object, auth.as_ref(), enc.as_mut()),
        Gate::Authed(s) => tpm.unseal_authorized(&object, s),
    }
    .map_err(|e| explain(slot, &e))?;
    drop(object); // flushed before any host-side expansion
    drop(gate);
    let opened = OpenedKey::from_seed(alg, &seed)?;
    if let Some(expected) = blob.pubkey_hex.as_deref().and_then(hex_decode) {
        if expected != opened.public_key {
            return Err(EINVAL);
        }
    }
    Ok(opened)
}

// ---------------------------------------------------------------------------------------------
// admin: create / attest
// ---------------------------------------------------------------------------------------------

/// What `binaric key create` asks for.
pub struct CreateRequest<'a> {
    pub slot: &'a str,
    pub alg: &'a str,
    /// `tpm2:///dev/tpmrm0` or `tpm2+swtpm://...` (a `?blob=` suffix is ignored).
    pub backend: &'a str,
    pub pcrs: Vec<u8>,
    /// `file://<path>`: seal this existing key material instead of generating a fresh one.
    pub import: Option<&'a str>,
    /// Protect the object with an authValue derived from this passphrase source (never stored in
    /// the blob). `None`: empty authValue and `noDA`, as before.
    pub auth: Option<AuthSource>,
}

/// Default generated length of a sealed secret.
/// A fresh sealed secret for `alg` (`ecdsa_p384`: a scalar in `1..n-1`).
fn fresh_seed(alg: u16) -> Result<Zeroizing<Vec<u8>>, String> {
    if alg == KEY_ALG_ECDSA_P384 {
        let (_, scalar) = ecdsa_p384_keygen().map_err(|_| "OS RNG failure".to_string())?;
        return Ok(Zeroizing::new(scalar.to_vec()));
    }
    let mut s = Zeroizing::new(vec![0u8; default_seed_len(alg)]);
    OsRng
        .try_fill_bytes(&mut s)
        .map_err(|_| "OS RNG failure".to_string())?;
    Ok(s)
}

fn default_seed_len(alg: u16) -> usize {
    match alg {
        KEY_ALG_KDF_SECRET => 48,
        a => seed_len_range(a).map_or(32, |(_, hi)| hi),
    }
}

fn read_import(spec: &str, alg: u16) -> Result<Zeroizing<Vec<u8>>, String> {
    let path = spec
        .strip_prefix("file://")
        .ok_or("--import must be a file:// URI")?;
    let (lo, hi) = seed_len_range(alg).ok_or("algorithm has no seed length")?;
    let f = std::fs::File::open(path).map_err(|e| format!("cannot read import '{path}': {e}"))?;
    let mut raw = Zeroizing::new(Vec::with_capacity(crate::keystore::MAX_KEY_FILE_BYTES + 1));
    f.take(crate::keystore::MAX_KEY_FILE_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("cannot read import '{path}': {e}"))?;
    if raw.len() > crate::keystore::MAX_KEY_FILE_BYTES {
        return Err("import file is larger than 1024 bytes".into());
    }
    parse_key_material(&raw, lo, hi)
        .map_err(|_| format!("import '{path}' is not valid key material for this algorithm"))
}

/// Creates a TPM-backed key and returns its blob (the caller writes it). A fresh secret comes
/// from the OS RNG and is zeroized after sealing.
pub fn create_blob(req: &CreateRequest<'_>) -> Result<Btpm, String> {
    if !valid_slot_name(req.slot) {
        return Err("invalid slot name (allowed: [A-Za-z0-9._-]{1,64})".into());
    }
    let alg = key_alg_from_name(req.alg)
        .filter(|a| tpm_alg_supported(*a))
        .ok_or_else(|| format!("unsupported alg '{}' for the TPM backend", req.alg))?;
    let mut pcrs = req.pcrs.clone();
    pcrs.sort_unstable();
    pcrs.dedup();
    if pcrs.iter().any(|p| *p > MAX_PCR) {
        return Err("--pcr indices must be 0..=23".into());
    }
    let uri = parse_backend(req.backend).map_err(|_| {
        format!(
            "invalid backend '{}' (tpm2:///dev/tpmrm0 or tpm2+swtpm://...)",
            req.backend
        )
    })?;
    // The passphrase is read (and checked) before the TPM is touched, and zeroized on drop.
    let auth_value = match &req.auth {
        Some(src) => {
            let pass = src.read().map_err(|e| e.to_string())?;
            Some(derive_auth_value(ALG_SHA256, &pass))
        }
        None => None,
    };
    let auth_value = auth_value.as_deref().map(Vec::as_slice);
    let tpm = Tpm::from_uri(&uri).map_err(|e| e.to_string())?;
    let caps = tpm.caps().map_err(|e| e.to_string())?.clone();
    let (profile, srk) = tpm.create_srk_auto().map_err(|e| e.to_string())?;

    let bank = if pcrs.is_empty() {
        None
    } else {
        Some(caps.choose_pcr_bank(&pcrs).ok_or(
            "no PCR bank (sha384, sha256) is allocated for the requested PCRs on this TPM",
        )?)
    };
    let policy_digest = match bank {
        Some(b) => {
            let p = PcrPolicy {
                bank: b,
                pcrs: pcrs.clone(),
            };
            Some(
                tpm.trial_policy_digest_auth(&p, auth_value.is_some())
                    .map_err(|e| e.to_string())?,
            )
        }
        None => None,
    };

    let imported = match req.import {
        Some(spec) => Some(read_import(spec, alg)?),
        None => None,
    };
    let native = hmac_params(alg)
        .filter(|(hash, _)| imported.is_none() && caps.hmac_native(*hash))
        .map(|(hash, _)| hash);
    // v0.20a: a TPM that has ECC P-384, ECDSA and SHA-384 holds the signing key natively; any
    // other (and any `--import`) falls back to a sealed 48-byte scalar (`hw-sealed`).
    let native_ecdsa = alg == KEY_ALG_ECDSA_P384 && imported.is_none() && caps.ecdsa_p384_native();

    let (created, tier, pubkey) = if native_ecdsa {
        let c = tpm
            .create_ecdsa_p384_auth(&srk, policy_digest.as_deref(), auth_value)
            .map_err(|e| e.to_string())?;
        let pk = ecc_p384_pubkey_of_public(&c.public)
            .ok_or("the TPM returned an unusable ECC P-384 public key")?;
        (c, KeyAssuranceTier::HardwareNative, Some(hex_encode(&pk)))
    } else if let Some(hash) = native {
        let c = tpm
            .create_hmac_auth(&srk, hash, policy_digest.as_deref(), None, auth_value)
            .map_err(|e| e.to_string())?;
        (c, KeyAssuranceTier::HardwareNative, None)
    } else {
        let seed = match imported {
            Some(s) => s,
            None => fresh_seed(alg)?,
        };
        let opened =
            OpenedKey::from_seed(alg, &seed).map_err(|e| format!("bad seed (errno {e})"))?;
        let c = tpm
            .create_sealed_auth(&srk, &seed, policy_digest.as_deref(), auth_value)
            .map_err(|e| e.to_string())?;
        let pk = alg_has_pubkey(alg).then(|| hex_encode(&opened.public_key));
        (c, KeyAssuranceTier::HardwareSealed, pk)
    };
    let srk_name = srk.name().to_vec();
    drop(srk);

    let blob = Btpm {
        schema_version: 3,
        slot: req.slot.to_string(),
        alg: req.alg.to_string(),
        tier: tier.name().to_string(),
        srk_profile: profile.to_string(),
        srk_name_hex: Some(hex_encode(&srk_name)),
        auth_required: Some(auth_value.is_some()),
        pcr_selection: pcrs,
        pcr_bank: bank.map(|b| bank_name(b).to_string()),
        emulated: uri.emulated,
        pubkey_hex: pubkey,
        tpm2b_public_hex: hex_encode(&created.public),
        tpm2b_private_hex: hex_encode(&created.private),
    };
    blob.validate().map_err(|e| e.to_string())?;
    Ok(blob)
}

/// Writes `blob` to `path`, refusing to overwrite.
pub fn write_blob(path: &str, blob: &Btpm) -> Result<(), String> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("cannot create '{path}': {e}"))?;
    f.write_all(blob.to_json().as_bytes())
        .map_err(|e| format!("cannot write '{path}': {e}"))
}

/// `binaric key create --backend file://<path>`: writes `len` fresh random bytes as lowercase
/// hex to a new file (mode 0600, never overwritten), the software-tier slot format of 19b.
pub fn create_file_slot(path: &str, alg: &str) -> Result<(), String> {
    let alg = key_alg_from_name(alg).ok_or_else(|| format!("unknown alg '{alg}'"))?;
    let seed = fresh_seed(alg)?;
    let mut hex = Zeroizing::new(hex_encode(&seed));
    hex.push('\n');
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("cannot create '{path}': {e}"))?;
    #[cfg(windows)]
    crate::os_private::restrict_to_user(std::path::Path::new(path))
        .map_err(|e| format!("cannot protect '{path}': {e}"))?;
    f.write_all(hex.as_bytes())
        .map_err(|e| format!("cannot write '{path}': {e}"))
}

/// Parses `--pcr 0,7`.
pub fn parse_pcr_list(s: &str) -> Result<Vec<u8>, String> {
    let mut v = Vec::new();
    for p in s.split(',') {
        let n: u8 = p
            .trim()
            .parse()
            .map_err(|_| format!("invalid PCR index '{p}'"))?;
        if n > MAX_PCR {
            return Err(format!("PCR index {n} out of range 0..=23"));
        }
        v.push(n);
    }
    v.sort_unstable();
    v.dedup();
    Ok(v)
}

/// Loads the blob's object on the TPM and reports; never prints key material. Without
/// `backend` a non-emulated blob uses `tpm2:///dev/tpmrm0`; an emulated blob needs one.
pub fn attest(
    blob: &Btpm,
    backend: Option<&str>,
    auth: Option<&AuthSource>,
) -> Result<serde_json::Value, String> {
    let uri = match backend {
        Some(b) => parse_backend(b).map_err(|_| format!("invalid backend '{b}'"))?,
        None if !blob.emulated => parse_backend("tpm2:///dev/tpmrm0").map_err(|_| "uri")?,
        None => return Err("an emulated blob needs --backend tpm2+swtpm://...".into()),
    };
    if uri.emulated != blob.emulated {
        return Err(format!(
            "blob is {} but the backend is {}",
            if blob.emulated {
                "emulated"
            } else {
                "hardware"
            },
            if uri.emulated { "emulated" } else { "hardware" }
        ));
    }
    let alg = blob.alg_code().ok_or("bad alg")?;
    let tpm = Tpm::from_uri(&uri).map_err(|e| e.to_string())?;
    let caps = tpm.caps().map_err(|e| e.to_string())?.clone();
    let srk_ok = caps.srk_plausible(&blob.srk_profile);
    let mut report = serde_json::json!({
        "slot": blob.slot,
        "alg": blob.alg,
        "tier": blob.tier,
        "srk_profile": blob.srk_profile,
        "srk_profile_available": srk_ok,
        "schema_version": blob.schema_version,
        "emulated": blob.emulated,
        "tpm_family_indicator": format!("0x{:08x}", caps.family),
        "tpm_sha384": caps.has_alg(ALG_SHA384),
        "tpm_ecdsa_p384_native": caps.ecdsa_p384_native(),
        "tpm_sha512": caps.has_alg(ALG_SHA512),
        "pcr_selection": blob.pcr_selection,
        "pcr_bank": blob.pcr_bank,
        "auth_required": blob.auth_needed(),
    });
    if !srk_ok {
        report["status"] = "fail".into();
        report["error"] = "the TPM cannot create this blob's SRK profile".into();
        return Ok(report);
    }
    let obj_auth = blob.obj_auth();
    let mut pcr_values = serde_json::Map::new();
    if let Some(a) = &obj_auth {
        for p in &a.pol.pcrs {
            let v = tpm.pcr_read(a.pol.bank, *p).map_err(|e| e.to_string())?;
            pcr_values.insert(p.to_string(), hex_encode(&v).into());
        }
        report["pcr_values"] = pcr_values.into();
    }
    report["srk_pinned"] = blob.srk_name_hex.is_some().into();
    // The passphrase is resolved before any authorization: a blob that needs one and has none
    // is reported without the TPM's auth being touched.
    let auth_value = if blob.auth_needed() {
        let Some(src) = auth else {
            report["status"] = "auth-required".into();
            report["error"] =
                "the blob needs a passphrase; pass --auth env:VAR|file:PATH|- (no authorization was attempted)"
                    .into();
            return Ok(report);
        };
        let pass = src.read().map_err(|e| e.to_string())?;
        Some(derive_auth_value(blob_name_alg(blob), &pass))
    } else {
        None
    };
    // Authorization failures are reported, not raised: the status says why.
    let classify = |mut report: serde_json::Value,
                    e: TpmError|
     -> Result<serde_json::Value, String> {
        if e.is_lockout() {
            report["status"] = "da-lockout".into();
            report["error"] = "the TPM is in dictionary-attack lockout; it refuses authorization until the recovery time passes or the owner resets the lockout".into();
        } else if e.is_auth_failure() {
            report["status"] = "auth-fail".into();
            report["error"] = "the TPM rejected the passphrase; the failed try counts toward the dictionary-attack lockout".into();
        } else if matches!(e, TpmError::PolicyMismatch) {
            report["status"] = "pcr-mismatch".into();
            report["pcr_policy_matches_live_pcrs"] = false.into();
        } else {
            return Err(e.to_string());
        }
        Ok(report)
    };
    let srk = match tpm.create_primary_pinned(&blob.srk_profile, blob.srk_pin().as_deref()) {
        Ok(s) => s,
        Err(TpmError::SrkMismatch) => {
            report["status"] = "srk-mismatch".into();
            report["error"] =
                "this TPM's SRK Name differs from the one pinned in the blob; no session was started"
                    .into();
            return Ok(report);
        }
        Err(e) => return Err(e.to_string()),
    };
    if blob.srk_name_hex.is_some() {
        report["srk_name_matches"] = true.into();
    }
    let native = blob.tier_value() == KeyAssuranceTier::HardwareNative;
    let mut gate = match make_gate(
        &tpm,
        &srk,
        blob,
        native,
        auth_value.as_deref().map(Vec::as_slice),
    ) {
        Ok(g) => g,
        Err(e) => return classify(report, e),
    };
    // Native keys without auth never use a session, but attest still reports what a sealed
    // open would use.
    let enc_probe = if native && matches!(gate, Gate::Plain { .. }) {
        tpm.start_enc_session(&srk).map_err(|e| e.to_string())?
    } else {
        None
    };
    let enc_ref = match (&gate, &enc_probe) {
        (Gate::Authed(s), _) => Some(s),
        (Gate::Plain { enc: Some(s), .. }, _) => Some(s),
        (_, Some(s)) => Some(s),
        _ => None,
    };
    report["param_encryption"] = match enc_ref {
        Some(s) => serde_json::json!({
            "cipher": s.cipher(),
            "auth_hash": "sha256",
            "salt": s.salt_method(),
        }),
        None => "disabled".into(),
    };
    let object = tpm
        .load(&srk, &blob.private_bytes(), &blob.public_bytes())
        .map_err(|e| format!("object does not load under this TPM's SRK: {e}"))?;
    drop(srk);
    report["object_loads"] = true.into();
    if let Some(a) = &obj_auth {
        // The TPM's own PolicyPCR digest over the live PCRs versus the object's authPolicy:
        // no authorization is ever attempted with a policy that cannot match.
        let live = tpm
            .trial_policy_digest_auth(&a.pol, a.with_auth_value)
            .map_err(|e| e.to_string())?;
        let ok = live == a.digest;
        report["pcr_policy_matches_live_pcrs"] = ok.into();
        if !ok {
            report["status"] = "pcr-mismatch".into();
            return Ok(report);
        }
    }
    if native && alg == KEY_ALG_ECDSA_P384 {
        use p384::ecdsa::signature::hazmat::PrehashVerifier;
        let pk = ecc_p384_pubkey_of_public(&blob.public_bytes())
            .ok_or("the blob's ECC public area is not a P-384 key")?;
        let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(&pk)
            .map_err(|_| "bad P-384 public key".to_string())?;
        let d = crate::sha384_digest(b"binaric key attest self-test");
        let mut run = |dg: &[u8; 48]| match &mut gate {
            Gate::Plain { auth, .. } => {
                tpm.sign_ecdsa_p384(&object, dg, UseGate::Legacy(auth.as_ref()))
            }
            Gate::Authed(s) => tpm.sign_ecdsa_p384(&object, dg, UseGate::Session(s)),
        };
        // One authorization attempt at a time: a wrong passphrase must fail once, not twice.
        let sig = match run(&d) {
            Ok(v) => v,
            Err(e) => return classify(report, e),
        };
        let parsed = p384::ecdsa::Signature::from_slice(&sig).map_err(|e| e.to_string())?;
        let verifies = vk.verify_prehash(&d, &parsed).is_ok();
        let mut bad = d;
        bad[0] ^= 1;
        let rejects_other = vk.verify_prehash(&bad, &parsed).is_err();
        let matches_blob = blob.pubkey_hex.as_deref().and_then(hex_decode).as_deref() == Some(&pk);
        let ok = verifies && rejects_other && matches_blob;
        report["ecdsa_self_test"] = ok.into();
        report["pubkey_matches"] = matches_blob.into();
        if let Some(h) = blob.pubkey_sha256_hex() {
            report["pubkey_sha256"] = h.into();
        }
        report["status"] = if ok { "ok" } else { "fail" }.into();
    } else if native {
        let (hash, len) = hmac_params(alg).ok_or("bad hmac alg")?;
        let msg = b"binaric key attest self-test";
        let long = vec![0x5Au8; 2500];
        let mut run = |m: &[u8]| match &mut gate {
            Gate::Plain { auth, .. } => tpm.hmac(&object, hash, m, auth.as_ref()),
            Gate::Authed(s) => tpm.hmac_authorized(&object, hash, m, s),
        };
        // One authorization attempt at a time: a wrong passphrase must fail once, not thrice.
        let a = match run(msg) {
            Ok(v) => v,
            Err(e) => return classify(report, e),
        };
        let b = match run(msg) {
            Ok(v) => v,
            Err(e) => return classify(report, e),
        };
        let c = match run(&long) {
            Ok(v) => v,
            Err(e) => return classify(report, e),
        };
        let ok = a == b && a.len() == len && c.len() == len && a != c;
        report["hmac_self_test"] = ok.into();
        report["status"] = if ok { "ok" } else { "fail" }.into();
    } else {
        let seed = match &mut gate {
            Gate::Plain { auth, enc } => tpm.unseal(&object, auth.as_ref(), enc.as_mut()),
            Gate::Authed(s) => tpm.unseal_authorized(&object, s),
        };
        let seed = match seed {
            Ok(s) => s,
            Err(e) => return classify(report, e),
        };
        let opened = OpenedKey::from_seed(alg, &seed)
            .map_err(|e| format!("unsealed seed is malformed (errno {e})"))?;
        let pk_ok = match blob.pubkey_hex.as_deref().and_then(hex_decode) {
            Some(pk) => pk == opened.public_key,
            None => true,
        };
        report["unseal_ok"] = true.into();
        report["pubkey_matches"] = pk_ok.into();
        if let Some(h) = blob.pubkey_sha256_hex() {
            report["pubkey_sha256"] = h.into();
        }
        report["status"] = if pk_ok { "ok" } else { "fail" }.into();
    }
    drop(object);
    drop(gate);
    drop(enc_probe);
    report["transient_handles_after"] = tpm
        .list_handles(HR_TRANSIENT)
        .map(|h| h.len())
        .map_err(|e| e.to_string())?
        .into();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rc_errno_table() {
        assert_eq!(rc_errno(0x98E), EACCES); // AUTH_FAIL, session 1 (0x80|0xE + bits)
        assert_eq!(rc_errno(0x8E), EACCES);
        assert_eq!(rc_errno(0x9D), EACCES);
        assert_eq!(rc_errno(0x1DD), EACCES); // POLICY_FAIL with handle/param bits
        assert_eq!(rc_errno(0x127), EACCES); // PCR
        assert_eq!(rc_errno(0x921), EACCES); // LOCKOUT
        assert_eq!(rc_errno(0x9F), EINVAL); // INTEGRITY
        assert_eq!(rc_errno(0x184), EINVAL); // VALUE, parameter 1
        assert_eq!(rc_errno(0x143), ENOSYS);
        assert_eq!(rc_errno(0x101), EIO);
        assert_eq!(rc_errno(0x902), EIO);
        assert_eq!(rc_errno(0x8B), EIO);
        assert_eq!(rc_errno(0x300), EIO);
        assert!(rc_name(0x9D).contains("POLICY_FAIL"));
    }

    #[test]
    fn reader_is_bounded() {
        let mut r = R::new(&[0, 5, 1, 2]);
        assert!(r.b2().is_err());
        let mut r = R::new(&[0, 0, 0, 9]);
        assert!(r.count(4).is_err());
        let mut r = R::new(&[0, 0, 0]);
        assert!(r.u32().is_err());
    }

    #[test]
    fn frames_marshal_and_reject_bad_responses() {
        let c = build_cmd(CC_FLUSH_CONTEXT, &[], &[], &[0x80, 0, 0, 1]);
        assert_eq!(
            &c[..],
            &[0x80, 0x01, 0, 0, 0, 14, 0, 0, 1, 0x65, 0x80, 0, 0, 1]
        );
        let c = build_cmd(CC_UNSEAL, &[0x8000_0001], &[AuthEntry::password()], &[]);
        assert_eq!(c.len(), 10 + 4 + 4 + 9);
        assert_eq!(
            u32::from_be_bytes([c[2], c[3], c[4], c[5]]) as usize,
            c.len()
        );
        let ok = Zeroizing::new(vec![0x80, 1, 0, 0, 0, 10, 0, 0, 0, 0]);
        assert!(parse_frame(ok, 0).is_ok());
        let short = Zeroizing::new(vec![0x80, 1, 0, 0, 0, 12, 0, 0, 0, 0]);
        assert!(parse_frame(short, 0).is_err());
        let rc = Zeroizing::new(vec![0x80, 1, 0, 0, 0, 10, 0, 0, 0x01, 0x01]);
        assert_eq!(
            parse_frame(rc, 7).err(),
            Some(TpmError::Rc { rc: 0x101, cc: 7 })
        );
    }

    #[test]
    fn uri_forms() {
        let u = parse_backend("tpm2:///dev/tpmrm0?blob=/tmp/a.btpm").unwrap();
        assert_eq!(u.endpoint, Endpoint::Device("/dev/tpmrm0".into()));
        assert!(!u.emulated);
        assert_eq!(u.blob.as_deref(), Some("/tmp/a.btpm"));
        let u = parse_backend("tpm2+swtpm://127.0.0.1:2321?blob=x.btpm").unwrap();
        assert_eq!(u.endpoint, Endpoint::Tcp("127.0.0.1:2321".into()));
        assert!(u.emulated);
        let u = parse_backend("tpm2+swtpm:///run/sw.sock").unwrap();
        assert_eq!(u.endpoint, Endpoint::Unix("/run/sw.sock".into()));
        assert_eq!(u.blob, None);
        for bad in [
            "tpm2://dev/tpmrm0",
            "tpm2:///dev/tpmrm0?blob=",
            "tpm2:///dev/tpmrm0?x=1",
            "tpm2+swtpm://localhost?blob=a",
            "tpm2+swtpm://h:99999",
            "file:///x",
        ] {
            assert!(parse_backend(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn seq_chunk_respects_input_buffer() {
        let mut c = Caps {
            family: 0,
            algs: BTreeSet::new(),
            curves: BTreeSet::new(),
            input_buffer: 1024,
            max_digest: 32,
            max_command: 4096,
            pcr_banks: BTreeMap::new(),
        };
        assert_eq!(c.seq_chunk(), 1024 - 33);
        c.input_buffer = 4096;
        assert_eq!(c.seq_chunk(), 1024 - 33);
        c.input_buffer = 100;
        assert_eq!(c.seq_chunk(), 100 - 33);
    }
}
