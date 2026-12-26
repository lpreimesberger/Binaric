// Copyright (c) 2026 Creative Artistic Technology Camp

//! Signed device images (`BOTA`): signing and host-side verification.
//!
//! The format, the parser and the signature check live in `binaric-embed` so the device and
//! the host run the same code; this module adds what only the host does (secret keys, files).
//! See BEDROCK_CONTRACTS.md, "Signed device images".

use crate::bundle::{BundleKeyFile, TrustedPubKey};
use binaric_embed::{
    bota_header, bota_key_id, bota_target, parse_bota, verify_bota_signature, EmbedError, BOTA_CTX,
    SIG_ALG_ED25519, SIG_ALG_MLDSA87,
};
use serde::Serialize;

/// Wraps a BIRC image in a `BOTA` envelope signed with `key`.
pub fn sign_bota(
    birc: &[u8],
    key: &BundleKeyFile,
    target: &str,
    seq: u32,
) -> Result<Vec<u8>, String> {
    if target.is_empty() || target.len() > 8 || !target.is_ascii() {
        return Err(format!("target '{target}' must be 1 to 8 ASCII characters"));
    }
    crate::bytecode::BytecodeImage::from_bytes(birc)
        .map_err(|e| format!("not a BIRC image: {e}"))?;
    let (alg, pubkey, seckey) = key.decoded_keys().map_err(|e| e.to_string())?;
    let alg = u8::try_from(alg).map_err(|_| format!("unsupported key algorithm {alg}"))?;
    let birc_len = u32::try_from(birc.len()).map_err(|_| "image too large".to_string())?;
    let mut out = bota_header(
        alg,
        bota_key_id(&pubkey),
        seq,
        birc_len,
        bota_target(target),
    )
    .to_vec();
    out.extend_from_slice(birc);
    let sig = match alg {
        SIG_ALG_MLDSA87 => binaric_crypto_rt::mldsa87_sign(&seckey, &out, BOTA_CTX)?,
        SIG_ALG_ED25519 => binaric_crypto_rt::ed25519_sign(&seckey, &out)?,
        other => return Err(format!("unsupported key algorithm {other}")),
    };
    out.extend_from_slice(&sig);
    debug_assert!(parse_bota(&out).is_ok());
    Ok(out)
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BotaReport {
    pub alg: u8,
    pub target: String,
    pub seq: u32,
    pub key_id: String,
    pub birc_len: usize,
    /// `trusted`, `untrusted` (no trusted key matches, so the signature was not checked), or the
    /// rejection (`TargetMismatch`, `BadSignature`, ...).
    pub verdict: String,
}

fn embed_err(e: EmbedError) -> String {
    format!("{e:?}")
}

/// The BIRC image a `BOTA` carries. Checks nothing about the signature.
pub fn bota_image(bytes: &[u8]) -> Result<crate::bytecode::BytecodeImage, String> {
    let env = parse_bota(bytes).map_err(embed_err)?;
    crate::bytecode::BytecodeImage::from_bytes(env.birc)
        .map_err(|e| format!("BOTA carries a bad BIRC image: {e}"))
}

/// Checks a `BOTA` file: envelope, optional target, and the signature against `trusted` keys.
/// A file signed by a key that is not trusted is reported as `untrusted`, never accepted.
pub fn verify_bota(
    bytes: &[u8],
    trusted: &[TrustedPubKey],
    target: Option<&str>,
) -> Result<BotaReport, String> {
    let env = parse_bota(bytes).map_err(embed_err)?;
    let report = |verdict: &str| BotaReport {
        alg: env.alg,
        target: String::from_utf8_lossy(&env.target)
            .trim_end_matches('\0')
            .to_string(),
        seq: env.seq,
        key_id: env.key_id.iter().map(|b| format!("{b:02x}")).collect(),
        birc_len: env.birc.len(),
        verdict: verdict.to_string(),
    };
    if let Some(t) = target {
        if bota_target(t) != env.target {
            return Ok(report("TargetMismatch"));
        }
    }
    crate::bytecode::BytecodeImage::from_bytes(env.birc)
        .map_err(|e| format!("BOTA carries a bad BIRC image: {e}"))?;
    let key = trusted
        .iter()
        .find(|k| k.alg == u16::from(env.alg) && bota_key_id(&k.pubkey) == env.key_id);
    Ok(match key {
        Some(k) => match verify_bota_signature(env.alg, &k.pubkey, env.signed, env.signature) {
            Ok(()) => report("trusted"),
            Err(e) => report(&embed_err(e)),
        },
        None => report("untrusted"),
    })
}
