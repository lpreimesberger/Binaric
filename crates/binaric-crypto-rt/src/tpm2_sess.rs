//! Cryptography of the TPM 2.0 salted parameter-encryption session (v0.19d): KDFa / KDFe,
//! the salt for ECC and RSA storage keys, the session HMAC and AES-CFB parameter encryption.
//!
//! Pure functions over byte strings, pure-Rust RustCrypto only. The wire protocol around them
//! lives in [`crate::tpm2`]. References are to TCG TPM 2.0 Library Part 1 (Architecture).
//!
//! No published KDFa / KDFe / session test vectors are known to the authors, so none are
//! asserted here: correctness is established by interop with `swtpm` (the TPM derives the same
//! session key and verifies every command HMAC, the client verifies every response HMAC).

use aes::{Aes128, Aes256};
use cfb_mode::cipher::KeyIvInit;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha384, Sha512};
use zeroize::Zeroizing;

pub const ALG_SHA256: u16 = 0x000B;
pub const ALG_SHA384: u16 = 0x000C;
pub const ALG_SHA512: u16 = 0x000D;

/// Digest length of a TPM hash algorithm.
pub fn digest_len(alg: u16) -> Option<usize> {
    match alg {
        ALG_SHA256 => Some(32),
        ALG_SHA384 => Some(48),
        ALG_SHA512 => Some(64),
        _ => None,
    }
}

/// `H(parts[0] || parts[1] || ...)`; empty for an unknown algorithm.
pub fn hash(alg: u16, parts: &[&[u8]]) -> Vec<u8> {
    fn go<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
        let mut d = D::new();
        for p in parts {
            d.update(p);
        }
        d.finalize().to_vec()
    }
    match alg {
        ALG_SHA256 => go::<Sha256>(parts),
        ALG_SHA384 => go::<Sha384>(parts),
        ALG_SHA512 => go::<Sha512>(parts),
        _ => Vec::new(),
    }
}

fn hmac_over<M: Mac + hmac::digest::KeyInit>(key: &[u8], parts: &[&[u8]]) -> Option<M> {
    let mut m = <M as Mac>::new_from_slice(key).ok()?;
    for p in parts {
        m.update(p);
    }
    Some(m)
}

/// `HMAC_alg(key, parts[0] || parts[1] || ...)`; empty for an unknown algorithm.
pub fn hmac(alg: u16, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    match alg {
        ALG_SHA256 => hmac_over::<Hmac<Sha256>>(key, parts)
            .map(|m| m.finalize().into_bytes().to_vec())
            .unwrap_or_default(),
        ALG_SHA384 => hmac_over::<Hmac<Sha384>>(key, parts)
            .map(|m| m.finalize().into_bytes().to_vec())
            .unwrap_or_default(),
        ALG_SHA512 => hmac_over::<Hmac<Sha512>>(key, parts)
            .map(|m| m.finalize().into_bytes().to_vec())
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// Constant-time check of `expected == HMAC_alg(key, parts)`.
pub fn hmac_verify(alg: u16, key: &[u8], parts: &[&[u8]], expected: &[u8]) -> bool {
    match alg {
        ALG_SHA256 => {
            hmac_over::<Hmac<Sha256>>(key, parts).is_some_and(|m| m.verify_slice(expected).is_ok())
        }
        ALG_SHA384 => {
            hmac_over::<Hmac<Sha384>>(key, parts).is_some_and(|m| m.verify_slice(expected).is_ok())
        }
        ALG_SHA512 => {
            hmac_over::<Hmac<Sha512>>(key, parts).is_some_and(|m| m.verify_slice(expected).is_ok())
        }
        _ => false,
    }
}

/// KDFa (Part 1 section 11.4.10.2, SP 800-108 counter mode with HMAC):
/// `K(i) = HMAC(key, [i]_32 || label || 0x00 || contextU || contextV || [bits]_32)`,
/// concatenated and truncated to `bits` (rounded up to whole bytes).
pub fn kdfa(
    alg: u16,
    key: &[u8],
    label: &str,
    ctx_u: &[u8],
    ctx_v: &[u8],
    bits: u32,
) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::new());
    let want = (bits as usize).div_ceil(8);
    let mut i = 1u32;
    while out.len() < want {
        let ctr = i.to_be_bytes();
        let l = bits.to_be_bytes();
        let block = Zeroizing::new(hmac(
            alg,
            key,
            &[&ctr, label.as_bytes(), &[0], ctx_u, ctx_v, &l],
        ));
        if block.is_empty() {
            break;
        }
        out.extend_from_slice(&block);
        i += 1;
    }
    out.truncate(want);
    out
}

/// KDFe (Part 1 section 11.4.10.3, SP 800-56A concatenation KDF):
/// `K(i) = H([i]_32 || Z || label || 0x00 || partyU || partyV)`, truncated to `bits`.
pub fn kdfe(
    alg: u16,
    z: &[u8],
    label: &str,
    party_u: &[u8],
    party_v: &[u8],
    bits: u32,
) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::new());
    let want = (bits as usize).div_ceil(8);
    let mut i = 1u32;
    while out.len() < want {
        let ctr = i.to_be_bytes();
        let block = Zeroizing::new(hash(
            alg,
            &[&ctr, z, label.as_bytes(), &[0], party_u, party_v],
        ));
        if block.is_empty() {
            break;
        }
        out.extend_from_slice(&block);
        i += 1;
    }
    out.truncate(want);
    out
}

/// A freshly generated salt and the `TPM2B_ENCRYPTED_SECRET` contents that carry it to the
/// TPM key.
pub struct Salt {
    pub salt: Zeroizing<Vec<u8>>,
    /// The bytes inside the `TPM2B_ENCRYPTED_SECRET` (the caller adds the size prefix).
    pub encrypted: Vec<u8>,
}

/// ECC salt on P-384 (Part 1 section 19.6.? / C.6.? "ECDH secret sharing"): an ephemeral key
/// pair, `Z = x(ECDH)`, `salt = KDFe(nameAlg, Z, "SECRET", ephemeral.x, srk.x, bits(nameAlg))`.
/// `encrypted` is the marshaled `TPMS_ECC_POINT` (`x`, `y` as `TPM2B`) of the ephemeral key.
pub fn ecc_p384_salt(name_alg: u16, srk_x: &[u8], srk_y: &[u8]) -> Result<Salt, &'static str> {
    use p384::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
    let dlen = digest_len(name_alg).ok_or("unsupported SRK nameAlg")?;
    if srk_x.len() != 48 || srk_y.len() != 48 {
        return Err("SRK public point is not 48-byte P-384 coordinates");
    }
    let mut pt = vec![4u8];
    pt.extend_from_slice(srk_x);
    pt.extend_from_slice(srk_y);
    let enc = p384::EncodedPoint::from_bytes(&pt).map_err(|_| "SRK point malformed")?;
    let pk = Option::<p384::PublicKey>::from(p384::PublicKey::from_encoded_point(&enc))
        .ok_or("SRK public point is not on the P-384 curve")?;
    let eph = p384::ecdh::EphemeralSecret::random(&mut rand_core::OsRng);
    let eph_pub = p384::PublicKey::from(&eph).to_encoded_point(false);
    let (ex, ey) = match (eph_pub.x(), eph_pub.y()) {
        (Some(x), Some(y)) => (x.to_vec(), y.to_vec()),
        _ => return Err("ephemeral point encoding"),
    };
    let shared = eph.diffie_hellman(&pk);
    let z = Zeroizing::new(shared.raw_secret_bytes().to_vec());
    let salt = kdfe(name_alg, &z, "SECRET", &ex, srk_x, (dlen * 8) as u32);
    let mut encrypted = Vec::with_capacity(4 + ex.len() + ey.len());
    encrypted.extend_from_slice(&(ex.len() as u16).to_be_bytes());
    encrypted.extend_from_slice(&ex);
    encrypted.extend_from_slice(&(ey.len() as u16).to_be_bytes());
    encrypted.extend_from_slice(&ey);
    Ok(Salt { salt, encrypted })
}

/// RSA salt (Part 1 section B.? "RSAES-OAEP secret sharing"): `digest(nameAlg)` random bytes
/// encrypted with RSA-OAEP, hash and MGF1 = the SRK nameAlg, label `"SECRET\0"`.
pub fn rsa_salt(name_alg: u16, modulus: &[u8], exponent: u32) -> Result<Salt, &'static str> {
    use rand_core::RngCore;
    use rsa::{BoxedUint, Oaep, PublicKey};
    let dlen = digest_len(name_alg).ok_or("unsupported SRK nameAlg")?;
    let e = if exponent == 0 { 65537 } else { exponent };
    let bits = u32::try_from(modulus.len() * 8).map_err(|_| "SRK RSA modulus too large")?;
    let n = BoxedUint::from_be_slice(modulus, bits).map_err(|_| "SRK RSA modulus is invalid")?;
    let e = BoxedUint::from_be_slice(&e.to_be_bytes(), 32)
        .map_err(|_| "SRK RSA exponent is invalid")?;
    let pk = PublicKey::new(n, e).map_err(|_| "SRK RSA public key is invalid")?;
    let mut salt = Zeroizing::new(vec![0u8; dlen]);
    rand_core::OsRng
        .try_fill_bytes(&mut salt)
        .map_err(|_| "rng")?;
    let mut rng = getrandom04::SysRng;
    let label = || b"SECRET\0".to_vec();
    let encrypted = match name_alg {
        ALG_SHA256 => pk.encrypt(
            &mut rng,
            Oaep::<rsa::sha2::Sha256>::new_with_label(label()),
            &salt,
        ),
        ALG_SHA384 => pk.encrypt(
            &mut rng,
            Oaep::<rsa::sha2::Sha384>::new_with_label(label()),
            &salt,
        ),
        _ => pk.encrypt(
            &mut rng,
            Oaep::<rsa::sha2::Sha512>::new_with_label(label()),
            &salt,
        ),
    }
    .map_err(|_| "RSA-OAEP encryption failed")?;
    Ok(Salt { salt, encrypted })
}

/// `sessionKey = KDFa(authHash, salt, "ATH", nonceTPM, nonceCaller, digestBits)` for a salted,
/// unbound session (Part 1 section 19.6.8; the bind authValue is empty).
pub fn session_key(
    auth_hash: u16,
    salt: &[u8],
    nonce_tpm: &[u8],
    nonce_caller: &[u8],
) -> Zeroizing<Vec<u8>> {
    let bits = (digest_len(auth_hash).unwrap_or(32) * 8) as u32;
    kdfa(auth_hash, salt, "ATH", nonce_tpm, nonce_caller, bits)
}

/// The key of a session's command / response HMAC and of its CFB parameter cipher:
/// `sessionKey || authValue` (Part 1 section 19.6.? "HMAC computation" and 21.3). `authValue` is
/// the authValue of the entity the session authorizes (empty for an encrypt-only session or an
/// entity with no auth). The TPM removes trailing zero octets of every authValue before use as
/// (part of) a key (Part 1 "Authorization Values"; `MemoryRemoveTrailingZeros` in the reference
/// implementation), so they are removed here too.
pub fn keyed(session_key: &[u8], auth_value: &[u8]) -> Zeroizing<Vec<u8>> {
    let n = auth_value
        .iter()
        .rposition(|b| *b != 0)
        .map_or(0, |i| i + 1);
    let mut k = Zeroizing::new(Vec::with_capacity(session_key.len() + n));
    k.extend_from_slice(session_key);
    k.extend_from_slice(&auth_value[..n]);
    k
}

/// AES-CFB (128-bit feedback) over the first-parameter buffer, key and IV from
/// `KDFa(authHash, sessionKey || authValue, "CFB", nonceNewer, nonceOlder, keyBits + 128)`
/// (Part 1 section 21.3). `encrypt` selects direction. The authValue of an extra
/// (encrypt-only) session is empty.
pub fn cfb_param(
    auth_hash: u16,
    session_key: &[u8],
    nonce_newer: &[u8],
    nonce_older: &[u8],
    key_bits: u16,
    encrypt: bool,
    data: &mut [u8],
) -> bool {
    let kb = usize::from(key_bits / 8);
    let kdf = kdfa(
        auth_hash,
        session_key,
        "CFB",
        nonce_newer,
        nonce_older,
        u32::from(key_bits) + 128,
    );
    if kdf.len() != kb + 16 {
        return false;
    }
    let (key, iv) = kdf.split_at(kb);
    fn go<C>(key: &[u8], iv: &[u8], encrypt: bool, data: &mut [u8]) -> bool
    where
        C: cfb_mode::cipher::BlockEncryptMut
            + cfb_mode::cipher::BlockCipher
            + cfb_mode::cipher::KeyInit
            + cfb_mode::cipher::BlockDecryptMut,
    {
        if encrypt {
            match cfb_mode::BufEncryptor::<C>::new_from_slices(key, iv) {
                Ok(mut c) => {
                    c.encrypt(data);
                    true
                }
                Err(_) => false,
            }
        } else {
            match cfb_mode::BufDecryptor::<C>::new_from_slices(key, iv) {
                Ok(mut c) => {
                    c.decrypt(data);
                    true
                }
                Err(_) => false,
            }
        }
    }
    match key_bits {
        128 => go::<Aes128>(key, iv, encrypt, data),
        256 => go::<Aes256>(key, iv, encrypt, data),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdfa_is_deterministic_length_exact_and_input_sensitive() {
        let a = kdfa(ALG_SHA256, b"key", "ATH", b"u", b"v", 256);
        assert_eq!(a.len(), 32);
        assert_eq!(a, kdfa(ALG_SHA256, b"key", "ATH", b"u", b"v", 256));
        assert_ne!(a, kdfa(ALG_SHA256, b"key", "ATH", b"v", b"u", 256));
        assert_ne!(a, kdfa(ALG_SHA256, b"key", "CFB", b"u", b"v", 256));
        // 384 bits needs two SHA-256 blocks; the length field is part of the input.
        let b = kdfa(ALG_SHA256, b"key", "CFB", b"u", b"v", 384);
        assert_eq!(b.len(), 48);
        assert_ne!(
            &b[..32],
            &kdfa(ALG_SHA256, b"key", "CFB", b"u", b"v", 256)[..]
        );
    }

    #[test]
    fn keyed_appends_the_auth_value_without_its_trailing_zeros() {
        assert_eq!(&keyed(b"sk", &[])[..], b"sk");
        assert_eq!(&keyed(b"sk", &[1, 2, 0, 0])[..], &[b's', b'k', 1, 2]);
        assert_eq!(&keyed(b"sk", &[0, 0])[..], b"sk");
        assert_eq!(&keyed(b"", &[0, 7])[..], &[0, 7]);
    }

    #[test]
    fn cfb_round_trips_all_lengths_and_key_sizes() {
        for bits in [128u16, 256] {
            for n in [0usize, 1, 15, 16, 17, 64, 128] {
                let orig: Vec<u8> = (0..n as u8).collect();
                let mut d = orig.clone();
                assert!(cfb_param(
                    ALG_SHA256, b"sk", b"n1", b"n2", bits, true, &mut d
                ));
                if n > 0 {
                    assert_ne!(d, orig);
                }
                assert!(cfb_param(
                    ALG_SHA256, b"sk", b"n1", b"n2", bits, false, &mut d
                ));
                assert_eq!(d, orig);
            }
        }
    }

    #[test]
    fn salts_have_the_documented_shapes() {
        let s = rsa_salt(ALG_SHA256, &[0xC5; 256], 0).unwrap();
        assert_eq!(s.salt.len(), 32);
        assert_eq!(s.encrypted.len(), 256);
        assert!(ecc_p384_salt(ALG_SHA384, &[1; 48], &[2; 48]).is_err()); // not on the curve
    }
}
