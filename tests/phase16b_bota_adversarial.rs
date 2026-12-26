//! Adversarial tests for the `BOTA` envelope parser, the device-side verifier and the host-side
//! verifier (`parse_bota`, `verify_bota_signature`, `apply_ota_signed`, `verify_bota`).

use binaric::bota::{sign_bota, verify_bota};
use binaric::bundle::{BundleKeyFile, TrustedPubKey};
use binaric_embed::{
    parse_bota, verify_bota_signature, EmbedError, HwGrants, OtaSlotManager, OtaTrust, TrustedKey,
    EFFECT_HW, SIG_ALG_ED25519, SIG_ALG_MLDSA87,
};
use std::path::PathBuf;

fn app(name: &str) -> Vec<u8> {
    std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("firmware/esp32s3/apps")
            .join(format!("{name}.birc")),
    )
    .unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn key(alg: u8, seed: u8) -> (BundleKeyFile, Vec<u8>) {
    let (pk, sk) = match alg {
        SIG_ALG_MLDSA87 => binaric_crypto_rt::mldsa87_keygen_from_seed(&[seed; 32]),
        _ => binaric_crypto_rt::ed25519_keygen_from_seed(&[seed; 32]),
    };
    let file = BundleKeyFile {
        format: "binaric-key-v1".into(),
        alg: if alg == SIG_ALG_MLDSA87 {
            "ml-dsa-87"
        } else {
            "ed25519"
        }
        .into(),
        alg_id: u16::from(alg),
        pubkey_hex: hex(&pk),
        pubkey_sha256: String::new(),
        seckey_hex: hex(&sk),
        disclosure_kem_seckey_hex: None,
    };
    (file, pk)
}

const GRANTS: HwGrants = HwGrants {
    touch: 1,
    display: 1,
    dir: 1,
    ..HwGrants::NONE
};

fn device(keys: Vec<TrustedKey>, last_seq: u32) -> OtaSlotManager<2048> {
    let keys: &'static [TrustedKey] = Box::leak(keys.into_boxed_slice());
    let trust = OtaTrust {
        target: binaric_embed::bota_target("fnk0104"),
        keys,
        last_seq,
    };
    let mut mgr = OtaSlotManager::new(EFFECT_HW)
        .with_hw(GRANTS)
        .with_trust(trust);
    mgr.install_initial(&app("canvas_tick")).unwrap();
    mgr
}

fn leak(pk: Vec<u8>) -> &'static [u8] {
    Box::leak(pk.into_boxed_slice())
}

fn ed_bota() -> (Vec<u8>, Vec<u8>, BundleKeyFile) {
    let (k, pk) = key(SIG_ALG_ED25519, 7);
    let bota = sign_bota(&app("canvas_tick"), &k, "fnk0104", 5).unwrap();
    (bota, pk, k)
}

fn trusted_dev(alg: u8, pk: &[u8], last_seq: u32) -> OtaSlotManager<2048> {
    device(
        vec![TrustedKey {
            alg,
            public_key: leak(pk.to_vec()),
        }],
        last_seq,
    )
}

fn host_trust(alg: u8, pk: &[u8]) -> Vec<TrustedPubKey> {
    vec![TrustedPubKey {
        alg: u16::from(alg),
        pubkey: pk.to_vec(),
    }]
}

/// Applies `bytes` to a fresh trusted device; asserts rejection, unchanged image and last_seq.
fn assert_rejected(alg: u8, pk: &[u8], bytes: &[u8], what: &str) -> EmbedError {
    let mut mgr = trusted_dev(alg, pk, 0);
    let before = mgr.active_bytes().unwrap().to_vec();
    let got = mgr.apply_ota_signed(bytes);
    let err = match got {
        Err(e) => e,
        Ok(_) => panic!("accepted tampered input: {what}"),
    };
    assert_eq!(
        mgr.active_bytes().unwrap(),
        &before[..],
        "active image changed: {what}"
    );
    assert_eq!(mgr.last_seq(), Some(0), "last_seq changed: {what}");
    err
}

fn flip(v: &[u8], byte: usize, bit: u8) -> Vec<u8> {
    let mut b = v.to_vec();
    b[byte] ^= 1 << bit;
    b
}

#[test]
fn truncation_every_prefix_is_bad_envelope() {
    let (bota, _, _) = ed_bota();
    for n in 0..bota.len() {
        assert_eq!(
            parse_bota(&bota[..n]),
            Err(EmbedError::BadEnvelope),
            "prefix {n}"
        );
    }
    assert!(parse_bota(&bota).is_ok());
}

#[test]
fn header_field_corruption_is_bad_envelope() {
    let (bota, _, _) = ed_bota();
    let n = bota.len();
    let birc_len = n - 32 - 64;
    let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
    // Magic.
    for (i, b) in [(0usize, b'X'), (1, 0), (2, b't'), (3, b'a')] {
        let mut v = bota.clone();
        v[i] = b;
        cases.push((format!("magic byte {i}"), v));
    }
    let mut v = bota.clone();
    v[..4].copy_from_slice(b"BIRC");
    cases.push(("magic BIRC".into(), v));
    // Format.
    for f in [0u8, 2, 255] {
        let mut v = bota.clone();
        v[4] = f;
        cases.push((format!("format {f}"), v));
    }
    // sig_len for a known alg.
    for s in [0u16, 63, 65, 4626, 4628, u16::MAX] {
        let mut v = bota.clone();
        v[6..8].copy_from_slice(&s.to_le_bytes());
        cases.push((format!("sig_len {s}"), v));
    }
    // birc_len.
    for l in [
        u32::MAX,
        u32::MAX - 31,
        u32::MAX - 95,
        birc_len as u32 + 1,
        birc_len as u32 - 1,
        0,
        i32::MAX as u32,
    ] {
        let mut v = bota.clone();
        v[20..24].copy_from_slice(&l.to_le_bytes());
        cases.push((format!("birc_len {l}"), v));
    }
    for (what, v) in &cases {
        assert_eq!(parse_bota(v), Err(EmbedError::BadEnvelope), "{what}");
    }
    // Trailing and leading garbage.
    let mut longer = bota.clone();
    longer.push(0);
    assert_eq!(parse_bota(&longer), Err(EmbedError::BadEnvelope));
    // The same cases through the device path: rejected, not accepted.
    let (_, pk, _) = ed_bota();
    for (what, v) in &cases {
        assert_eq!(
            assert_rejected(SIG_ALG_ED25519, &pk, v, what),
            EmbedError::BadEnvelope,
            "{what}"
        );
    }
}

#[test]
fn unknown_algorithms_parse_but_are_unsupported_and_untrusted() {
    let (bota, pk, _) = ed_bota();
    let birc = app("canvas_tick");
    for alg in [0u8, 3, 255] {
        // sig_len is unchecked for unknown algs; use header-derived 0 and an explicit 64.
        for sig_len in [0usize, 64] {
            let mut v = bota[..32 + birc.len()].to_vec();
            v[5] = alg;
            v[6..8].copy_from_slice(&(sig_len as u16).to_le_bytes());
            v.extend(std::iter::repeat_n(0xAB, sig_len));
            let env =
                parse_bota(&v).unwrap_or_else(|e| panic!("alg {alg} sig_len {sig_len}: {e:?}"));
            assert_eq!(env.alg, alg);
            assert_eq!(env.signature.len(), sig_len);
            assert_eq!(
                verify_bota_signature(env.alg, &pk, env.signed, env.signature),
                Err(EmbedError::SigAlgUnsupported(alg))
            );
            let err = assert_rejected(SIG_ALG_ED25519, &pk, &v, &format!("alg {alg}"));
            assert_eq!(err, EmbedError::UnknownKey, "alg {alg} sig_len {sig_len}");
            // A device that "trusts" a key with that alg and the matching key id still must not accept.
            let mut mgr = trusted_dev(alg, &pk, 0);
            assert!(
                mgr.apply_ota_signed(&v).is_err(),
                "alg {alg} accepted by device trusting that alg"
            );
            assert_eq!(mgr.last_seq(), Some(0));
        }
    }
}

#[test]
fn ed25519_single_bit_flips_in_header_signature_and_image_are_rejected() {
    let (bota, pk, _) = ed_bota();
    let n = bota.len();
    for byte in 0..32 {
        for bit in 0..8 {
            assert_rejected(
                SIG_ALG_ED25519,
                &pk,
                &flip(&bota, byte, bit),
                &format!("header byte {byte} bit {bit}"),
            );
        }
    }
    for byte in n - 64..n {
        for bit in 0..8 {
            let e = assert_rejected(
                SIG_ALG_ED25519,
                &pk,
                &flip(&bota, byte, bit),
                &format!("sig byte {byte} bit {bit}"),
            );
            assert_eq!(e, EmbedError::BadSignature, "sig byte {byte} bit {bit}");
        }
    }
    for byte in (32..n - 64).step_by(97) {
        assert_rejected(
            SIG_ALG_ED25519,
            &pk,
            &flip(&bota, byte, (byte % 8) as u8),
            &format!("image byte {byte}"),
        );
    }
    // Sanity: the untampered file is accepted.
    let mut mgr = trusted_dev(SIG_ALG_ED25519, &pk, 0);
    assert!(mgr.apply_ota_signed(&bota).is_ok());
}

#[test]
fn mldsa87_signature_bit_flips_are_rejected() {
    let (k, pk) = key(SIG_ALG_MLDSA87, 9);
    let bota = sign_bota(&app("canvas_tick"), &k, "fnk0104", 5).unwrap();
    let n = bota.len();
    let mut mgr = trusted_dev(SIG_ALG_MLDSA87, &pk, 0);
    assert!(mgr.apply_ota_signed(&bota).is_ok());
    for (i, byte) in (n - 4627..n).step_by(37).enumerate() {
        let bit = (i % 8) as u8;
        let e = assert_rejected(
            SIG_ALG_MLDSA87,
            &pk,
            &flip(&bota, byte, bit),
            &format!("mldsa sig byte {byte}"),
        );
        assert_eq!(
            e,
            EmbedError::BadSignature,
            "mldsa sig byte {byte} bit {bit}"
        );
    }
}

#[test]
fn crafted_key_sharing_key_id_does_not_verify() {
    let (bota, real_pk, _) = ed_bota();
    let mut crafted = real_pk.clone();
    for b in &mut crafted[8..] {
        *b ^= 0x5A;
    }
    assert_eq!(&crafted[..8], &real_pk[..8]);
    assert_ne!(crafted, real_pk);
    // Only the crafted key trusted.
    let mut mgr = trusted_dev(SIG_ALG_ED25519, &crafted, 0);
    let e = mgr.apply_ota_signed(&bota).unwrap_err();
    assert!(
        matches!(e, EmbedError::BadSignature | EmbedError::UnknownKey),
        "{e:?}"
    );
    assert_eq!(mgr.last_seq(), Some(0));
    // The real key must still work when listed alongside the crafted one. Only the real-first
    // order holds; crafted-first is the ignored BUG test below.
    for crafted_first in [false, true] {
        let real = TrustedKey {
            alg: SIG_ALG_ED25519,
            public_key: leak(real_pk.clone()),
        };
        let fake = TrustedKey {
            alg: SIG_ALG_ED25519,
            public_key: leak(crafted.clone()),
        };
        let keys = if crafted_first {
            vec![fake, real]
        } else {
            vec![real, fake]
        };
        let mut mgr = device(keys, 0);
        let got = mgr.apply_ota_signed(&bota);
        assert!(
            got.is_ok(),
            "crafted_first={crafted_first}: real key rejected with {got:?}"
        );
    }
}

#[test]
fn crafted_key_listed_first_does_not_shadow_real_key() {
    let (bota, real_pk, _) = ed_bota();
    let mut crafted = real_pk.clone();
    for b in &mut crafted[8..] {
        *b ^= 0x5A;
    }
    let real = TrustedKey {
        alg: SIG_ALG_ED25519,
        public_key: leak(real_pk),
    };
    let fake = TrustedKey {
        alg: SIG_ALG_ED25519,
        public_key: leak(crafted),
    };
    let mut mgr = device(vec![fake, real], 0);
    assert!(mgr.apply_ota_signed(&bota).is_ok());
}

#[test]
fn sequence_edge_cases() {
    let (k, pk) = key(SIG_ALG_ED25519, 7);
    let birc = app("canvas_tick");
    // last_seq = u32::MAX rejects everything, including seq u32::MAX.
    for seq in [0u32, 1, u32::MAX - 1, u32::MAX] {
        let bota = sign_bota(&birc, &k, "fnk0104", seq).unwrap();
        let mut mgr = trusted_dev(SIG_ALG_ED25519, &pk, u32::MAX);
        assert_eq!(
            mgr.apply_ota_signed(&bota),
            Err(EmbedError::Rollback {
                seq,
                last: u32::MAX
            })
        );
        assert_eq!(mgr.last_seq(), Some(u32::MAX));
    }
    // seq 0 on a fresh device is a rollback.
    let zero = sign_bota(&birc, &k, "fnk0104", 0).unwrap();
    let mut mgr = trusted_dev(SIG_ALG_ED25519, &pk, 0);
    assert_eq!(
        mgr.apply_ota_signed(&zero),
        Err(EmbedError::Rollback { seq: 0, last: 0 })
    );
    // seq 1 on a fresh device is fine; u32::MAX is reachable from 0.
    let max = sign_bota(&birc, &k, "fnk0104", u32::MAX).unwrap();
    assert!(mgr.apply_ota_signed(&max).is_ok());
    assert_eq!(mgr.last_seq(), Some(u32::MAX));
    // Accept 7, then 6 is a rollback and last_seq stays 7.
    let mut mgr = trusted_dev(SIG_ALG_ED25519, &pk, 0);
    assert!(mgr
        .apply_ota_signed(&sign_bota(&birc, &k, "fnk0104", 7).unwrap())
        .is_ok());
    assert_eq!(mgr.last_seq(), Some(7));
    assert_eq!(
        mgr.apply_ota_signed(&sign_bota(&birc, &k, "fnk0104", 6).unwrap()),
        Err(EmbedError::Rollback { seq: 6, last: 7 })
    );
    assert_eq!(mgr.last_seq(), Some(7));
    assert!(mgr
        .apply_ota_signed(&sign_bota(&birc, &k, "fnk0104", 8).unwrap())
        .is_ok());
    assert_eq!(mgr.last_seq(), Some(8));
}

#[test]
fn host_verify_never_panics_on_adversarial_inputs() {
    let (bota, pk, _) = ed_bota();
    let trusted = host_trust(SIG_ALG_ED25519, &pk);
    let check = |bytes: &[u8], what: &str| {
        if let Ok(r) = verify_bota(bytes, &trusted, Some("fnk0104")) {
            if bytes != &bota[..] {
                assert_ne!(r.verdict, "trusted", "host trusted tampered input: {what}");
            }
        }
    };
    assert_eq!(
        verify_bota(&bota, &trusted, Some("fnk0104"))
            .unwrap()
            .verdict,
        "trusted"
    );
    for n in 0..bota.len() {
        check(&bota[..n], &format!("prefix {n}"));
    }
    let n = bota.len();
    let birc_len = n - 96;
    for l in [
        u32::MAX,
        u32::MAX - 31,
        birc_len as u32 + 1,
        birc_len as u32 - 1,
    ] {
        let mut v = bota.clone();
        v[20..24].copy_from_slice(&l.to_le_bytes());
        check(&v, "birc_len");
    }
    for s in [0u16, 63, 65, 4626, 4628] {
        let mut v = bota.clone();
        v[6..8].copy_from_slice(&s.to_le_bytes());
        check(&v, "sig_len");
    }
    for f in [0u8, 2] {
        check(
            &flip(&bota, 4, 0)
                .iter()
                .enumerate()
                .map(|(i, b)| if i == 4 { f } else { *b })
                .collect::<Vec<_>>(),
            "format",
        );
    }
    check(b"", "empty");
    check(b"BOTA", "magic only");
    for alg in [0u8, 3, 255] {
        let mut v = bota[..n - 64].to_vec();
        v[5] = alg;
        v[6] = 0;
        v[7] = 0;
        check(&v, "unknown alg");
    }
    for byte in 0..32 {
        for bit in 0..8 {
            check(&flip(&bota, byte, bit), "header flip");
        }
    }
    for byte in n - 64..n {
        for bit in 0..8 {
            check(&flip(&bota, byte, bit), "sig flip");
        }
    }
    for byte in (32..n - 64).step_by(97) {
        check(&flip(&bota, byte, 3), "image flip");
    }
    // ML-DSA-87 signature flips on the host too.
    let (k2, pk2) = key(SIG_ALG_MLDSA87, 9);
    let b2 = sign_bota(&app("canvas_tick"), &k2, "fnk0104", 5).unwrap();
    let t2 = host_trust(SIG_ALG_MLDSA87, &pk2);
    assert_eq!(
        verify_bota(&b2, &t2, Some("fnk0104")).unwrap().verdict,
        "trusted"
    );
    for byte in (b2.len() - 4627..b2.len()).step_by(37) {
        let v = verify_bota(&flip(&b2, byte, 2), &t2, None)
            .map(|r| r.verdict)
            .unwrap_or_else(|e| e);
        assert_ne!(v, "trusted", "mldsa sig byte {byte}");
    }
}
