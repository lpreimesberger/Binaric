//! v0.7c: signed device images (`BOTA`). The host signs with bundle keys; the `no_std` slot
//! manager checks envelope, target, key, sequence, policy, then the signature, on the device.

use binaric::bota::{sign_bota, verify_bota};
use binaric::bundle::{BundleKeyFile, TrustedPubKey};
use binaric_embed::{
    parse_bota, EmbedError, HwGrants, OtaApplyOutcome, OtaSlotManager, OtaTrust, PinSet,
    TrustedKey, EFFECT_HW, SIG_ALG_ED25519, SIG_ALG_MLDSA87,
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

/// A deterministic key pair as a bundle key file, plus its public key.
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

#[test]
fn bota_envelope_layout() {
    let (k, pk) = key(SIG_ALG_ED25519, 7);
    let birc = app("canvas_tick");
    let bota = sign_bota(&birc, &k, "fnk0104", 5).unwrap();
    assert_eq!(&bota[..4], b"BOTA");
    assert_eq!(bota.len(), 32 + birc.len() + 64);
    let env = parse_bota(&bota).unwrap();
    assert_eq!(
        (env.alg, env.seq, env.birc),
        (SIG_ALG_ED25519, 5, &birc[..])
    );
    assert_eq!(&env.key_id, &pk[..8]);
    assert_eq!(&env.target, b"fnk0104\0");
    // Lengths must add up exactly.
    assert_eq!(
        parse_bota(&bota[..bota.len() - 1]),
        Err(EmbedError::BadEnvelope)
    );
    let mut longer = bota.clone();
    longer.push(0);
    assert_eq!(parse_bota(&longer), Err(EmbedError::BadEnvelope));
    assert_eq!(parse_bota(b"BIRC"), Err(EmbedError::BadEnvelope));
    // Arguments the signer refuses.
    assert!(sign_bota(&birc, &k, "a-board-id", 1).is_err());
    assert!(sign_bota(b"not birc", &k, "fnk0104", 1).is_err());
}

#[test]
fn host_verify_both_algorithms() {
    for alg in [SIG_ALG_MLDSA87, SIG_ALG_ED25519] {
        let (k, pk) = key(alg, 1);
        let (_, other) = key(alg, 2);
        let trusted = [TrustedPubKey {
            alg: u16::from(alg),
            pubkey: pk,
        }];
        let bota = sign_bota(&app("canvas_tick"), &k, "fnk0104", 1).unwrap();
        assert_eq!(
            verify_bota(&bota, &trusted, Some("fnk0104"))
                .unwrap()
                .verdict,
            "trusted"
        );
        assert_eq!(
            verify_bota(&bota, &trusted, Some("esp32c3"))
                .unwrap()
                .verdict,
            "TargetMismatch"
        );
        let untrusted = [TrustedPubKey {
            alg: u16::from(alg),
            pubkey: other,
        }];
        assert_eq!(
            verify_bota(&bota, &untrusted, None).unwrap().verdict,
            "untrusted"
        );
        // Any flipped bit in the signed part (header or image) or the signature fails.
        for at in [5usize, 16, 24, 40, 32 + 2009 - 1, bota.len() - 1] {
            let mut bad = bota.clone();
            bad[at] ^= 1;
            let verdict = verify_bota(&bad, &trusted, None)
                .map(|r| r.verdict)
                .unwrap_or_else(|e| e);
            assert_ne!(verdict, "trusted", "flip at {at}");
        }
    }
}

#[test]
fn device_accepts_a_signed_update_and_counts_its_sequence() {
    let (k, pk) = key(SIG_ALG_MLDSA87, 3);
    let mut mgr = device(
        vec![TrustedKey {
            alg: SIG_ALG_MLDSA87,
            public_key: leak(pk),
        }],
        4,
    );
    let bota = sign_bota(&app("canvas_tick"), &k, "fnk0104", 5).unwrap();
    assert!(matches!(
        mgr.apply_ota_signed(&bota),
        Ok(OtaApplyOutcome::SwappedImmediately(_))
    ));
    assert_eq!(
        (mgr.last_seq(), mgr.swap_count, mgr.rejected_count),
        (Some(5), 1, 0)
    );
    // The same update again is a replay.
    assert_eq!(
        mgr.apply_ota_signed(&bota),
        Err(EmbedError::Rollback { seq: 5, last: 5 })
    );
}

#[test]
fn device_rejects_everything_else_and_keeps_running() {
    let (k, pk) = key(SIG_ALG_ED25519, 3);
    let (evil, _) = key(SIG_ALG_ED25519, 4);
    let mut mgr = device(
        vec![TrustedKey {
            alg: SIG_ALG_ED25519,
            public_key: leak(pk),
        }],
        4,
    );
    let canvas = app("canvas_tick");
    let before = mgr.active_bytes().unwrap().to_vec();
    let good = sign_bota(&canvas, &k, "fnk0104", 9).unwrap();
    // A flipped bit in the signature (one in the image usually fails BIRC validation first).
    let mut tampered = good.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x40;
    let cases: [(Vec<u8>, EmbedError); 7] = [
        (canvas.clone(), EmbedError::Unsigned),
        (good[..40].to_vec(), EmbedError::BadEnvelope),
        (
            sign_bota(&canvas, &k, "esp32c3", 9).unwrap(),
            EmbedError::TargetMismatch,
        ),
        (
            sign_bota(&canvas, &evil, "fnk0104", 9).unwrap(),
            EmbedError::UnknownKey,
        ),
        (
            sign_bota(&canvas, &k, "fnk0104", 3).unwrap(),
            EmbedError::Rollback { seq: 3, last: 4 },
        ),
        // Policy comes before the signature: a trusted key cannot sign in a pin.
        (
            sign_bota(&app("rogue_pin"), &k, "fnk0104", 9).unwrap(),
            EmbedError::PinDenied(6),
        ),
        (tampered, EmbedError::BadSignature),
    ];
    for (i, (bytes, want)) in cases.iter().enumerate() {
        let got = if i == 0 {
            mgr.apply_ota(bytes)
        } else {
            mgr.apply_ota_signed(bytes)
        };
        assert_eq!(got, Err(*want), "case {i}");
    }
    assert_eq!(mgr.rejected_count, 7);
    assert_eq!(mgr.active_bytes().unwrap(), &before[..]);
    assert_eq!(mgr.last_seq(), Some(4));
    // And the good one still goes in.
    assert!(mgr.apply_ota_signed(&good).is_ok());
    assert_eq!(mgr.last_seq(), Some(9));
}

#[test]
fn without_trust_signed_updates_have_no_key() {
    let (k, _) = key(SIG_ALG_ED25519, 3);
    let mut mgr: OtaSlotManager<2048> = OtaSlotManager::new(EFFECT_HW).with_hw(HwGrants {
        pins: PinSet::NONE,
        ..GRANTS
    });
    mgr.install_initial(&app("canvas_tick")).unwrap();
    let bota = sign_bota(&app("canvas_tick"), &k, "fnk0104", 1).unwrap();
    assert_eq!(mgr.apply_ota_signed(&bota), Err(EmbedError::UnknownKey));
    // Bare BIRC keeps working where no trust is configured (the existing behaviour).
    assert!(mgr.apply_ota(&app("canvas_tick")).is_ok());
}

/// The FNK0104's committed demo updates: each carries exactly the committed `canvas_tick_v2`
/// image (re-run `apps/sign_updates.sh` when it changes), the board's keys verify them, and the
/// stranger's does not.
#[test]
fn fnk0104_demo_updates_are_current_and_trusted() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let trusted: Vec<TrustedPubKey> = ["fnk0104-mldsa87", "fnk0104-ed25519"]
        .iter()
        .map(|n| {
            let f = binaric::bundle::load_pubkey_file(
                &root.join(format!("devices/keys/{n}.bpub.json")),
            )
            .unwrap();
            let raw = std::fs::read(root.join(format!("devices/keys/{n}.pub"))).unwrap();
            let t = f.to_trusted().unwrap();
            assert_eq!(t.pubkey, raw, "{n}.pub is the raw key of {n}.bpub.json");
            t
        })
        .collect();
    let v2 = app("canvas_tick_v2");
    for (file, alg, seq, verdict) in [
        ("canvas_v2.bota", SIG_ALG_MLDSA87, 1, "trusted"),
        ("canvas_v2_ed.bota", SIG_ALG_ED25519, 2, "trusted"),
        ("canvas_v2_stranger.bota", SIG_ALG_ED25519, 3, "untrusted"),
    ] {
        let bytes = std::fs::read(root.join("firmware/esp32s3/apps").join(file)).unwrap();
        let env = parse_bota(&bytes).unwrap();
        assert_eq!(
            env.birc,
            &v2[..],
            "{file} is stale: run firmware/esp32s3/apps/sign_updates.sh"
        );
        assert_eq!((env.alg, env.seq), (alg, seq), "{file}");
        let report = verify_bota(&bytes, &trusted, Some("fnk0104")).unwrap();
        assert_eq!(report.verdict, verdict, "{file}");
    }
}

/// The std host's `ota_apply` and `binaric device check` take `BOTA` under a device policy:
/// policy on the image first, then target and signature against the policy's trust keys.
#[test]
fn host_policy_checks_bota() {
    use binaric::device::{DevicePolicy, OTA_ERR_CAP_DENIED, OTA_ERR_MALFORMED, OTA_ERR_SIGNATURE};
    use binaric::interp::{HostEnv, RecordingHost};
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let signed =
        DevicePolicy::load(&root.join("devices/policies/fnk0104-signed.policy.json")).unwrap();
    assert_eq!(signed.target.as_deref(), Some("fnk0104"));
    let file = |n: &str| std::fs::read(root.join("firmware/esp32s3/apps").join(n)).unwrap();

    for n in ["canvas_v2.bota", "canvas_v2_ed.bota"] {
        let r = signed.check_bytes(&file(n));
        assert!(r.accepted(), "{n}: {r:?}");
        assert_eq!(r.trusted_signers.len(), 1);
    }
    assert_eq!(
        signed.check_bytes(&file("canvas_v2_stranger.bota")).code(),
        OTA_ERR_SIGNATURE
    );
    let mut bad = file("canvas_v2.bota");
    bad.truncate(100);
    assert_eq!(signed.check_bytes(&bad).code(), OTA_ERR_MALFORMED);

    // Policy before signature: without dir:0 the trusted update is a cap violation.
    let mut no_dir = signed.clone();
    no_dir.caps.remove("dir:0");
    let r = no_dir.check_bytes(&file("canvas_v2.bota"));
    assert_eq!(r.code(), OTA_ERR_CAP_DENIED);
    assert_eq!(r.violations.len(), 1);
    // No target, no BOTA.
    let sd = DevicePolicy::load(&root.join("devices/policies/fnk0104-sd.policy.json")).unwrap();
    assert_eq!(
        sd.check_bytes(&file("canvas_v2.bota")).code(),
        OTA_ERR_SIGNATURE
    );

    // ota_apply on the std host stages only what the policy accepts.
    let mut host = RecordingHost {
        ota_policy: Some(signed),
        ..Default::default()
    };
    assert_eq!(host.ota_apply(&file("canvas_v2.bota")), (true, 0));
    assert_eq!(
        host.ota_apply(&file("canvas_v2_stranger.bota")),
        (false, OTA_ERR_SIGNATURE)
    );
    assert_eq!(host.ota_staged.len(), 1);
}
