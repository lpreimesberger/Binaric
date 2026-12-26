//! v0.25: `binaric-msg-v1` envelopes, `binaric-msg-sealed-v1` wrappers and disclosure KEM key
//! files. All keys are generated inside temp directories.

use binaric::bundle::{
    load_key_file, load_pubkey_file, write_keypair_files, write_keypair_files_with, BundleKeyFile,
    BundlePubKeyFile, SIG_ALG_ED25519, SIG_ALG_ML_DSA_87,
};
use binaric::msg::{
    check_trust, open, seal, sign_envelope, verify_trusted, Envelope, MsgError, RecipientKemPub,
    RecipientKemSecret, Sealed, SigningKey, MSG_SIG_CTX,
};
use binaric::trust::{entry_for_add, TrustRing};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const ALGS: [u16; 2] = [SIG_ALG_ML_DSA_87, SIG_ALG_ED25519];

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!(
            "binaric-phase46-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn keys(dir: &TempDir, name: &str, alg: u16) -> (BundleKeyFile, BundlePubKeyFile) {
    write_keypair_files(&dir.path(name), alg).unwrap()
}

fn signer(file: &BundleKeyFile) -> SigningKey {
    SigningKey::from_key_file(file).unwrap()
}

fn signed(dir: &TempDir, alg: u16) -> Envelope {
    let (sk, _) = keys(dir, &format!("k{alg}"), alg);
    sign_envelope("retract", b"payload bytes", &signer(&sk), 7).unwrap()
}

fn flip(hex: &str) -> String {
    let mut s = hex.to_string();
    let c = if s.starts_with('0') { "1" } else { "0" };
    s.replace_range(0..1, c);
    s
}

// ---- signed envelopes -----------------------------------------------------------------------

#[test]
fn sign_verify_round_trip_both_algorithms() {
    let dir = TempDir::new();
    for alg in ALGS {
        let env = signed(&dir, alg);
        let parsed = Envelope::from_json(env.to_json().unwrap().as_bytes()).unwrap();
        assert_eq!(parsed, env);
        let v = parsed.verify().unwrap();
        assert_eq!((v.kind.as_str(), v.seq, v.alg), ("retract", 7, alg));
        assert_eq!(v.payload, b"payload bytes");
        assert_eq!(v.fingerprint_hex(), env.signer_fingerprint_sha256);
    }
}

#[test]
fn every_tampered_field_is_rejected() {
    let dir = TempDir::new();
    for alg in ALGS {
        let env = signed(&dir, alg);
        let (_, other) = keys(&dir, &format!("other{alg}"), alg);
        let rejected = |f: &dyn Fn(&mut Envelope)| {
            let mut bad = env.clone();
            f(&mut bad);
            bad.verify().expect_err("tampered envelope accepted")
        };

        // Payload alone, then payload with a recomputed hash.
        assert!(matches!(
            rejected(&|e| e.payload_hex = flip(&e.payload_hex)),
            MsgError::PayloadHashMismatch
        ));
        assert!(matches!(
            rejected(&|e| {
                e.payload_hex = "00".to_string();
                e.payload_blake3 = blake3::hash(&[0]).to_hex().to_string();
            }),
            MsgError::BadSignature
        ));
        assert!(matches!(
            rejected(&|e| e.sig_hex = flip(&e.sig_hex)),
            MsgError::BadSignature
        ));
        assert!(matches!(rejected(&|e| e.seq += 1), MsgError::BadSignature));
        assert!(matches!(
            rejected(&|e| e.kind = "advisory".to_string()),
            MsgError::BadSignature
        ));
        assert!(matches!(
            rejected(&|e| e.kind = "Bad Kind".to_string()),
            MsgError::InvalidKind
        ));
        // Pubkey swap, with and without the matching fingerprint.
        assert!(matches!(
            rejected(&|e| e.signer_pubkey_hex = other.pubkey_hex.clone()),
            MsgError::FingerprintMismatch
        ));
        assert!(matches!(
            rejected(&|e| {
                e.signer_pubkey_hex = other.pubkey_hex.clone();
                e.signer_fingerprint_sha256 = other.pubkey_sha256.clone();
            }),
            MsgError::BadSignature
        ));
        assert!(matches!(
            rejected(&|e| e.signer_fingerprint_sha256 = flip(&e.signer_fingerprint_sha256)),
            MsgError::FingerprintMismatch
        ));
        rejected(&|e| e.format = "binaric-msg-v2".to_string());
        rejected(&|e| e.signer_alg = "rsa".to_string());
        rejected(&|e| {
            e.signer_alg = if e.signer_alg == "ed25519" {
                "ml-dsa-87".to_string()
            } else {
                "ed25519".to_string()
            }
        });
        // Only strict lowercase hex.
        rejected(&|e| e.sig_hex = e.sig_hex.to_uppercase());
        rejected(&|e| e.payload_hex.push(' '));
    }
}

#[test]
fn strict_json_parsing() {
    let dir = TempDir::new();
    let json = signed(&dir, SIG_ALG_ED25519).to_json().unwrap();
    let unknown = json.replacen('{', "{\"extra\": 1,", 1);
    assert!(Envelope::from_json(unknown.as_bytes()).is_err());
    let duplicate = json.replacen('{', "{\"seq\": 9,", 1);
    assert!(Envelope::from_json(duplicate.as_bytes()).is_err());
    let sk = keys(&dir, "s", SIG_ALG_ED25519).0;
    for kind in ["", "Upper", "a-b", &"a".repeat(33)] {
        assert!(sign_envelope(kind, b"", &signer(&sk), 0).is_err(), "{kind}");
    }
}

#[test]
fn signed_bytes_layout_is_fixed() {
    let dir = TempDir::new();
    let (sk, pk) = keys(&dir, "l", SIG_ALG_ED25519);
    let env = sign_envelope("k_1", b"abc", &signer(&sk), 0x0102).unwrap();
    let mut want = b"binaric-msg-v1\0".to_vec();
    let digest = blake3::hash(b"abc");
    let pubkey = binaric::bundle::decode_hex_bytes(&pk.pubkey_hex).unwrap();
    for field in [
        b"binaric-msg-v1".as_slice(),
        b"k_1",
        digest.as_bytes(),
        b"ed25519",
        &pubkey,
        &[0, 0, 0, 0, 0, 0, 1, 2],
    ] {
        want.extend_from_slice(&(field.len() as u32).to_be_bytes());
        want.extend_from_slice(field);
    }
    assert_eq!(env.signed_bytes().unwrap(), want);
}

#[test]
fn signatures_from_other_domains_are_rejected() {
    let dir = TempDir::new();
    let (sk, _) = keys(&dir, "d", SIG_ALG_ML_DSA_87);
    let (_, _, seckey) = sk.decoded_keys().unwrap();
    let env = sign_envelope("retract", b"x", &signer(&sk), 1).unwrap();
    let bytes = env.signed_bytes().unwrap();
    let with_ctx = |ctx: &[u8]| {
        let sig = binaric_crypto_rt::mldsa87_sign(&seckey, &bytes, ctx).unwrap();
        let mut e = env.clone();
        e.sig_hex = binaric::bundle::encode_hex_bytes(&sig);
        e.verify()
    };
    assert!(with_ctx(MSG_SIG_CTX).is_ok());
    for ctx in [
        b"binaric-crypto-v1".as_slice(),
        b"binaric-bundle-v1",
        b"binaric-pkg-record-v1",
        b"",
    ] {
        assert!(matches!(with_ctx(ctx), Err(MsgError::BadSignature)));
    }

    // Ed25519 has no context: a signature over the untagged fields must not verify.
    let (sk, _) = keys(&dir, "e", SIG_ALG_ED25519);
    let (_, _, seckey) = sk.decoded_keys().unwrap();
    let mut env = sign_envelope("retract", b"x", &signer(&sk), 1).unwrap();
    let bytes = env.signed_bytes().unwrap();
    let sig = binaric_crypto_rt::ed25519_sign(&seckey, &bytes[MSG_SIG_CTX.len() + 1..]).unwrap();
    env.sig_hex = binaric::bundle::encode_hex_bytes(&sig);
    assert!(matches!(env.verify(), Err(MsgError::BadSignature)));
}

#[test]
fn mismatched_key_halves_cannot_sign() {
    let dir = TempDir::new();
    let (mut a, _) = keys(&dir, "a", SIG_ALG_ED25519);
    let (b, _) = keys(&dir, "b", SIG_ALG_ED25519);
    a.pubkey_hex = b.pubkey_hex.clone();
    assert!(matches!(
        sign_envelope("k", b"", &signer(&a), 0),
        Err(MsgError::Key(_))
    ));
}

#[test]
fn trust_and_role_checks() {
    let dir = TempDir::new();
    let (sk, _) = keys(&dir, "auditor", SIG_ALG_ML_DSA_87);
    let env = sign_envelope("advisory", b"{}", &signer(&sk), 1).unwrap();
    let verified = env.verify().unwrap();

    assert!(matches!(
        check_trust(&verified, &TrustRing::empty(), None),
        Err(MsgError::Untrusted(_))
    ));
    let entry = entry_for_add(
        &dir.path("auditor.bpub.json"),
        "aud",
        vec!["auditor".to_string()],
    )
    .unwrap();
    let ring = TrustRing::from_entries(vec![entry]).unwrap();
    assert_eq!(
        verify_trusted(&env, &ring, Some("auditor"))
            .unwrap()
            .1
            .label,
        "aud"
    );
    assert!(verify_trusted(&env, &ring, None).is_ok());
    assert!(matches!(
        verify_trusted(&env, &ring, Some("author")),
        Err(MsgError::MissingRole { .. })
    ));
    assert!(matches!(
        verify_trusted(&env, &ring, Some("admin")),
        Err(MsgError::UnknownRole(_))
    ));
}

// ---- sealed wrapper -------------------------------------------------------------------------

fn kem_keys(dir: &TempDir, name: &str) -> (RecipientKemPub, RecipientKemSecret) {
    let (sk, pk) = write_keypair_files_with(&dir.path(name), SIG_ALG_ML_DSA_87, true).unwrap();
    (
        RecipientKemPub::from_pubkey_file(&pk).unwrap(),
        RecipientKemSecret::from_key_file(&sk).unwrap(),
    )
}

#[test]
fn seal_open_round_trip_and_tamper_rejection() {
    let dir = TempDir::new();
    let (pk, sk) = kem_keys(&dir, "r");
    let (other_pk, other_sk) = kem_keys(&dir, "o");
    let inner = signed(&dir, SIG_ALG_ML_DSA_87).to_json().unwrap();

    let sealed = seal(inner.as_bytes(), &pk).unwrap();
    assert_eq!(sealed.recipient_kem_sha256, pk.sha256_hex());
    let parsed = Sealed::from_json(sealed.to_json().unwrap().as_bytes()).unwrap();
    let plaintext = open(&parsed, &sk).unwrap();
    assert_eq!(plaintext, inner.as_bytes());
    Envelope::from_json(&plaintext).unwrap().verify().unwrap();

    let again = seal(inner.as_bytes(), &pk).unwrap();
    assert_ne!(again.kem_ct_hex, sealed.kem_ct_hex);
    assert_ne!(again.nonce_hex, sealed.nonce_hex);

    let cannot = |s: &Sealed, k: &RecipientKemSecret| {
        let err = open(s, k).expect_err("opened");
        assert!(matches!(err, MsgError::CannotOpen));
        assert_eq!(err.to_string(), "cannot open sealed message");
    };
    cannot(&sealed, &other_sk);
    let tampered = |f: &dyn Fn(&mut Sealed)| {
        let mut bad = sealed.clone();
        f(&mut bad);
        cannot(&bad, &sk);
    };
    tampered(&|s| s.ciphertext_hex = flip(&s.ciphertext_hex));
    tampered(&|s| s.ciphertext_hex.truncate(s.ciphertext_hex.len() - 2));
    tampered(&|s| s.nonce_hex = flip(&s.nonce_hex));
    tampered(&|s| s.kem_ct_hex = flip(&s.kem_ct_hex));
    tampered(&|s| s.kem_ct_hex = again.kem_ct_hex.clone());
    tampered(&|s| s.aad = "binaric-msg-v1".to_string());
    tampered(&|s| s.format = "binaric-msg-sealed-v2".to_string());
    tampered(&|s| s.kem_alg = "ml-kem-768".to_string());
    tampered(&|s| s.recipient_kem_sha256 = other_pk.sha256_hex());

    // Re-addressing the header to another recipient does not help them.
    let mut readdressed = sealed.clone();
    readdressed.recipient_kem_sha256 = other_pk.sha256_hex();
    cannot(&readdressed, &other_sk);

    let unknown = sealed.to_json().unwrap().replacen('{', "{\"x\":1,", 1);
    assert!(matches!(
        Sealed::from_json(unknown.as_bytes()),
        Err(MsgError::CannotOpen)
    ));
}

// ---- key files ------------------------------------------------------------------------------

#[test]
fn keygen_with_disclosure_kem_round_trips_and_is_validated() {
    let dir = TempDir::new();
    let (sk, pk) = write_keypair_files_with(&dir.path("d"), SIG_ALG_ML_DSA_87, true).unwrap();
    let sk_path = dir.path("d.bkey.json");
    let pk_path = dir.path("d.bpub.json");
    let loaded_sk = load_key_file(&sk_path).unwrap();
    let loaded_pk = load_pubkey_file(&pk_path).unwrap();
    assert_eq!(loaded_pk, pk);
    assert_eq!(
        loaded_sk.disclosure_kem_seckey_hex,
        sk.disclosure_kem_seckey_hex
    );
    assert_eq!(pk.disclosure_kem_alg.as_deref(), Some("ml-kem-1024"));
    assert_eq!(
        loaded_sk.disclosure_kem_seckey().unwrap().unwrap().len(),
        3168
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&sk_path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let reject_pub = |f: &dyn Fn(&mut BundlePubKeyFile)| {
        let mut bad = pk.clone();
        f(&mut bad);
        std::fs::write(&pk_path, serde_json::to_string(&bad).unwrap()).unwrap();
        assert!(load_pubkey_file(&pk_path).is_err());
    };
    reject_pub(&|p| p.disclosure_kem_alg = Some("ml-kem-768".into()));
    reject_pub(&|p| p.disclosure_kem_sha256 = Some("00".repeat(32)));
    reject_pub(&|p| p.disclosure_kem_sha256 = None);
    reject_pub(&|p| p.disclosure_kem_pubkey_hex = Some("00".into()));

    let mut bad = sk.clone();
    bad.disclosure_kem_seckey_hex = Some("abcd".into());
    std::fs::write(&sk_path, serde_json::to_string(&bad).unwrap()).unwrap();
    assert!(load_key_file(&sk_path).is_err());
}

#[test]
fn key_files_without_disclosure_fields_are_unchanged() {
    let dir = TempDir::new();
    // The exact pre-v0.25 serialized shape.
    let old_sk = "{\n  \"format\": \"binaric-key-v1\",\n  \"alg\": \"ed25519\",\n  \"alg_id\": 1,\n  \"pubkey_hex\": \"aa\",\n  \"pubkey_sha256\": \"bb\",\n  \"seckey_hex\": \"cc\"\n}";
    let old_pk = "{\n  \"format\": \"binaric-pubkey-v1\",\n  \"alg\": \"ed25519\",\n  \"alg_id\": 1,\n  \"pubkey_hex\": \"aa\",\n  \"pubkey_sha256\": \"bb\"\n}";
    std::fs::write(dir.path("o.bkey.json"), old_sk).unwrap();
    std::fs::write(dir.path("o.bpub.json"), old_pk).unwrap();
    let sk = load_key_file(&dir.path("o.bkey.json")).unwrap();
    let pk = load_pubkey_file(&dir.path("o.bpub.json")).unwrap();
    assert_eq!(serde_json::to_string_pretty(&sk).unwrap(), old_sk);
    assert_eq!(serde_json::to_string_pretty(&pk).unwrap(), old_pk);

    keys(&dir, "n", SIG_ALG_ML_DSA_87);
    for name in ["n.bkey.json", "n.bpub.json"] {
        let text = std::fs::read_to_string(dir.path(name)).unwrap();
        assert!(!text.contains("disclosure"), "{name}");
    }

    let pk = load_pubkey_file(&dir.path("n.bpub.json")).unwrap();
    assert!(matches!(
        RecipientKemPub::from_pubkey_file(&pk),
        Err(MsgError::Key(m)) if m.contains("no disclosure KEM key")
    ));
    let sk = load_key_file(&dir.path("n.bkey.json")).unwrap();
    assert!(RecipientKemSecret::from_key_file(&sk).is_err());
}

// ---- CLI ------------------------------------------------------------------------------------

fn bin(cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_binaric"))
        .args(args)
        .current_dir(cwd)
        // `--use-trust-store` must never see the developer's real store.
        .env("BINARIC_TRUST_DIR", cwd.join("default-trust"))
        .output()
        .expect("spawn binaric")
}

fn ok(cwd: &Path, args: &[&str]) -> String {
    let out = bin(cwd, args);
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn fails(cwd: &Path, args: &[&str], want: &str) -> String {
    let out = bin(cwd, args);
    assert_eq!(out.status.code(), Some(1), "{args:?}");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains(want), "{args:?}: {err}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn cli_round_trip() {
    let dir = TempDir::new();
    let d = dir.0.as_path();
    let out = ok(d, &["bundle", "keygen", "--with-disclosure-kem", "-o", "a"]);
    assert!(out.contains("disclosure_kem_sha256"));
    ok(d, &["bundle", "keygen", "-o", "plain", "--alg", "ed25519"]);
    std::fs::write(d.join("payload"), b"hello").unwrap();

    ok(
        d,
        &[
            "msg",
            "sign",
            "payload",
            "--kind",
            "note",
            "--key",
            "a.bkey.json",
            "--seq",
            "3",
            "-o",
            "m.bmsg.json",
        ],
    );

    // No trust input, or the wrong key: exit 1, signer reported as untrusted, no payload.
    for trust in [&[][..], &["--trust", "plain.bpub.json"]] {
        let mut args = vec!["msg", "verify", "m.bmsg.json", "--payload-out", "p.out"];
        args.extend_from_slice(trust);
        let out = fails(d, &args, "UNTRUSTED");
        assert!(out.contains("signer: UNTRUSTED"), "{out}");
    }
    fails(
        d,
        &["msg", "verify", "m.bmsg.json", "--use-trust-store"],
        "UNTRUSTED",
    );
    assert!(!d.join("p.out").exists());

    let out = ok(
        d,
        &[
            "msg",
            "verify",
            "m.bmsg.json",
            "--trust",
            "a.bpub.json",
            "--role",
            "author",
            "--payload-out",
            "p.out",
            "--json",
        ],
    );
    let report: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["trusted"], true);
    assert_eq!(report["kind"], "note");
    assert_eq!(report["seq"], 3);
    assert_eq!(report["payload_size"], 5);
    assert_eq!(std::fs::read(d.join("p.out")).unwrap(), b"hello");

    fails(
        d,
        &[
            "msg",
            "verify",
            "m.bmsg.json",
            "--trust",
            "a.bpub.json",
            "--role",
            "auditor",
        ],
        "lacks the 'auditor' role",
    );
    ok(
        d,
        &[
            "trust",
            "add",
            "a.bpub.json",
            "--label",
            "a",
            "--role",
            "auditor",
            "--trust-dir",
            "ring",
        ],
    );
    ok(
        d,
        &[
            "msg",
            "verify",
            "m.bmsg.json",
            "--trust-dir",
            "ring",
            "--role",
            "auditor",
        ],
    );

    ok(
        d,
        &[
            "msg",
            "seal",
            "m.bmsg.json",
            "--to",
            "a.bpub.json",
            "-o",
            "m.bsealed.json",
        ],
    );
    ok(
        d,
        &[
            "msg",
            "open",
            "m.bsealed.json",
            "--key",
            "a.bkey.json",
            "-o",
            "opened",
        ],
    );
    assert_eq!(
        std::fs::read(d.join("opened")).unwrap(),
        std::fs::read(d.join("m.bmsg.json")).unwrap()
    );
    fails(
        d,
        &[
            "msg",
            "seal",
            "payload",
            "--to",
            "plain.bpub.json",
            "-o",
            "no",
        ],
        "no disclosure KEM key",
    );
    ok(d, &["bundle", "keygen", "--with-disclosure-kem", "-o", "b"]);
    fails(
        d,
        &[
            "msg",
            "open",
            "m.bsealed.json",
            "--key",
            "b.bkey.json",
            "-o",
            "no",
        ],
        "cannot open sealed message",
    );
    assert!(!d.join("no").exists());

    fails(d, &["msg", "bogus"], "binaric msg help");
    fails(
        d,
        &["msg", "seal", "payload", "--kind", "x"],
        "unknown option",
    );
    for args in [&["msg", "--help"][..], &["msg", "verify", "-h"]] {
        assert!(ok(d, args).contains("msg verify"));
    }
}
