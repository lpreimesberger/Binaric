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

// ---- retractions, advisories and disclosure -------------------------------------------------

const INC: &str = "(program [] ((%x i64)) -> (i64)
  (%k (const i64 1))
  (%r (prim add %x %k))
  (results %r))";
const SIBLING: &str = "(program [] ((%x i64)) -> (i64)
  (%k (const i64 2))
  (%r (prim add %x %k))
  (results %r))";
const SPIN: &str = "(program [] ((%x i64)) -> (i64)
  (%res
    (theta ((%t i64 %x))
      (%always (const bool true))
      (results %always %t)))
  (results %res))";
const BLOWUP: &str = "(program [] ((%x bytes)) -> (bytes)
  (%res
    (theta ((%b bytes %x))
      (%always (const bool true))
      (%d (prim bytes_concat %b %b))
      (results %always %d)))
  (results %res))";

/// Stores `src` under `name` and returns its core hash.
fn put(d: &Path, store: &str, name: &str, src: &str) -> String {
    std::fs::write(d.join("cell.sexpr"), src).unwrap();
    let out = ok(
        d,
        &[
            "store",
            "put",
            "cell.sexpr",
            "--name",
            name,
            "--store",
            store,
        ],
    );
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    v["hash"].as_str().unwrap().to_string()
}

fn caller(callee: &str) -> String {
    format!("(program [] ((%x i64)) -> (i64)\n  (%r (call @{callee} %x))\n  (results %r))")
}

fn keygen(d: &Path, name: &str) {
    ok(d, &["bundle", "keygen", "-o", name, "--alg", "ed25519"]);
}

fn retract(d: &Path, target: &str, severity: &str, key: &str, seq: u64, out: &str) {
    std::fs::create_dir_all(d.join(out).parent().unwrap()).unwrap();
    ok(
        d,
        &[
            "pkg",
            "retract",
            target,
            "--severity",
            severity,
            "--reason",
            "off by one",
            "--key",
            &format!("{key}.bkey.json"),
            "--seq",
            &seq.to_string(),
            "-o",
            out,
        ],
    );
}

/// `binaric.json` with one root `main`, and optional extra top-level members.
fn manifest(d: &Path, extra: &str) {
    std::fs::write(
        d.join("binaric.json"),
        format!(r#"{{"schema_version":1,"name":"app","roots":{{"main":"main"}}{extra}}}"#),
    )
    .unwrap();
}

/// `project check` with `adv/` and `author` trusted: (success, report, stderr).
fn project_check(d: &Path, extra: &[&str]) -> (bool, serde_json::Value, String) {
    let mut args = vec![
        "project",
        "check",
        "--advisories",
        "adv",
        "--trust",
        "author.bpub.json",
    ];
    args.extend_from_slice(extra);
    let out = bin(d, &args);
    let report = serde_json::from_slice(&out.stdout).unwrap_or(serde_json::Value::Null);
    (
        out.status.success(),
        report,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn findings(report: &serde_json::Value) -> Vec<serde_json::Value> {
    report["advisories"]["findings"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

/// A store holding `leaf`, its unused `sibling` and `main -> leaf`; returns (leaf, sibling).
fn app(d: &Path) -> (String, String) {
    let leaf = put(d, ".binaric", "leaf", INC);
    let sibling = put(d, ".binaric", "sibling", SIBLING);
    put(d, ".binaric", "main", &caller("leaf"));
    manifest(d, "");
    keygen(d, "author");
    std::fs::create_dir_all(d.join("adv")).unwrap();
    (leaf, sibling)
}

#[test]
fn retraction_severity_policy_waivers_and_exact_hash_targeting() {
    let dir = TempDir::new();
    let d = dir.0.as_path();
    let (leaf, sibling) = app(d);

    retract(
        d,
        &sibling,
        "critical",
        "author",
        1,
        "adv/sibling.bmsg.json",
    );
    let (passed, report, _) = project_check(d, &[]);
    assert!(passed);
    assert!(findings(&report).is_empty(), "unused cell: {report}");

    for (severity, blocks) in [("bug", false), ("security", true), ("critical", true)] {
        retract(d, &leaf, severity, "author", 2, "adv/leaf.bmsg.json");
        let (passed, report, err) = project_check(d, &[]);
        assert_eq!(passed, !blocks, "{severity}: {err}");
        let found = findings(&report);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0]["severity"], severity);
        assert_eq!(found[0]["blocking"], blocks);
        assert!(err.contains(if blocks { "BLOCKED" } else { "WARNING" }));
    }

    // The manifest's `advisories` key works without the flag.
    manifest(d, r#","advisories":"adv""#);
    fails(
        d,
        &["project", "check", "--trust", "author.bpub.json"],
        "project check failed",
    );

    manifest(
        d,
        &format!(r#","waivers":[{{"hash":"{leaf}","reason":"input is bounded"}}]"#),
    );
    let (passed, report, err) = project_check(d, &[]);
    assert!(passed, "{err}");
    assert_eq!(findings(&report)[0]["waived"], "input is bounded");

    // A waiver for another hash does not help.
    manifest(
        d,
        &format!(r#","waivers":[{{"hash":"{sibling}","reason":"x"}}]"#),
    );
    assert!(!project_check(d, &[]).0);

    for bad in [
        format!(r#"{{"hash":"{leaf}","reason":"  "}}"#),
        format!(r#"{{"hash":"{leaf}","reason":""}}"#),
        r#"{"hash":"ab","reason":"x"}"#.to_string(),
    ] {
        manifest(d, &format!(r#","waivers":[{bad}]"#));
        fails(d, &["project", "check"], "waiver");
    }
}

#[test]
fn retraction_trust_seq_and_junk_files() {
    let dir = TempDir::new();
    let d = dir.0.as_path();
    let (leaf, _) = app(d);
    keygen(d, "stranger");

    retract(d, &leaf, "critical", "stranger", 9, "adv/s.bmsg.json");
    std::fs::write(d.join("adv/junk.bmsg.json"), b"not json").unwrap();
    let (passed, report, err) = project_check(d, &[]);
    assert!(passed, "{err}");
    assert!(findings(&report).is_empty());
    assert!(err.contains("not in the trust ring"), "{err}");
    assert!(err.contains("junk.bmsg.json"), "{err}");

    // An auditor key cannot retract.
    let (passed, _, err) = project_check(d, &["--trust-auditor", "stranger.bpub.json"]);
    assert!(passed);
    assert!(err.contains("lacks the 'author' role"), "{err}");

    // The highest seq of one signer is authoritative, in both directions.
    retract(d, &leaf, "critical", "author", 1, "adv/a1.bmsg.json");
    retract(d, &leaf, "bug", "author", 2, "adv/a2.bmsg.json");
    let (passed, report, _) = project_check(d, &[]);
    assert!(passed);
    assert_eq!(findings(&report).len(), 1);
    assert_eq!(findings(&report)[0]["seq"], 2);
    retract(d, &leaf, "security", "author", 3, "adv/a0.bmsg.json");
    assert!(!project_check(d, &[]).0);

    // A named directory that does not exist is an error, not an empty set.
    fails(
        d,
        &["project", "check", "--advisories", "nowhere"],
        "advisory directory",
    );
    fails(
        d,
        &[
            "pkg",
            "retract",
            &leaf,
            "--severity",
            "bug",
            "--reason",
            "r",
            "--key",
            "author.bkey.json",
            "-o",
            "x",
        ],
        "--seq",
    );
}

#[test]
fn blast_radius_names_effects_caps_and_entry_roots() {
    let dir = TempDir::new();
    let d = dir.0.as_path();
    let (leaf, _) = app(d);
    let printer = "(program [io] ((%x i64) (%out (cap stdout))) -> (i64 (cap stdout))
  (%r (call @leaf %x))
  (%s (const str \"hi\"))
  (%o (bedrock stdout_write %out %s))
  (results %r %o))";
    put(d, ".binaric", "main", printer);
    put(d, ".binaric", "other", &caller("leaf"));
    std::fs::write(
        d.join("binaric.json"),
        r#"{"schema_version":1,"name":"app","roots":{"main":"main","other":"other"}}"#,
    )
    .unwrap();
    retract(d, &leaf, "security", "author", 1, "adv/leaf.bmsg.json");

    let (passed, report, err) = project_check(d, &[]);
    assert!(!passed);
    let found = &findings(&report)[0];
    assert_eq!(found["target_hash"], leaf.as_str());
    assert_eq!(found["reason"], "off by one");
    assert_eq!(found["target_effects"], serde_json::json!([]));
    let roots = found["entry_roots"].as_array().unwrap();
    assert_eq!(roots.len(), 2);
    let main = roots.iter().find(|r| r["name"] == "main").unwrap();
    assert_eq!(main["effects"], serde_json::json!(["io"]));
    assert_eq!(main["entry_caps"], serde_json::json!(["stdout"]));
    assert!(err.contains("caps stdout"), "{err}");
}

#[test]
fn check_command_and_vendored_copy() {
    let dir = TempDir::new();
    let d = dir.0.as_path();
    let (leaf, _) = app(d);
    retract(d, &leaf, "security", "author", 1, "adv/leaf.bmsg.json");

    // The same graph under another name, in another store, two calls deep.
    assert_eq!(put(d, "vendor", "thirdparty/helper", INC), leaf);
    put(d, "vendor", "mid", &caller("thirdparty/helper"));
    std::fs::write(d.join("top.sexpr"), caller("mid")).unwrap();
    let args = [
        "check",
        "top.sexpr",
        "--store",
        "vendor",
        "--advisories",
        "adv",
        "--trust",
        "author.bpub.json",
    ];
    fails(d, &args, "BLOCKED");

    std::fs::write(d.join("clean.sexpr"), SIBLING).unwrap();
    let mut clean = args;
    clean[1] = "clean.sexpr";
    ok(d, &clean);
}

#[test]
fn pkg_sync_enforces_and_provenance_restricts_authorship() {
    let dir = TempDir::new();
    let d = dir.0.as_path();
    keygen(d, "author");
    keygen(d, "other");
    keygen(d, "cat");
    let leaf = put(d, "prod", "inc", INC);
    ok(
        d,
        &["store", "export", "inc", "-o", "inc.bnr", "--store", "prod"],
    );
    ok(
        d,
        &["bundle", "sign", "inc.bnr", "--key", "author.bkey.json"],
    );
    ok(
        d,
        &[
            "pkg",
            "record",
            "inc.bnr",
            "--key",
            "author.bkey.json",
            "--name",
            "lib",
            "--seq",
            "1",
            "--license",
            "MIT",
            "--copyright",
            "test",
            "-o",
            "r.pkg.json",
        ],
    );
    ok(
        d,
        &[
            "pkg",
            "catalog-add",
            "catdir",
            "--record",
            "r.pkg.json",
            "--bundle",
            "inc.bnr",
            "--catalog-key",
            "cat.bkey.json",
            "--author-trust",
            "author.bpub.json",
        ],
    );
    ok(d, &["pkg", "catalog-export", "catdir", "-o", "static"]);
    let fp = load_pubkey_file(&d.join("author.bpub.json"))
        .unwrap()
        .pubkey_sha256;
    std::fs::create_dir_all(d.join("adv")).unwrap();
    std::fs::write(
        d.join("binaric.json"),
        format!(
            r#"{{"schema_version":1,"name":"app","roots":{{}},"advisories":"adv",
              "pkg-deps":[{{"package":"{fp}/lib@1","indexes":["static"],"mirrors":["static"],
              "author_trust":["author.bpub.json"],"catalog_trust":["cat.bpub.json"]}}]}}"#
        ),
    )
    .unwrap();

    // A trusted author who did not publish the cell cannot retract it.
    retract(d, &leaf, "critical", "other", 1, "adv/other.bmsg.json");
    let out = bin(d, &["pkg", "sync", "--trust", "other.bpub.json"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(err.contains("not the recorded author"), "{err}");

    // The publisher's retraction is trusted through the manifest's `author_trust`.
    retract(d, &leaf, "security", "author", 1, "adv/author.bmsg.json");
    fails(d, &["pkg", "sync"], "BLOCKED");
}

#[test]
fn ota_verify_advisory_precheck() {
    let dir = TempDir::new();
    let d = dir.0.as_path();
    let (leaf, _) = app(d);
    put(d, ".binaric", "mid", &caller("leaf"));
    std::fs::write(d.join("top.sexpr"), caller("mid")).unwrap();
    ok(
        d,
        &[
            "bytecode",
            "top.sexpr",
            "--store",
            ".binaric",
            "--emit",
            "a.birc",
        ],
    );
    ok(
        d,
        &[
            "ota",
            "sign",
            "a.birc",
            "--key",
            "author.bkey.json",
            "--target",
            "brd",
            "--seq",
            "1",
            "-o",
            "a.bota",
        ],
    );
    let base = [
        "ota",
        "verify",
        "a.bota",
        "--trust",
        "author.bpub.json",
        "--advisories",
        "adv",
    ];
    let run = |extra: &[&str]| bin(d, &[&base[..], extra].concat());

    retract(d, &leaf, "bug", "author", 1, "adv/leaf.bmsg.json");
    let out = run(&["--store", ".binaric"]);
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["verdict"], "trusted");
    assert_eq!(v["advisories"]["findings"][0]["severity"], "bug");

    retract(d, &leaf, "critical", "author", 2, "adv/leaf.bmsg.json");
    let out = run(&["--store", ".binaric"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("BLOCKED"));

    // `mid`'s callee is not in the image: without a resolver the check fails closed.
    let out = run(&[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unresolved"));

    ok(
        d,
        &[
            "store", "export", "mid", "-o", "mid.bnr", "--store", ".binaric",
        ],
    );
    let out = run(&["--bundle", "mid.bnr"]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("BLOCKED"));

    manifest(
        d,
        &format!(r#","waivers":[{{"hash":"{leaf}","reason":"not exposed"}}]"#),
    );
    assert!(run(&["--store", ".binaric", "--manifest", "binaric.json"])
        .status
        .success());
}

fn advisory_create(d: &Path, target: &str, witness: Option<&str>, key: &str, out: &str) {
    let key = format!("{key}.bkey.json");
    let mut args = vec![
        "advisory",
        "create",
        "--target",
        target,
        "--severity",
        "security",
        "--title",
        "bad cell",
        "--description",
        "details",
        "--key",
        &key,
        "--seq",
        "1",
        "-o",
        out,
    ];
    if let Some(w) = witness {
        std::fs::write(d.join("witness.json"), w).unwrap();
        args.extend(["--witness", "witness.json"]);
    }
    ok(d, &args);
}

fn witness(target: &str, args: &str, kind: &str, detail: &str) -> String {
    format!(
        r#"{{"target_hash":"{target}","args":{args},"fuel":1000,"expected":{{"kind":"{kind}","detail":"{detail}"}}}}"#
    )
}

fn advisory_verify(d: &Path, file: &str, extra: &[&str]) -> (bool, serde_json::Value, String) {
    let mut args = vec![
        "advisory",
        "verify",
        file,
        "--trust-auditor",
        "aud.bpub.json",
        "--json",
    ];
    args.extend_from_slice(extra);
    let out = bin(d, &args);
    let v = serde_json::from_slice(&out.stdout).unwrap_or(serde_json::Value::Null);
    (
        out.status.success(),
        v,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn advisory_witnesses_replay_and_reject() {
    let dir = TempDir::new();
    let d = dir.0.as_path();
    keygen(d, "aud");
    let inc = put(d, ".binaric", "inc", INC);
    let spin = put(d, ".binaric", "spin", SPIN);
    let blowup = put(d, ".binaric", "blowup", BLOWUP);

    let cases = [
        (
            &blowup,
            r#"["a"]"#,
            "trap",
            "memory limit exceeded",
            "VERIFIED",
        ),
        (&spin, r#"["0"]"#, "out_of_fuel", "", "VERIFIED"),
        (
            &inc,
            r#"["1"]"#,
            "wrong_output",
            "results=[I64(2)]",
            "VERIFIED",
        ),
        (&inc, r#"["1"]"#, "trap", "memory", "NOT_REPRODUCED"),
        // A tiny budget does not make a terminating cell run away.
        (&inc, r#"["1"]"#, "out_of_fuel", "", "NOT_REPRODUCED"),
        (
            &inc,
            r#"["1"]"#,
            "wrong_output",
            "results=[I64(3)]",
            "NOT_REPRODUCED",
        ),
        (&inc, r#"[]"#, "wrong_output", "x", "NOT_REPRODUCED"),
    ];
    for (target, args, kind, detail, want) in cases {
        let w = witness(target, args, kind, detail);
        advisory_create(d, target, Some(&w), "aud", "a.bmsg.json");
        let (passed, v, err) = advisory_verify(d, "a.bmsg.json", &["--store", ".binaric"]);
        assert_eq!(passed, want == "VERIFIED", "{kind} {args}: {v} {err}");
        assert_eq!(v["witness"]["status"], want, "{v}");
        assert_eq!(v["trusted"], true);
        assert_eq!(v["target_effects"], serde_json::json!([]));
    }

    // A witness needs the cell from somewhere: nothing, a bundle, or an embedded bundle.
    let w = witness(&inc, r#"["1"]"#, "wrong_output", "results=[I64(2)]");
    advisory_create(d, &inc, Some(&w), "aud", "a.bmsg.json");
    assert!(!advisory_verify(d, "a.bmsg.json", &[]).0);
    ok(
        d,
        &[
            "store", "export", "inc", "-o", "inc.bnr", "--store", ".binaric",
        ],
    );
    assert!(advisory_verify(d, "a.bmsg.json", &["--bundle", "inc.bnr"]).0);
    ok(
        d,
        &[
            "advisory",
            "create",
            "--target",
            &inc,
            "--severity",
            "bug",
            "--title",
            "t",
            "--description",
            "d",
            "--witness",
            "witness.json",
            "--embed-bundle",
            "inc.bnr",
            "--key",
            "aud.bkey.json",
            "--seq",
            "2",
            "-o",
            "e.bmsg.json",
        ],
    );
    let (passed, v, err) = advisory_verify(d, "e.bmsg.json", &[]);
    assert!(passed, "{v} {err}");

    fails(
        d,
        &[
            "advisory",
            "create",
            "--target",
            &spin,
            "--severity",
            "bug",
            "--title",
            "t",
            "--description",
            "d",
            "--witness",
            "witness.json",
            "--key",
            "aud.bkey.json",
            "--seq",
            "2",
            "-o",
            "no",
        ],
        "witness.target_hash",
    );
}

#[test]
fn advisories_need_an_auditor_and_carry_author_responses() {
    let dir = TempDir::new();
    let d = dir.0.as_path();
    let (leaf, _) = app(d);
    keygen(d, "aud");
    advisory_create(d, &leaf, None, "aud", "adv/a.bmsg.json");

    // An author-only key is not an auditor.
    let (passed, _, err) = project_check(d, &["--trust", "aud.bpub.json"]);
    assert!(passed, "{err}");
    assert!(err.contains("lacks the 'auditor' role"), "{err}");
    fails(
        d,
        &[
            "advisory",
            "verify",
            "adv/a.bmsg.json",
            "--trust",
            "aud.bpub.json",
        ],
        "UNTRUSTED",
    );
    assert!(advisory_verify(d, "adv/a.bmsg.json", &[]).0);

    let auditor = ["--trust-auditor", "aud.bpub.json"];
    let (passed, report, _) = project_check(d, &auditor);
    assert!(!passed);
    assert_eq!(findings(&report)[0]["source"], "advisory");

    // `trusted_auditors` grants the role to a key already in the ring, and only there.
    let fp = load_pubkey_file(&d.join("aud.bpub.json"))
        .unwrap()
        .pubkey_sha256;
    manifest(d, &format!(r#","trusted_auditors":["{fp}"]"#));
    assert!(project_check(d, &[]).0);
    assert!(!project_check(d, &["--trust", "aud.bpub.json"]).0);
    manifest(d, "");

    for (seq, status) in [("1", "acknowledged"), ("2", "disputed")] {
        ok(
            d,
            &[
                "advisory",
                "respond",
                "adv/a.bmsg.json",
                "--status",
                status,
                "--rationale",
                "looked at it",
                "--key",
                "author.bkey.json",
                "--seq",
                seq,
                "-o",
                "adv/r.bmsg.json",
            ],
        );
        ok(
            d,
            &[
                "advisory",
                "verify",
                "adv/r.bmsg.json",
                "--trust",
                "author.bpub.json",
            ],
        );
        let (passed, report, err) = project_check(d, &auditor);
        // A dispute never waives.
        assert!(!passed);
        assert_eq!(findings(&report)[0]["responses"][0]["status"], status);
        assert!(err.contains(&format!("author response: {status}")), "{err}");
    }
}

#[test]
fn embargoed_disclosure_round_trip() {
    let dir = TempDir::new();
    let d = dir.0.as_path();
    ok(
        d,
        &["bundle", "keygen", "--with-disclosure-kem", "-o", "author"],
    );
    keygen(d, "aud");
    let inc = put(d, ".binaric", "inc", INC);
    let w = witness(&inc, r#"["1"]"#, "wrong_output", "results=[I64(2)]");
    advisory_create(d, &inc, Some(&w), "aud", "a.bmsg.json");
    ok(
        d,
        &[
            "advisory",
            "seal",
            "a.bmsg.json",
            "--to",
            "author.bpub.json",
            "-o",
            "a.bsealed.json",
        ],
    );
    let sealed = std::fs::read_to_string(d.join("a.bsealed.json")).unwrap();
    assert!(!sealed.contains(&inc) && !sealed.contains("bad cell"));
    ok(
        d,
        &[
            "advisory",
            "open",
            "a.bsealed.json",
            "--key",
            "author.bkey.json",
            "-o",
            "opened.bmsg.json",
        ],
    );
    assert_eq!(
        std::fs::read(d.join("opened.bmsg.json")).unwrap(),
        std::fs::read(d.join("a.bmsg.json")).unwrap()
    );
    let (passed, v, err) = advisory_verify(d, "opened.bmsg.json", &["--store", ".binaric"]);
    assert!(passed, "{v} {err}");

    std::fs::write(d.join("junk"), b"hello").unwrap();
    fails(
        d,
        &[
            "advisory",
            "seal",
            "junk",
            "--to",
            "author.bpub.json",
            "-o",
            "no",
        ],
        "malformed",
    );
    assert!(ok(d, &["advisory", "--help"]).contains("advisory seal"));
    assert!(ok(d, &["pkg", "retract", "--help"]).contains("--severity"));
}
