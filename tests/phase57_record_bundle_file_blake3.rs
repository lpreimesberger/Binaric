//! v0.33: package records commit to the exact `.bnr` bytes. `bundle_id` covers only the ROOTS
//! section, so a changed META section or an extra signature keeps both the id and the author's
//! signature valid. Offline: real ML-DSA-87 keys, `file` mirrors and a loopback listener.

use binaric::bundle::{encode_hex_bytes, load_key_file, Bundle, SEC_META};
use binaric::pkg::{canonical_record_bytes, record_digest, verify_record, SignedPackageRecord};
use binaric_crypto_rt::{sign_domain_digest, PKG_RECORD_CTX};
use serde_json::Value;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::OnceLock;

const FIELD: &str = "bundle_file_blake3";

fn tmp(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("binaric-phase57-{name}-{pid}-{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// Runs the CLI with every default cache pointed inside `home`.
fn run(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_binaric"))
        .args(args)
        .current_dir(home)
        .env("HOME", home)
        .env("XDG_CACHE_HOME", home.join("xdg-cache"))
        .env("XDG_CONFIG_HOME", home.join("xdg-config"))
        .env("BINARIC_ADVISORY_CACHE", home.join("adv-cache"))
        .output()
        .unwrap()
}

fn run_ok(home: &Path, args: &[&str]) -> String {
    let out = run(home, args);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{args:?} failed: {err}");
    String::from_utf8(out.stdout).unwrap()
}

fn run_err(home: &Path, args: &[&str], needle: &str) {
    let out = run(home, args);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{args:?} should have failed");
    assert!(err.contains(needle), "expected '{needle}' in: {err}");
}

/// Everything here is read-only once built; each test works in its own directory.
struct Fixture {
    root: PathBuf,
    /// The author's signed bundle and the record naming it.
    bundle: PathBuf,
    record: PathBuf,
    /// What `pkg record` printed.
    printed: Value,
    /// The same record without the field, signed again, as a release before v0.33 wrote it.
    legacy: PathBuf,
    /// Valid bundles with the author's signature and the same `bundle_id`, but other bytes.
    tampered: [PathBuf; 2],
}

impl Fixture {
    fn rec(&self) -> SignedPackageRecord {
        parse(&std::fs::read_to_string(&self.record).unwrap()).unwrap()
    }

    fn author_pub(&self) -> PathBuf {
        self.root.join("author.bpub.json")
    }
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let root = tmp("fixture");
        for who in ["author", "other", "catalog", "relay"] {
            run_ok(&root, &["bundle", "keygen", "-o", s(&root.join(who))]);
        }
        let key = root.join("author.bkey.json");
        let src = root.join("dbl.sexpr");
        std::fs::write(
            &src,
            "(program [] ((%x i64)) -> (i64)\n  (%d (prim add %x %x))\n  (results %d))\n",
        )
        .unwrap();
        let store = root.join("store");
        let bundle = root.join("dbl.bnr");
        let record = root.join("dbl.pkg.json");
        run_ok(
            &root,
            &[
                "store",
                "put",
                s(&src),
                "--name",
                "dbl",
                "--store",
                s(&store),
            ],
        );
        run_ok(
            &root,
            &[
                "store",
                "export",
                "dbl",
                "-o",
                s(&bundle),
                "--store",
                s(&store),
            ],
        );
        run_ok(&root, &["bundle", "sign", s(&bundle), "--key", s(&key)]);
        #[rustfmt::skip]
        let printed = run_ok(&root, &[
            "pkg", "record", s(&bundle), "--key", s(&key), "--name", "dbl", "--seq", "1",
            "--license", "MIT", "--copyright", "Copyright (c) 2026 Test", "-o", s(&record),
        ]);

        let mut old = parse(&std::fs::read_to_string(&record).unwrap()).unwrap();
        old.bundle_file_blake3 = None;
        let (alg, _, seckey) = load_key_file(&key).unwrap().decoded_keys().unwrap();
        let digest = record_digest(&old).unwrap();
        old.signature.sig = sign_domain_digest(alg, &seckey, PKG_RECORD_CTX, &digest).unwrap();
        let legacy = root.join("legacy.pkg.json");
        std::fs::write(&legacy, serde_json::to_string_pretty(&old).unwrap()).unwrap();

        let good = std::fs::read(&bundle).unwrap();
        let meta = root.join("meta.bnr");
        std::fs::write(
            &meta,
            with_section(&good, SEC_META, b"{\"note\":\"poisoned\"}"),
        )
        .unwrap();
        let cosigned = root.join("cosigned.bnr");
        std::fs::write(&cosigned, &good).unwrap();
        let other = root.join("other.bkey.json");
        run_ok(&root, &["bundle", "sign", s(&cosigned), "--key", s(&other)]);

        Fixture {
            printed: serde_json::from_str(&printed).unwrap(),
            tampered: [meta, cosigned],
            root,
            bundle,
            record,
            legacy,
        }
    })
}

fn parse(json: &str) -> Result<SignedPackageRecord, String> {
    serde_json::from_str(json).map_err(|e| e.to_string())
}

/// Rewrites the container with section `kind` set to `payload`; every other section is copied.
fn with_section(raw: &[u8], kind: u16, payload: &[u8]) -> Vec<u8> {
    let count = u16::from_le_bytes([raw[14], raw[15]]) as usize;
    let word = |at: usize| u64::from_le_bytes(raw[at..at + 8].try_into().unwrap()) as usize;
    let mut sections: Vec<(u16, &[u8])> = (0..count)
        .map(|i| 16 + i * 18)
        .map(|row| {
            let (start, len) = (word(row + 2), word(row + 10));
            let kind = u16::from_le_bytes([raw[row], raw[row + 1]]);
            (kind, &raw[start..start + len])
        })
        .filter(|(k, _)| *k != kind)
        .collect();
    sections.push((kind, payload));
    let mut out = raw[..14].to_vec();
    out.extend((sections.len() as u16).to_le_bytes());
    let mut offset = 16 + sections.len() * 18;
    for (kind, body) in &sections {
        out.extend(kind.to_le_bytes());
        out.extend((offset as u64).to_le_bytes());
        out.extend((body.len() as u64).to_le_bytes());
        offset += body.len();
    }
    for (_, body) in &sections {
        out.extend_from_slice(body);
    }
    out
}

/// `pkg catalog-add` of `record` and `bundle` into `<dir>/catalog`.
#[rustfmt::skip]
fn catalog_add<'a>(dir: &'a str, record: &'a Path, bundle: &'a Path, keys: &'a [String; 2]) -> [&'a str; 11] {
    [
        "pkg", "catalog-add", dir, "--record", s(record), "--bundle", s(bundle),
        "--catalog-key", &keys[0], "--author-trust", &keys[1],
    ]
}

fn catalog_keys(f: &Fixture) -> [String; 2] {
    let key = f.root.join("catalog.bkey.json");
    [s(&key).to_string(), s(&f.author_pub()).to_string()]
}

#[test]
fn field_is_a_51_byte_signed_trailer() {
    let f = fixture();
    let rec = f.rec();
    let hash = *blake3::hash(&std::fs::read(&f.bundle).unwrap()).as_bytes();
    assert_eq!(rec.bundle_file_blake3, Some(hash));
    assert_eq!(f.printed[FIELD], encode_hex_bytes(&hash));
    assert!(verify_record(&rec).unwrap());

    let with = canonical_record_bytes(&rec).unwrap();
    let mut old = rec.clone();
    old.bundle_file_blake3 = None;
    let without = canonical_record_bytes(&old).unwrap();
    assert_eq!(with.len(), without.len() + 51);
    let trailer = [b"bundle_file_blake3\0".as_slice(), &hash].concat();
    assert_eq!(with, [without, trailer].concat());

    // Dropping or changing the field breaks the author's signature.
    assert!(!verify_record(&old).unwrap());
    let mut json: Value = serde_json::to_value(&rec).unwrap();
    let mut flipped = hash;
    flipped[0] ^= 1;
    json[FIELD] = encode_hex_bytes(&flipped).into();
    assert!(!verify_record(&parse(&json.to_string()).unwrap()).unwrap());
    json.as_object_mut().unwrap().remove(FIELD);
    assert!(!verify_record(&parse(&json.to_string()).unwrap()).unwrap());
}

#[test]
fn only_64_lowercase_hex_is_accepted() {
    let mut json: Value = serde_json::to_value(fixture().rec()).unwrap();
    let good = json[FIELD].as_str().unwrap().to_string();
    let bad = [
        "AB".repeat(32),
        good[..62].to_string(),
        good[..63].to_string(),
        format!("{good}00"),
        format!("0x{}", &good[2..]),
        "zz".repeat(32),
        String::new(),
    ];
    for value in bad {
        json[FIELD] = value.clone().into();
        assert!(parse(&json.to_string()).is_err(), "accepted '{value}'");
    }
    json[FIELD] = good.into();
    assert!(parse(&json.to_string()).is_ok());
}

#[test]
fn records_without_the_field_still_work() {
    let f = fixture();
    let text = std::fs::read_to_string(&f.legacy).unwrap();
    assert!(!text.contains(FIELD));
    let rec = parse(&text).unwrap();
    assert!(verify_record(&rec).unwrap());
    assert_eq!(serde_json::to_string_pretty(&rec).unwrap(), text);

    // They name no file hash, so a co-signed copy of the bundle is accepted as before.
    let dir = tmp("legacy");
    let keys = catalog_keys(f);
    for (i, bundle) in [&f.bundle, &f.tampered[1]].into_iter().enumerate() {
        let store = dir.join(format!("store{i}"));
        #[rustfmt::skip]
        run_ok(&dir, &[
            "pkg", "import-local", "--bundle", s(bundle), "--record", s(&f.legacy),
            "--trust", &keys[1], "--store", s(&store),
        ]);
        let catalog = dir.join(format!("catalog{i}"));
        run_ok(&dir, &catalog_add(s(&catalog), &f.legacy, bundle, &keys));
    }
}

#[test]
fn tampered_bundles_keep_the_id_and_author_signature() {
    let f = fixture();
    let good = Bundle::from_bytes(&std::fs::read(&f.bundle).unwrap()).unwrap();
    assert_eq!(Some(good.raw_blake3), f.rec().bundle_file_blake3);
    for path in &f.tampered {
        let bad = Bundle::from_bytes(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(bad.bundle_id, good.bundle_id);
        assert_ne!(bad.raw_blake3, good.raw_blake3);
        assert!(bad.signatures.contains(&good.signatures[0]));
        assert!(!bad.has_invalid_signature());
    }
}

#[test]
fn import_and_catalog_refuse_tampered_bundles() {
    let f = fixture();
    let dir = tmp("consume");
    let keys = catalog_keys(f);
    let (store, catalog) = (dir.join("store"), dir.join("catalog"));
    let import = |bundle| {
        #[rustfmt::skip]
        let args = [
            "pkg", "import-local", "--bundle", s(bundle), "--record", s(&f.record),
            "--trust", &keys[1], "--store", s(&store),
        ];
        args
    };
    for bad in &f.tampered {
        run_err(
            &dir,
            &import(bad),
            "bundle file BLAKE3 does not match the signed record",
        );
        run_err(
            &dir,
            &catalog_add(s(&catalog), &f.record, bad, &keys),
            "bundle file BLAKE3 does not match the new record",
        );
        assert!(!catalog.join("catalog/head.json").exists());
        assert!(std::fs::read_dir(catalog.join("bundles"))
            .unwrap()
            .next()
            .is_none());
    }
    run_ok(&dir, &import(&f.bundle));
    run_ok(&dir, &catalog_add(s(&catalog), &f.record, &f.bundle, &keys));
}

#[test]
fn get_fails_over_from_a_tampered_mirror() {
    let f = fixture();
    let keys = catalog_keys(f);
    let id = encode_hex_bytes(&f.rec().bundle_id);
    for bad in &f.tampered {
        let dir = tmp("get");
        let catalog = dir.join("catalog");
        run_ok(&dir, &catalog_add(s(&catalog), &f.record, &f.bundle, &keys));
        let mirror = |name: &str, bundle: &Path| {
            let mirror = dir.join(name);
            std::fs::create_dir_all(mirror.join("bundles")).unwrap();
            std::fs::copy(bundle, mirror.join(format!("bundles/{id}.bnr"))).unwrap();
            mirror
        };
        let (poisoned, healthy) = (mirror("poisoned", bad), mirror("healthy", &f.bundle));
        let store = dir.join("store");
        let catalog_pub = f.root.join("catalog.bpub.json");
        #[rustfmt::skip]
        let mut args = vec![
            "pkg", "get", "--id", &id, "--index", s(&catalog), "--catalog-trust",
            s(&catalog_pub), "--trust", &keys[1], "--store", s(&store), "--mirror", s(&poisoned),
        ];
        run_err(&dir, &args, "all mirrors failed to serve a valid bundle");
        args.extend(["--mirror", s(&healthy)]);
        run_ok(&dir, &args);

        let state = std::fs::read(store.join("mirrors.json")).unwrap();
        let state: Value = serde_json::from_slice(&state).unwrap();
        let (bad, good) = (
            &state["mirrors"][s(&poisoned)],
            &state["mirrors"][s(&healthy)],
        );
        assert_eq!(
            (&bad["bad_bytes"], &bad["verified"]),
            (&2.into(), &0.into())
        );
        assert!(bad["last_error"].as_str().unwrap().contains(FIELD));
        assert_eq!(
            (&good["bad_bytes"], &good["verified"]),
            (&0.into(), &1.into())
        );
    }
}

#[test]
fn canon_submit_refuses_tampered_bundles_without_a_request() {
    let f = fixture();
    let dir = tmp("submit");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let relay = format!("http://{}", listener.local_addr().unwrap());
    let trust = f.root.join("relay.bpub.json");
    for bad in &f.tampered {
        #[rustfmt::skip]
        let args = [
            "canon", "submit", "--relay", &relay, "--trust", s(&trust), "--record",
            s(&f.record), "--bundle", s(bad),
        ];
        run_err(&dir, &args, "the record commits to bundle_file_blake3");
    }
    // Nothing connected: a pending connection would be accepted here.
    let err = listener.accept().unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
}
