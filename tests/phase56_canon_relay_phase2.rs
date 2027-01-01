//! v0.32: relay takedown receipts and `canon submit`. Offline: a loopback mock relay (HTTP and
//! HTTPS) and real ML-DSA-87 keys.

use binaric::bundle::{encode_hex_bytes, load_pubkey_file, TrustedPubKey};
use binaric::canon::{
    canonical_head_bytes, canonical_takedown_bytes, verify_takedown_receipt, CanonRelayHead,
    CanonTakedownReceipt,
};
use binaric_crypto_rt::tls::{TlsConfig, TlsSession};
use binaric_crypto_rt::{mldsa87_keygen, mldsa87_sign, sha256_digest, RUNTIME_CRYPTO_CTX};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const CTX: &[u8] = b"binaric-canon-takedown-v1";
const FORGED: &str = "forged or invalid 410 takedown receipt";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn tmp(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("binaric-phase56-{name}-{nanos}-{n}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Runs the CLI with every default cache pointed inside `home`.
fn run(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_binaric"))
        .args(args)
        .env("HOME", home)
        .env("XDG_CACHE_HOME", home.join("xdg-cache"))
        .env("XDG_CONFIG_HOME", home.join("xdg-config"))
        .env("BINARIC_ADVISORY_CACHE", home.join("adv-cache"))
        .output()
        .unwrap()
}

fn run_ok(home: &Path, args: &[&str]) -> String {
    let out = run(home, args);
    assert!(
        out.status.success(),
        "command {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn sha(bytes: &[u8]) -> String {
    encode_hex_bytes(&sha256_digest(bytes))
}

// ---- signed objects shared by every test ----------------------------------------------------

struct Objects {
    root: PathBuf,
    /// Cell name -> (record digest, record JSON). The signed bundle is `<root>/<cell>.bnr`.
    records: BTreeMap<String, (String, Vec<u8>)>,
    /// `gone` is withdrawn by its author; `bad` has an auditor finding.
    retract: (String, Vec<u8>),
    advisory: (String, Vec<u8>),
    note: (String, Vec<u8>),
}

fn objects() -> &'static Objects {
    static OBJECTS: OnceLock<Objects> = OnceLock::new();
    OBJECTS.get_or_init(|| {
        let root = tmp("objects");
        for who in ["author", "auditor"] {
            run_ok(&root, &["bundle", "keygen", "-o", s(&root.join(who))]);
        }
        let author_key = root.join("author.bkey.json");
        let auditor_key = root.join("auditor.bkey.json");
        let mut records = BTreeMap::new();
        let mut hashes = BTreeMap::new();
        for (n, cell) in ["dbl", "gone", "bad"].into_iter().enumerate() {
            let src = root.join(format!("{cell}.sexpr"));
            std::fs::write(
                &src,
                format!(
                    "(program [] ((%x i64)) -> (i64)\n  (%k (const i64 {}))\n  (%d (prim mul %x %k))\n  (results %d))\n",
                    n + 2
                ),
            )
            .unwrap();
            let store = root.join("store");
            let bundle = root.join(format!("{cell}.bnr"));
            let record = root.join(format!("{cell}.pkg.json"));
            run_ok(&root, &["store", "put", s(&src), "--name", cell, "--store", s(&store)]);
            run_ok(&root, &["store", "export", cell, "-o", s(&bundle), "--store", s(&store)]);
            run_ok(&root, &["bundle", "sign", s(&bundle), "--key", s(&author_key)]);
            run_ok(
                &root,
                &[
                    "pkg", "record", s(&bundle), "--key", s(&author_key), "--name",
                    &format!("pkg-{cell}"), "--seq", "1", "--license", "MIT", "--copyright",
                    "Copyright (c) 2026 Test", "--summary", "from the relay", "-o", s(&record),
                ],
            );
            let bytes = std::fs::read(&record).unwrap();
            let rec: binaric::pkg::SignedPackageRecord = serde_json::from_slice(&bytes).unwrap();
            let digest = encode_hex_bytes(&binaric::pkg::record_digest(&rec).unwrap());
            hashes.insert(cell, encode_hex_bytes(&rec.root_hashes[cell]));
            records.insert(cell.to_string(), (digest, bytes));
        }
        let message = |name: &str, args: &[&str]| {
            let path = root.join(name);
            let mut args = args.to_vec();
            args.extend(["-o", s(&path)]);
            run_ok(&root, &args);
            with_id(std::fs::read(&path).unwrap())
        };
        let retract = message(
            "retract.bmsg.json",
            &[
                "pkg", "retract", &hashes["gone"], "--severity", "security", "--reason",
                "withdrawn", "--key", s(&author_key), "--seq", "1",
            ],
        );
        let advisory = message(
            "advisory.bmsg.json",
            &[
                "advisory", "create", "--target", &hashes["bad"], "--severity", "security",
                "--title", "unsafe cell", "--description", "finding", "--key", s(&auditor_key),
                "--seq", "1",
            ],
        );
        let key_file = serde_json::from_slice(&std::fs::read(&author_key).unwrap()).unwrap();
        let key = binaric::msg::SigningKey::from_key_file(&key_file).unwrap();
        let note = binaric::msg::sign_envelope("note", b"hello", &key, 1).unwrap();
        Objects {
            records,
            retract,
            advisory,
            note: with_id(note.to_json().unwrap().into_bytes()),
            root,
        }
    })
}

fn with_id(bytes: Vec<u8>) -> (String, Vec<u8>) {
    let env = binaric::msg::Envelope::from_json(&bytes).unwrap();
    (env.verify().unwrap().message_id_hex(), bytes)
}

// ---- takedown receipts ----------------------------------------------------------------------

fn receipt(pubkey: &[u8], kind: &str, id: &str, reason: &str) -> CanonTakedownReceipt {
    CanonTakedownReceipt {
        format: "binaric-canon-takedown/1".into(),
        relay_pubkey_alg: "ml-dsa-87".into(),
        relay_pubkey_hex: encode_hex_bytes(pubkey),
        relay_fp: sha(pubkey),
        kind: kind.into(),
        id: id.into(),
        removed_at: 1_800_000_000,
        reason: reason.into(),
        receipt_sha256: String::new(),
        signature_hex: String::new(),
    }
}

fn sign_receipt(r: &mut CanonTakedownReceipt, seckey: &[u8], ctx: &[u8]) {
    let preimage = canonical_takedown_bytes(r).unwrap();
    r.receipt_sha256 = sha(&preimage);
    r.signature_hex = encode_hex_bytes(&mldsa87_sign(seckey, &preimage, ctx).unwrap());
}

// ---- mock relay -----------------------------------------------------------------------------

#[derive(Clone)]
struct Hit {
    method: String,
    path: String,
    content_type: String,
    body: Vec<u8>,
    status: u16,
}

#[derive(Clone)]
struct Answer {
    status: u16,
    location: Option<&'static str>,
    body: Vec<u8>,
}

/// GET path -> (status, body).
type Files = BTreeMap<String, (u16, Vec<u8>)>;

#[derive(Clone, Default)]
struct Served {
    files: Arc<Mutex<Files>>,
    posts: Arc<Mutex<BTreeMap<String, Answer>>>,
    log: Arc<Mutex<Vec<Hit>>>,
}

fn handle<S: Read + Write>(stream: &mut S, served: &Served) {
    let mut reader = BufReader::new(&mut *stream);
    let (mut method, mut path) = (String::new(), String::new());
    let (mut inm, mut content_type, mut length) = (None, String::new(), 0);
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
            break;
        }
        if method.is_empty() {
            let mut words = line.split_whitespace().map(str::to_string);
            method = words.next().unwrap_or_default();
            path = words.next().unwrap_or_default();
        } else if let Some((name, value)) = line.split_once(':') {
            let value = value.trim().to_string();
            match name.to_ascii_lowercase().as_str() {
                "if-none-match" => inm = Some(value),
                "content-type" => content_type = value,
                "content-length" => length = value.parse().unwrap(),
                _ => {}
            }
        }
    }
    if method.is_empty() {
        return;
    }
    let mut body = vec![0; length];
    if reader.read_exact(&mut body).is_err() {
        return;
    }
    let mut extra = String::new();
    let (status, reply) = if method == "POST" {
        match served.posts.lock().unwrap().get(&path).cloned() {
            Some(answer) => {
                if let Some(to) = answer.location {
                    extra = format!("Location: {to}\r\n");
                }
                (answer.status, answer.body)
            }
            None => (404, Vec::new()),
        }
    } else {
        match served.files.lock().unwrap().get(&path).cloned() {
            None => (404, Vec::new()),
            Some((200, file)) if path == "/v1/log/head" => {
                let head: Value = serde_json::from_slice(&file).unwrap();
                let etag = format!("\"{}\"", head["head_sha256"].as_str().unwrap());
                extra = format!("ETag: {etag}\r\n");
                if inm.as_deref() == Some(etag.as_str()) {
                    (304, Vec::new())
                } else {
                    (200, file)
                }
            }
            Some(found) => found,
        }
    };
    served.log.lock().unwrap().push(Hit {
        method,
        path,
        content_type,
        body,
        status,
    });
    let head = format!(
        "HTTP/1.1 {status} X\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
        reply.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&reply);
}

fn listen(mut on_stream: impl FnMut(TcpStream) + Send + 'static) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            on_stream(stream);
        }
    });
    port
}

struct Tls {
    session: TlsSession,
    socket: TcpStream,
}

impl Read for Tls {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let data = self
            .session
            .read(&mut self.socket, buf.len())
            .map_err(|e| std::io::Error::other(format!("tls errno {e}")))?;
        buf[..data.len()].copy_from_slice(&data);
        Ok(data.len())
    }
}

impl Write for Tls {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.session
            .write(&mut self.socket, buf)
            .map_err(|e| std::io::Error::other(format!("tls errno {e}")))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// An HTTPS mock for `127.0.0.1`; returns its port and the CA that signed its certificate.
fn serve_tls(served: Served) -> (u16, String) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "test ca");
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    let mut config = TlsConfig::new();
    config
        .set_identity_pem(leaf.pem().as_bytes(), leaf_key.serialize_pem().as_bytes())
        .unwrap();
    let config = config.server_config().unwrap();
    let port = listen(move |mut socket| {
        let mut session = TlsSession::server(&config).unwrap();
        if session.handshake(&mut socket).is_err() {
            return;
        }
        let mut tls = Tls { session, socket };
        handle(&mut tls, &served);
        tls.session.close(&mut tls.socket);
    });
    (port, ca.pem())
}

struct Relay {
    dir: PathBuf,
    url: String,
    served: Served,
    pubkey: Vec<u8>,
    seckey: Vec<u8>,
    entries: Vec<(&'static str, String)>,
    seq: u64,
    prev_head: Option<String>,
}

impl Relay {
    fn new(name: &str) -> Self {
        let (pubkey, seckey) = mldsa87_keygen().unwrap();
        let served = Served::default();
        let handler = served.clone();
        let port = listen(move |mut stream| handle(&mut stream, &handler));
        let relay = Self {
            dir: tmp(name),
            url: format!("http://127.0.0.1:{port}"),
            served,
            pubkey,
            seckey: seckey.to_vec(),
            entries: Vec::new(),
            seq: 0,
            prev_head: None,
        };
        let key = json!({
            "format": "binaric-pubkey-v1", "alg": "ml-dsa-87", "alg_id": 2,
            "pubkey_hex": encode_hex_bytes(&relay.pubkey), "pubkey_sha256": sha(&relay.pubkey),
        });
        std::fs::write(relay.key(), key.to_string()).unwrap();
        std::fs::write(relay.dir.join("ghsa.json"), "[]").unwrap();
        let cells = relay.dir.join("directory").join("v1");
        std::fs::create_dir_all(&cells).unwrap();
        let empty = json!({ "format": "binaric-directory-cells/1", "cells": [] });
        std::fs::write(cells.join("cells.json"), empty.to_string()).unwrap();
        relay
    }

    fn key(&self) -> PathBuf {
        self.dir.join("relay.bpub.json")
    }

    fn cache(&self) -> PathBuf {
        self.dir.join("cache")
    }

    fn set(&self, path: &str, status: u16, body: impl Into<Vec<u8>>) {
        let mut files = self.served.files.lock().unwrap();
        files.insert(path.to_string(), (status, body.into()));
    }

    fn put(&self, path: &str, body: impl Into<Vec<u8>>) {
        self.set(path, 200, body);
    }

    fn remove(&self, path: &str) {
        self.served.files.lock().unwrap().remove(path);
    }

    fn receipt(&self, kind: &str, id: &str, reason: &str) -> CanonTakedownReceipt {
        let mut r = receipt(&self.pubkey, kind, id, reason);
        sign_receipt(&mut r, &self.seckey, CTX);
        r
    }

    /// Answers `410` for the object with a valid receipt, and returns the served bytes.
    fn take_down(&self, kind: &str, id: &str, reason: &str) -> Vec<u8> {
        let body = serde_json::to_vec_pretty(&self.receipt(kind, id, reason)).unwrap();
        self.set(&format!("/v1/{kind}/{id}"), 410, body.clone());
        body
    }

    fn add_record(&mut self, cell: &str) {
        let (id, bytes) = &objects().records[cell];
        self.put(&format!("/v1/record/{id}"), bytes.clone());
        self.entries.push(("record", id.clone()));
    }

    fn add_msg(&mut self, (id, bytes): &(String, Vec<u8>)) {
        self.put(&format!("/v1/msg/{id}"), bytes.clone());
        self.entries.push(("msg", id.clone()));
    }

    /// Serves the log (one chunk is enough here) under a freshly signed head.
    fn publish(&mut self) {
        assert!((1..=100).contains(&self.entries.len()));
        let header = json!({
            "format": "binaric-canon-chunk-header/1",
            "chunk_index": 0, "prev_chunk_sha256": null,
        });
        let mut chunk = format!("{header}\n");
        for (n, (kind, id)) in self.entries.iter().enumerate() {
            let entry = json!({
                "format": "binaric-canon-log-entry/1", "log_seq": n,
                "kind": kind, "id": id, "ingested_at": 1_700_000_000 + n,
            });
            chunk.push_str(&format!("{entry}\n"));
        }
        self.put("/v1/log/000000.jsonl", chunk.as_bytes());
        self.seq += 1;
        let mut head = CanonRelayHead {
            format: "binaric-canon-head/1".into(),
            relay_pubkey_alg: "ml-dsa-87".into(),
            relay_pubkey_hex: encode_hex_bytes(&self.pubkey),
            relay_fp: sha(&self.pubkey),
            seq: self.seq,
            timestamp_unix: now(),
            chunk_size: 100,
            total_entries: self.entries.len() as u64,
            head_chunk_index: 0,
            head_chunk_sha256: Some(sha(chunk.as_bytes())),
            prev_head_sha256: self.prev_head.clone(),
            head_sha256: String::new(),
            signature_hex: String::new(),
        };
        let preimage = canonical_head_bytes(&head).unwrap();
        head.head_sha256 = sha(&preimage);
        let sig = mldsa87_sign(&self.seckey, &preimage, RUNTIME_CRYPTO_CTX).unwrap();
        head.signature_hex = encode_hex_bytes(&sig);
        self.prev_head = Some(head.head_sha256.clone());
        self.put("/v1/log/head", serde_json::to_vec(&head).unwrap());
    }

    fn sync_with(&self, extra: &[&str]) -> Value {
        let directory = format!("file://{}", self.dir.join("directory").display());
        let ghsa = format!("file://{}", self.dir.join("ghsa.json").display());
        let (cache, key) = (self.cache(), self.key());
        let mut args = vec![
            "canon",
            "sync",
            "--cache",
            s(&cache),
            "--directory",
            &directory,
            "--advisory-source",
            &ghsa,
            "--relay",
            &self.url,
            "--trust",
            s(&key),
            "--json",
        ];
        args.extend(extra);
        serde_json::from_str(&run_ok(&self.dir, &args)).unwrap()
    }

    fn sync(&self) -> Value {
        self.sync_with(&[])
    }

    /// Requests since the last call.
    fn hits(&self) -> Vec<Hit> {
        std::mem::take(&mut *self.served.log.lock().unwrap())
    }

    /// Paths and statuses of the requests since the last call.
    fn requests(&self) -> Vec<(String, u16)> {
        self.hits()
            .into_iter()
            .map(|h| (h.path, h.status))
            .collect()
    }

    fn search(&self, extra: &[&str]) -> Value {
        let cache = self.cache();
        let mut args = vec!["canon", "search", "--cache", s(&cache), "--json"];
        args.extend(extra);
        serde_json::from_str(&run_ok(&self.dir, &args)).unwrap()
    }

    /// Cell name -> advisory status, hidden cells included.
    fn statuses(&self) -> BTreeMap<String, String> {
        let found = self.search(&["--include-advised"]);
        let text = |v: &Value| v.as_str().unwrap().to_string();
        let matches = found["matches"].as_array().unwrap();
        matches
            .iter()
            .map(|m| (text(&m["cell"]), text(&m["advisory_status"])))
            .collect()
    }

    fn state_path(&self) -> PathBuf {
        self.cache().join("state.json")
    }

    fn relay_state(&self) -> Value {
        let text = std::fs::read(self.state_path()).unwrap();
        let state: Value = serde_json::from_slice(&text).unwrap();
        state["relays"][sha(&self.pubkey)].clone()
    }

    fn receipt_file(&self, kind: &str, id: &str) -> PathBuf {
        let name = format!("relay-{}-takedown-{kind}-{id}.json", sha(&self.pubkey));
        self.cache().join("raw").join(name)
    }

    fn answer(&self, kind: &str, status: u16, body: impl Into<Vec<u8>>) {
        let answer = Answer {
            status,
            location: None,
            body: body.into(),
        };
        let mut posts = self.served.posts.lock().unwrap();
        posts.insert(format!("/v1/submit/{kind}"), answer);
    }

    /// Scripts the success answer: 201 `accepted` or 200 `duplicate`.
    fn accept(&self, kind: &str, id: &str, status: u16) {
        let mut body = json!({
            "status": "duplicate", "kind": kind, "id": id,
            "head_seq": 1, "head_sha256": "ab".repeat(32),
        });
        if status == 201 {
            body["status"] = json!("accepted");
            body["log_seq"] = json!(0);
        }
        self.answer(kind, status, body.to_string());
    }

    fn submit(&self, extra: &[&str]) -> Output {
        let key = self.key();
        let mut args = vec!["canon", "submit", "--relay", &self.url, "--trust", s(&key)];
        args.extend(extra);
        run(&self.dir, &args)
    }

    /// `--json` submit: whether it exited zero, the report, and stderr.
    fn submit_json(&self, extra: &[&str]) -> (bool, Value, String) {
        let mut args = extra.to_vec();
        args.push("--json");
        let out = self.submit(&args);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        let report = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {err}"));
        (out.status.success(), report, err)
    }
}

fn warned(report: &Value, needle: &str) -> bool {
    let warnings = report["warnings"].as_array().unwrap();
    warnings
        .iter()
        .any(|w| w.as_str().unwrap().contains(needle))
}

// ---- wire format ----------------------------------------------------------------------------

#[test]
fn takedown_preimage_and_field_rules() {
    let (pubkey, seckey) = mldsa87_keygen().unwrap();
    let id = "ab".repeat(32);
    let reason = "retir\u{e9} \u{2014} l\u{e9}gal";
    let mut good = receipt(&pubkey, "msg", &id, reason);
    good.removed_at = 0x0102_0304_0506_0708;

    let mut want = b"binaric-canon-takedown-v1\0".to_vec();
    assert_eq!(want.len(), 26);
    want.extend(sha256_digest(&pubkey));
    want.push(2);
    want.extend([0xab; 32]);
    want.extend([8, 7, 6, 5, 4, 3, 2, 1]);
    assert_eq!((reason.len(), reason.chars().count()), (18, 14));
    want.extend([18, 0, 0, 0]);
    want.extend(reason.as_bytes());
    assert_eq!(canonical_takedown_bytes(&good).unwrap(), want);
    for (kind, byte) in [("record", 1), ("bundle", 3)] {
        let other = receipt(&pubkey, kind, &id, reason);
        assert_eq!(canonical_takedown_bytes(&other).unwrap()[58], byte);
    }

    let trusted = TrustedPubKey {
        alg: 2,
        pubkey: pubkey.clone(),
    };
    let verify = |r: &CanonTakedownReceipt| verify_takedown_receipt(r, &trusted, "msg", &id);
    sign_receipt(&mut good, &seckey, CTX);
    verify(&good).unwrap();
    let mut wrong_ctx = good.clone();
    sign_receipt(&mut wrong_ctx, &seckey, RUNTIME_CRYPTO_CTX);
    assert_eq!(wrong_ctx.receipt_sha256, good.receipt_sha256);
    assert!(verify(&wrong_ctx).is_err(), "runtime context");

    let mut longest = good.clone();
    longest.reason = "x".repeat(512);
    sign_receipt(&mut longest, &seckey, CTX);
    verify(&longest).unwrap();

    // Edits made before signing are re-hashed and re-signed, so only the field rule can refuse.
    type Edit = fn(&mut CanonTakedownReceipt);
    let signed_over: [(&str, Edit); 10] = [
        ("format", |r| r.format = "binaric-canon-takedown/2".into()),
        ("alg", |r| r.relay_pubkey_alg = "ed25519".into()),
        ("uppercase key", |r| {
            r.relay_pubkey_hex = r.relay_pubkey_hex.to_uppercase()
        }),
        ("empty reason", |r| r.reason.clear()),
        ("513 bytes", |r| r.reason = "x".repeat(513)),
        ("newline", |r| r.reason = "a\nb".into()),
        ("delete", |r| r.reason = "a\u{7f}b".into()),
        ("kind", |r| r.kind = "record".into()),
        ("id", |r| r.id = "cd".repeat(32)),
        ("relay_fp", |r| r.relay_fp = "cd".repeat(32)),
    ];
    for (name, edit) in signed_over {
        let mut bad = good.clone();
        edit(&mut bad);
        sign_receipt(&mut bad, &seckey, CTX);
        assert!(verify(&bad).is_err(), "{name}");
    }
    let after_signing: [(&str, Edit); 2] = [
        ("uppercase signature", |r| {
            r.signature_hex = r.signature_hex.to_uppercase()
        }),
        ("receipt_sha256", |r| r.receipt_sha256 = "cd".repeat(32)),
    ];
    for (name, edit) in after_signing {
        let mut bad = good.clone();
        edit(&mut bad);
        assert!(verify(&bad).is_err(), "{name}");
    }

    let mut doc = serde_json::to_value(&good).unwrap();
    serde_json::from_value::<CanonTakedownReceipt>(doc.clone()).unwrap();
    doc["note"] = json!("extra");
    assert!(serde_json::from_value::<CanonTakedownReceipt>(doc).is_err());
}

// ---- syncing takedowns ----------------------------------------------------------------------

#[test]
fn valid_takedowns_are_recorded_and_not_asked_for_again() {
    let obj = objects();
    // `late`: the objects are first merely missing, so the takedown is found behind a 304.
    for late in [false, true] {
        let mut relay = Relay::new("takedown");
        relay.add_record("dbl");
        relay.add_record("gone");
        relay.add_msg(&obj.advisory);
        relay.publish();
        let items = [
            // The C1 control is allowed in a receipt but must not reach the terminal.
            ("record", &obj.records["gone"].0, "legal \u{9b}31m order"),
            ("msg", &obj.advisory.0, "spam"),
        ];
        if late {
            for (kind, id, _) in items {
                relay.remove(&format!("/v1/{kind}/{id}"));
            }
            let report = relay.sync();
            assert!(warned(&report, "does not serve"), "{report}");
            assert_eq!(relay.relay_state()["takedowns"], json!({}));
            relay.requests();
        }
        let served = items.map(|(kind, id, reason)| relay.take_down(kind, id, reason));
        let report = relay.sync();
        let requests = relay.requests();
        let head_status = if late { 304 } else { 200 };
        assert_eq!(requests[0], ("/v1/log/head".to_string(), head_status));
        assert!(
            warned(
                &report,
                &format!("took down record {}: legal ?31m order", items[0].1)
            ),
            "{report}"
        );
        assert!(
            warned(&report, &format!("took down msg {}: spam", items[1].1)),
            "{report}"
        );
        assert!(!report.to_string().contains('\u{9b}'), "{report}");

        let state = relay.relay_state();
        for ((kind, id, reason), bytes) in items.iter().zip(&served) {
            let parsed: CanonTakedownReceipt = serde_json::from_slice(bytes).unwrap();
            assert_eq!(
                state["takedowns"][format!("{kind}:{id}")],
                json!({
                    "removed_at": parsed.removed_at, "reason": reason,
                    "receipt_sha256": parsed.receipt_sha256,
                })
            );
            assert_eq!(&std::fs::read(relay.receipt_file(kind, id)).unwrap(), bytes);
        }

        let report = relay.sync();
        assert_eq!(report["warnings"], json!([]), "{report}");
        assert_eq!(relay.requests(), [("/v1/log/head".to_string(), 304)]);
        assert_eq!(relay.sync_with(&["--force"])["warnings"], json!([]));
        assert!(relay
            .requests()
            .iter()
            .all(|(p, _)| !p.contains("/msg/") && !p.contains(items[0].1.as_str())));
    }
}

#[test]
fn takedowns_cannot_recall_retractions_or_advisories() {
    let obj = objects();
    let mut relay = Relay::new("suppress");
    for cell in ["dbl", "gone", "bad"] {
        relay.add_record(cell);
    }
    relay.add_msg(&obj.retract);
    relay.add_msg(&obj.advisory);
    relay.publish();
    assert_eq!(relay.sync()["warnings"], json!([]));
    let hidden = json!({ "retracted": 1, "security": 1 });
    assert_eq!(relay.search(&[])["hidden_by_status"], hidden);
    let before = relay.statuses();
    assert_eq!(
        (before["gone"].as_str(), before["bad"].as_str()),
        ("retracted", "security")
    );

    for (id, _) in [&obj.retract, &obj.advisory] {
        relay.take_down("msg", id, "withdraw the withdrawal");
    }
    relay.add_msg(&obj.note);
    relay.publish();
    for extra in [&[][..], &["--force"]] {
        relay.sync_with(extra);
        let messages = relay.cache().join("advisories").join("messages");
        for (id, bytes) in [&obj.retract, &obj.advisory] {
            let kept = messages.join(format!("{id}.bmsg.json"));
            let kept = std::fs::read(kept).unwrap();
            assert_eq!(with_id(kept).0, with_id(bytes.clone()).0);
        }
        assert_eq!(relay.search(&[])["hidden_by_status"], hidden);
        assert_eq!(relay.statuses(), before);
    }
}

#[test]
fn forged_takedowns_are_refused_and_retried() {
    let obj = objects();
    let mut relay = Relay::new("forged");
    relay.add_record("dbl");
    relay.add_record("gone");
    relay.add_msg(&obj.retract);
    relay.publish();
    let items = [
        ("record", &obj.records["gone"].0, &obj.records["gone"].1),
        ("msg", &obj.retract.0, &obj.retract.1),
    ];
    let (other_pubkey, other_seckey) = mldsa87_keygen().unwrap();
    let bytes = |r: &CanonTakedownReceipt| serde_json::to_vec(r).unwrap();
    let forge = |case: &str, kind: &str, id: &str| -> Vec<u8> {
        let mut r = relay.receipt(kind, id, "legal");
        match case {
            "other key" => {
                r = receipt(&other_pubkey, kind, id, "legal");
                sign_receipt(&mut r, &other_seckey, CTX);
            }
            "tampered reason" => r.reason = "illegal".into(),
            "wrong kind" => r = relay.receipt("bundle", id, "legal"),
            "wrong id" => r = relay.receipt(kind, &"cd".repeat(32), "legal"),
            "wrong context" => sign_receipt(&mut r, &relay.seckey, RUNTIME_CRYPTO_CTX),
            "malformed" => return b"{not json".to_vec(),
            "empty" => return Vec::new(),
            other => unreachable!("{other}"),
        }
        bytes(&r)
    };
    for case in [
        "other key",
        "tampered reason",
        "wrong kind",
        "wrong id",
        "wrong context",
        "malformed",
        "empty",
    ] {
        for (kind, id, _) in items {
            relay.set(&format!("/v1/{kind}/{id}"), 410, forge(case, kind, id));
        }
        let report = relay.sync();
        let requests = relay.requests();
        for (kind, id, _) in items {
            let needle = format!("{FORGED} for {kind} {id}");
            assert!(warned(&report, &needle), "{case}: {report}");
            let asked = (format!("/v1/{kind}/{id}"), 410);
            assert!(requests.contains(&asked), "{case}: {requests:?}");
            assert!(!relay.receipt_file(kind, id).exists(), "{case}");
        }
        assert_eq!(relay.relay_state()["takedowns"], json!({}), "{case}");
    }
    for (kind, id, body) in items {
        relay.put(&format!("/v1/{kind}/{id}"), body.clone());
    }
    assert_eq!(relay.sync()["warnings"], json!([]));
    assert_eq!(relay.statuses()["gone"], "retracted");
}

#[test]
fn takedown_survives_a_failed_sync_and_old_state_loads() {
    let obj = objects();
    let mut relay = Relay::new("partial");
    relay.add_record("dbl");
    relay.publish();
    assert_eq!(relay.sync()["warnings"], json!([]));

    // A state file written before takedowns existed.
    let mut state: Value =
        serde_json::from_slice(&std::fs::read(relay.state_path()).unwrap()).unwrap();
    let entry = state["relays"][sha(&relay.pubkey)].as_object_mut().unwrap();
    assert!(entry.remove("takedowns").is_some());
    std::fs::write(relay.state_path(), state.to_string()).unwrap();
    relay.requests();
    assert_eq!(relay.sync()["warnings"], json!([]));
    // A 304 shows the saved head was loaded, not discarded.
    assert_eq!(relay.requests(), [("/v1/log/head".to_string(), 304)]);
    let good = relay.relay_state();

    relay.add_msg(&obj.advisory);
    relay.add_record("gone");
    relay.publish();
    relay.take_down("msg", &obj.advisory.0, "spam");
    let record = format!("/v1/record/{}", obj.records["gone"].0);
    relay.put(&record, obj.records["bad"].1.clone());
    let report = relay.sync();
    assert!(
        warned(&report, "contents do not match the digest"),
        "{report}"
    );
    let after = relay.relay_state();
    assert_eq!(after["last_seq"], good["last_seq"]);
    assert_eq!(after["last_head_sha256"], good["last_head_sha256"]);
    let key = format!("msg:{}", obj.advisory.0);
    assert_eq!(after["takedowns"][&key]["reason"], "spam", "{after}");
    assert!(relay.receipt_file("msg", &obj.advisory.0).is_file());

    relay.requests();
    relay.sync();
    assert!(relay.requests().iter().all(|(p, _)| !p.contains("/msg/")));
}

// ---- submitting -----------------------------------------------------------------------------

#[test]
fn submit_posts_verified_objects() {
    let obj = objects();
    let relay = Relay::new("submit");
    let record = obj.root.join("dbl.pkg.json");
    let bundle = obj.root.join("dbl.bnr");
    let note = obj.root.join("note.bmsg.json");
    std::fs::write(&note, &obj.note.1).unwrap();
    let record_id = &obj.records["dbl"].0;
    let rec: binaric::pkg::SignedPackageRecord =
        serde_json::from_slice(&obj.records["dbl"].1).unwrap();
    let bundle_id = encode_hex_bytes(&rec.bundle_id);
    let bundle_bytes = std::fs::read(&bundle).unwrap();
    assert_ne!(
        blake3::hash(&bundle_bytes).to_hex().as_str(),
        bundle_id,
        "a bundle id is not the hash of the file"
    );

    relay.accept("record", record_id, 201);
    relay.accept("bundle", &bundle_id, 201);
    let both = ["--record", s(&record), "--bundle", s(&bundle)];
    let (ok, report, err) = relay.submit_json(&both);
    assert!(ok, "{err}");
    assert_eq!(report["ok"], true);
    let results = report["results"].as_array().unwrap();
    assert_eq!(results.len(), 2, "{report}");
    for (result, (kind, id)) in results
        .iter()
        .zip([("record", record_id), ("bundle", &bundle_id)])
    {
        assert_eq!(result["kind"], kind);
        assert_eq!(result["id"], *id);
        assert_eq!(result["status"], "accepted");
        assert_eq!(result["http_status"], 201);
    }
    let hits = relay.hits();
    let sent: Vec<(&str, &str, &str)> = hits
        .iter()
        .map(|h| (h.method.as_str(), h.path.as_str(), h.content_type.as_str()))
        .collect();
    assert_eq!(
        sent,
        [
            ("POST", "/v1/submit/record", "application/json"),
            ("POST", "/v1/submit/bundle", "application/octet-stream"),
        ]
    );
    let posted: binaric::pkg::SignedPackageRecord = serde_json::from_slice(&hits[0].body).unwrap();
    assert_eq!(
        serde_json::to_value(posted).unwrap(),
        serde_json::to_value(&rec).unwrap()
    );
    assert_eq!(hits[1].body, bundle_bytes);

    let out = relay.submit(&both);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success());
    for line in [
        format!("accepted record {record_id}"),
        format!("accepted bundle {bundle_id}"),
    ] {
        assert!(text.contains(&line), "{text}");
    }
    relay.requests();

    // A bundle alone, already known to the relay.
    relay.accept("bundle", &bundle_id, 200);
    let (ok, report, err) = relay.submit_json(&["--bundle", s(&bundle)]);
    assert!(ok, "{err}");
    assert_eq!(report["results"][0]["status"], "duplicate");
    assert_eq!(report["results"][0]["http_status"], 200);
    assert_eq!(relay.requests(), [("/v1/submit/bundle".to_string(), 200)]);

    relay.accept("msg", &obj.note.0, 201);
    let (ok, report, err) = relay.submit_json(&["--msg", s(&note)]);
    assert!(ok, "{err}");
    assert_eq!(report["results"][0]["id"], obj.note.0);
    assert_eq!(report["results"][0]["status"], "accepted");
    let hits = relay.hits();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].path, "/v1/submit/msg");
    assert_eq!(hits[0].content_type, "application/json");
    assert_eq!(with_id(hits[0].body.clone()).0, obj.note.0);
}

/// The longest string under `v`: a document's signature.
fn longest(v: &mut Value) -> Option<&mut String> {
    match v {
        Value::String(s) => Some(s),
        Value::Object(map) => map.values_mut().filter_map(longest).max_by_key(|s| s.len()),
        _ => None,
    }
}

fn flip_first(hex: &mut String) {
    let flipped = if hex.starts_with('0') { "1" } else { "0" };
    hex.replace_range(0..1, flipped);
}

#[test]
fn submit_refuses_bad_input_without_any_request() {
    let obj = objects();
    let relay = Relay::new("local");
    let write = |name: &str, bytes: &[u8]| {
        let path = relay.dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    };

    let recipient = relay.dir.join("recipient");
    run_ok(
        &relay.dir,
        &[
            "bundle",
            "keygen",
            "--with-disclosure-kem",
            "-o",
            s(&recipient),
        ],
    );
    let recipient = load_pubkey_file(&relay.dir.join("recipient.bpub.json")).unwrap();
    let recipient = binaric::msg::RecipientKemPub::from_pubkey_file(&recipient).unwrap();
    let sealed = binaric::msg::seal(b"secret", &recipient).unwrap();
    let sealed = write("sealed.json", sealed.to_json().unwrap().as_bytes());

    let mut msg: Value = serde_json::from_slice(&obj.note.1).unwrap();
    flip_first(longest(&mut msg).unwrap());
    let bad_msg = write("bad.bmsg.json", msg.to_string().as_bytes());
    let mut rec: Value = serde_json::from_slice(&obj.records["dbl"].1).unwrap();
    flip_first(longest(&mut rec["signature"]).unwrap());
    let bad_record = write("bad.pkg.json", rec.to_string().as_bytes());
    let note = write("note.bmsg.json", &obj.note.1);
    let junk = write("junk.bnr", b"not a bundle");
    let record = obj.root.join("dbl.pkg.json");
    let other_bundle = obj.root.join("gone.bnr");

    let cases: [(&[&str], &str); 6] = [
        (
            &["--msg", s(&sealed)],
            "binaric-msg-sealed-v1 is not allowed",
        ),
        (&["--msg", s(&bad_msg)], "signature verification failed"),
        (&["--record", s(&bad_record)], "invalid author signature"),
        (
            &["--record", s(&record), "--bundle", s(&other_bundle)],
            "the record names bundle",
        ),
        (&["--bundle", s(&junk)], "--bundle"),
        (
            &["--msg", s(&note), "--record", s(&record)],
            "canon submit takes",
        ),
    ];
    let refused = |out: Output, needle: &str| {
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{needle}");
        assert!(err.contains(needle), "expected '{needle}' in {err}");
    };
    for (args, needle) in cases {
        refused(relay.submit(args), needle);
    }
    let missing_trust = ["canon", "submit", "--relay", &relay.url, "--msg", s(&note)];
    refused(run(&relay.dir, &missing_trust), "requires --trust");
    let key = relay.key();
    let insecure = [
        "canon",
        "submit",
        "--relay",
        "http://relay.invalid",
        "--trust",
        s(&key),
        "--msg",
        s(&note),
    ];
    refused(run(&relay.dir, &insecure), "plaintext http://");
    assert!(relay.requests().is_empty());
}

#[test]
fn submit_reports_relay_refusals() {
    let obj = objects();
    let relay = Relay::new("errors");
    let record = obj.root.join("dbl.pkg.json");
    let bundle = obj.root.join("dbl.bnr");
    let args = ["--record", s(&record), "--bundle", s(&bundle)];
    let id = &obj.records["dbl"].0;

    // Runs both output modes. Each must fail after the one record POST.
    let refused = |needle: &str, status: &str, http: u16| {
        let only_record = [("/v1/submit/record".to_string(), http)];
        let out = relay.submit(&args);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!out.status.success(), "{needle}");
        assert!(err.contains(needle), "expected '{needle}' in {err}");
        assert!(!err.contains('\u{1b}'), "{err:?}");
        assert_eq!(relay.requests(), only_record, "{needle}");

        let (ok, report, err) = relay.submit_json(&args);
        assert!(!ok, "{report}");
        assert!(!err.contains('\u{1b}'), "{err:?}");
        assert_eq!(report["ok"], false);
        let results = report["results"].as_array().unwrap();
        assert_eq!(results.len(), 1, "{report}");
        assert_eq!(results[0]["status"], status, "{report}");
        assert_eq!(results[0]["http_status"], http, "{report}");
        let error = results[0]["error"].as_str().unwrap();
        assert!(error.contains(needle), "{report}");
        assert!(!error.contains('\u{1b}'), "{error:?}");
        assert_eq!(relay.requests(), only_record, "{needle}");
    };

    for status in [400, 403, 411, 413, 429, 500] {
        let text = format!("nope {status} \u{1b}[31m");
        relay.answer("record", status, json!({ "error": text }).to_string());
        refused(&format!("nope {status} ?[31m"), "failed", status);
    }

    let redirect = Answer {
        status: 307,
        location: Some("/v1/submit/elsewhere"),
        body: Vec::new(),
    };
    let mut posts = relay.served.posts.lock().unwrap();
    posts.insert("/v1/submit/record".to_string(), redirect);
    drop(posts);
    refused("HTTP status 307", "failed", 307);

    let mut gone = relay.receipt("record", id, "court order");
    relay.answer("record", 410, serde_json::to_vec(&gone).unwrap());
    refused("court order", "gone", 410);
    gone.reason = "other".into();
    relay.answer("record", 410, serde_json::to_vec(&gone).unwrap());
    refused(FORGED, "failed", 410);

    // A success answer about some other object.
    let body = json!({
        "status": "accepted", "kind": "record", "id": "cd".repeat(32),
        "log_seq": 0, "head_seq": 1, "head_sha256": "ab".repeat(32),
    });
    relay.answer("record", 201, body.to_string());
    refused("does not match the submitted object", "failed", 201);
}

#[test]
fn https_submit_and_sync_with_a_private_ca() {
    let obj = objects();
    let mut relay = Relay::new("https");
    let (port, ca_pem) = serve_tls(relay.served.clone());
    relay.url = format!("https://127.0.0.1:{port}");
    let ca = relay.dir.join("ca.pem");
    std::fs::write(&ca, ca_pem).unwrap();
    let note = relay.dir.join("note.bmsg.json");
    std::fs::write(&note, &obj.note.1).unwrap();
    relay.accept("msg", &obj.note.0, 201);

    let untrusted = relay.submit(&["--msg", s(&note)]);
    assert!(!untrusted.status.success());
    assert!(relay.requests().is_empty());

    let (ok, report, err) = relay.submit_json(&["--msg", s(&note), "--tls-ca", s(&ca)]);
    assert!(ok, "{report} {err}");
    assert_eq!(relay.requests(), [("/v1/submit/msg".to_string(), 201)]);

    relay.add_record("dbl");
    relay.publish();
    let report = relay.sync_with(&["--tls-ca", s(&ca)]);
    assert_eq!(report["warnings"], json!([]), "{report}");
    assert_eq!(relay.statuses()["dbl"], "clean");
}
