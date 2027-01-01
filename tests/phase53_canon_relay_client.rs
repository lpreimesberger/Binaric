//! v0.29: `binaric-canon-relay/1` client. Offline: a loopback mock relay and real ML-DSA-87 keys.

use binaric::bundle::{decode_hex_bytes, encode_hex_bytes, load_pubkey_file, TrustedPubKey};
use binaric::canon::{canonical_head_bytes, verify_relay_head, CanonRelayHead};
use binaric_crypto_rt::{mldsa87_keygen, mldsa87_sign, sha256_digest, RUNTIME_CRYPTO_CTX};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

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
    let dir = std::env::temp_dir().join(format!("binaric-phase53-{name}-{nanos}-{n}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Runs the CLI with every default cache pointed inside `home`.
fn run(home: &Path, args: &[&str]) -> std::process::Output {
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
    author_fp: String,
    /// Cell name -> (record digest, record JSON, core hash).
    records: BTreeMap<String, (String, Vec<u8>, String)>,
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
        for (n, cell) in ["dbl", "gone", "bad", "late"].into_iter().enumerate() {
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
            let core = encode_hex_bytes(&rec.root_hashes[cell]);
            records.insert(cell.to_string(), (digest, bytes, core));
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
                "pkg", "retract", &records["gone"].2, "--severity", "security", "--reason",
                "withdrawn", "--key", s(&author_key), "--seq", "1",
            ],
        );
        let advisory = message(
            "advisory.bmsg.json",
            &[
                "advisory", "create", "--target", &records["bad"].2, "--severity", "security",
                "--title", "unsafe cell", "--description", "finding", "--key", s(&auditor_key),
                "--seq", "1",
            ],
        );
        let key_file = serde_json::from_slice(&std::fs::read(&author_key).unwrap()).unwrap();
        let key = binaric::msg::SigningKey::from_key_file(&key_file).unwrap();
        let note = binaric::msg::sign_envelope("note", b"hello", &key, 1).unwrap();
        let author = load_pubkey_file(&root.join("author.bpub.json")).unwrap();
        Objects {
            author_fp: author.pubkey_sha256.clone(),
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

// ---- mock relay -----------------------------------------------------------------------------

#[derive(Clone, Default)]
struct Served {
    files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    log: Arc<Mutex<Vec<(String, u16)>>>,
}

fn serve(served: Served) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let (mut path, mut inm) = (String::new(), None);
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if path.is_empty() {
                    path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
                } else if let Some(v) = line.to_ascii_lowercase().strip_prefix("if-none-match:") {
                    inm = Some(v.trim().to_string());
                }
            }
            let body = served.files.lock().unwrap().get(&path).cloned();
            let (status, etag, body) = match body {
                None => (404, String::new(), Vec::new()),
                Some(body) => {
                    let tag = if path == "/v1/log/head" {
                        let head: Value = serde_json::from_slice(&body).unwrap();
                        head["head_sha256"].as_str().unwrap().to_string()
                    } else {
                        sha(&body)
                    };
                    let etag = format!("\"{tag}\"");
                    if inm.as_deref() == Some(etag.as_str()) {
                        (304, etag, Vec::new())
                    } else {
                        (200, etag, body)
                    }
                }
            };
            served.log.lock().unwrap().push((path, status));
            let _ = write!(
                stream,
                "HTTP/1.1 {status} X\r\nETag: {etag}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(&body);
        }
    });
    port
}

struct Relay {
    dir: PathBuf,
    port: u16,
    served: Served,
    pubkey: Vec<u8>,
    seckey: Vec<u8>,
    entries: Vec<(&'static str, String)>,
    seq: u64,
    prev_head: Option<String>,
    timestamp: u64,
}

impl Relay {
    fn new(name: &str) -> Self {
        let (pubkey, seckey) = mldsa87_keygen().unwrap();
        let served = Served::default();
        let relay = Self {
            dir: tmp(name),
            port: serve(served.clone()),
            served,
            pubkey,
            seckey: seckey.to_vec(),
            entries: Vec::new(),
            seq: 0,
            prev_head: None,
            timestamp: now(),
        };
        relay.write_key("relay.bpub.json", &relay.pubkey);
        std::fs::write(relay.dir.join("ghsa.json"), "[]").unwrap();
        relay.write_directory(&[]);
        relay
    }

    /// A relay whose log holds the `dbl` record and has been published once.
    fn with_dbl(name: &str) -> Self {
        let mut relay = Self::new(name);
        relay.add_record("dbl");
        relay.publish();
        relay
    }

    fn write_key(&self, name: &str, pubkey: &[u8]) -> PathBuf {
        let path = self.dir.join(name);
        let file = json!({
            "format": "binaric-pubkey-v1", "alg": "ml-dsa-87", "alg_id": 2,
            "pubkey_hex": encode_hex_bytes(pubkey), "pubkey_sha256": sha(pubkey),
        });
        std::fs::write(&path, file.to_string()).unwrap();
        path
    }

    fn write_directory(&self, cells: &[Value]) {
        let dir = self.dir.join("directory").join("v1");
        std::fs::create_dir_all(&dir).unwrap();
        let body = json!({ "format": "binaric-directory-cells/1", "cells": cells });
        std::fs::write(dir.join("cells.json"), body.to_string()).unwrap();
    }

    fn put(&self, path: &str, body: impl Into<Vec<u8>>) {
        let mut files = self.served.files.lock().unwrap();
        files.insert(path.to_string(), body.into());
    }

    fn get(&self, path: &str) -> Vec<u8> {
        self.served.files.lock().unwrap()[path].clone()
    }

    fn add_record(&mut self, cell: &str) {
        let (id, bytes, _) = &objects().records[cell];
        self.put(&format!("/v1/record/{id}"), bytes.clone());
        self.entries.push(("record", id.clone()));
    }

    fn add_msg(&mut self, (id, bytes): &(String, Vec<u8>)) {
        self.put(&format!("/v1/msg/{id}"), bytes.clone());
        self.entries.push(("msg", id.clone()));
    }

    fn add_bundles(&mut self, count: usize) {
        for _ in 0..count {
            let id = sha(format!("bundle {}", self.entries.len()).as_bytes());
            self.entries.push(("bundle", id));
        }
    }

    fn chunks(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for (index, entries) in self.entries.chunks(100).enumerate() {
            let prev = out.last().map(|c| sha(c.as_bytes()));
            let header = json!({
                "format": "binaric-canon-chunk-header/1",
                "chunk_index": index, "prev_chunk_sha256": prev,
            });
            let mut text = format!("{header}\n");
            for (n, (kind, id)) in entries.iter().enumerate() {
                let entry = json!({
                    "format": "binaric-canon-log-entry/1", "log_seq": index * 100 + n,
                    "kind": kind, "id": id, "ingested_at": 1_700_000_000 + n,
                });
                text.push_str(&format!("{entry}\n"));
            }
            out.push(text);
        }
        out
    }

    /// Serves `chunks` under a correctly signed head, whatever they contain.
    fn publish_chunks(&mut self, chunks: &[String], total: usize) {
        for (index, chunk) in chunks.iter().enumerate() {
            self.put(&format!("/v1/log/{index:06}.jsonl"), chunk.as_bytes());
        }
        self.seq += 1;
        let mut head = CanonRelayHead {
            format: "binaric-canon-head/1".into(),
            relay_pubkey_alg: "ml-dsa-87".into(),
            relay_pubkey_hex: encode_hex_bytes(&self.pubkey),
            relay_fp: sha(&self.pubkey),
            seq: self.seq,
            timestamp_unix: self.timestamp,
            chunk_size: 100,
            total_entries: total as u64,
            head_chunk_index: chunks.len().saturating_sub(1) as u32,
            head_chunk_sha256: chunks.last().map(|c| sha(c.as_bytes())),
            prev_head_sha256: self.prev_head.clone(),
            head_sha256: String::new(),
            signature_hex: String::new(),
        };
        self.sign(&mut head);
        self.prev_head = Some(head.head_sha256.clone());
        self.put_head(&head);
    }

    fn publish_after(&mut self, prev: &CanonRelayHead, chunks: &[String], total: usize) {
        (self.seq, self.prev_head) = (prev.seq, Some(prev.head_sha256.clone()));
        self.publish_chunks(chunks, total);
    }

    fn publish(&mut self) {
        let chunks = self.chunks();
        self.publish_chunks(&chunks, self.entries.len());
    }

    fn sign(&self, head: &mut CanonRelayHead) {
        let preimage = canonical_head_bytes(head).unwrap();
        head.head_sha256 = sha(&preimage);
        let sig = mldsa87_sign(&self.seckey, &preimage, RUNTIME_CRYPTO_CTX).unwrap();
        head.signature_hex = encode_hex_bytes(&sig);
    }

    fn head(&self) -> CanonRelayHead {
        serde_json::from_slice(&self.get("/v1/log/head")).unwrap()
    }

    fn put_head(&self, head: &CanonRelayHead) {
        self.put("/v1/log/head", serde_json::to_vec(head).unwrap());
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn cache(&self) -> PathBuf {
        self.dir.join("cache")
    }

    fn sync_args(&self, trust: &Path, ghsa: &str, extra: &[&str]) -> Value {
        let directory = format!("file://{}", self.dir.join("directory").display());
        let ghsa = format!("file://{}", self.dir.join(ghsa).display());
        let (cache, url) = (self.cache(), self.url());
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
            &url,
            "--trust",
            s(trust),
            "--json",
        ];
        args.extend(extra);
        serde_json::from_str(&run_ok(&self.dir, &args)).unwrap()
    }

    fn sync(&self) -> Value {
        self.sync_args(&self.dir.join("relay.bpub.json"), "ghsa.json", &[])
    }

    /// Requests since the last call.
    fn requests(&self) -> Vec<(String, u16)> {
        std::mem::take(&mut *self.served.log.lock().unwrap())
    }

    fn search(&self, extra: &[&str]) -> Value {
        let cache = self.cache();
        let mut args = vec!["canon", "search", "--cache", s(&cache), "--json"];
        args.extend(extra);
        serde_json::from_str(&run_ok(&self.dir, &args)).unwrap()
    }

    fn cells(&self) -> Vec<String> {
        let found = self.search(&["--include-advised"]);
        let matches = found["matches"].as_array().unwrap();
        let name = |m: &Value| m["cell"].as_str().unwrap().to_string();
        let mut cells: Vec<String> = matches.iter().map(name).collect();
        cells.sort();
        cells
    }

    fn relay_state(&self) -> Value {
        let text = std::fs::read(self.cache().join("state.json")).unwrap();
        serde_json::from_slice::<Value>(&text).unwrap()["relays"].clone()
    }

    /// After one good sync, whatever the relay serves now must be refused with `needle` and
    /// leave the verified state, the saved log and the index contents alone.
    fn assert_refused(&self, before: &Value, needle: &str) {
        let report = self.sync();
        assert!(warned(&report, needle), "expected '{needle}' in {report}");
        assert_eq!(&self.relay_state(), before, "state changed: {needle}");
        assert_eq!(self.cells(), ["dbl"], "index changed: {needle}");
        let hit = self.search(&["dbl"])["matches"][0].clone();
        assert_eq!(hit["verified_source"], "relay_signed");
    }

    /// Syncs the good log and returns the state every refusal must preserve.
    fn baseline(&self) -> Value {
        let report = self.sync();
        assert_eq!(report["warnings"], json!([]), "{report}");
        assert_eq!(self.cells(), ["dbl"]);
        self.relay_state()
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
fn head_preimage_layout_and_field_rules() {
    let mut relay = Relay::new("layout");
    relay.add_bundles(1);
    relay.publish();
    relay.publish();
    let head = relay.head();
    let trusted = TrustedPubKey {
        alg: 2,
        pubkey: relay.pubkey.clone(),
    };
    verify_relay_head(&head, &trusted).unwrap();

    // Built by hand from the spec's field list, not from the encoder.
    let mut want = b"binaric-canon-head-v1".to_vec();
    want.push(0);
    want.extend(sha256_digest(&relay.pubkey));
    want.extend([2, 0, 0, 0, 0, 0, 0, 0]);
    want.extend(head.timestamp_unix.to_le_bytes());
    want.extend([100, 0, 0, 0]);
    want.extend([1, 0, 0, 0, 0, 0, 0, 0]);
    want.extend([0, 0, 0, 0]);
    for hash in [&head.head_chunk_sha256, &head.prev_head_sha256] {
        want.push(1);
        want.extend(decode_hex_bytes(hash.as_ref().unwrap()).unwrap());
    }
    assert_eq!(canonical_head_bytes(&head).unwrap(), want);
    assert_eq!(want.len(), 22 + 32 + 8 + 8 + 4 + 8 + 4 + 33 + 33);

    let mut empty = head.clone();
    (empty.seq, empty.total_entries) = (1, 0);
    (empty.head_chunk_sha256, empty.prev_head_sha256) = (None, None);
    relay.sign(&mut empty);
    verify_relay_head(&empty, &trusted).unwrap();
    assert_eq!(canonical_head_bytes(&empty).unwrap()[86..], [0, 0]);

    // Re-signed each time, so only the field rule can refuse it.
    type Edit = fn(&mut CanonRelayHead);
    let edits: [(&str, Edit); 9] = [
        ("format", |h| h.format = "binaric-canon-head/2".into()),
        ("alg", |h| h.relay_pubkey_alg = "ed25519".into()),
        ("chunk_size", |h| h.chunk_size = 50),
        ("seq 0", |h| h.seq = 0),
        ("prev on seq 1", |h| h.seq = 1),
        ("no prev", |h| h.prev_head_sha256 = None),
        ("no chunk hash", |h| h.head_chunk_sha256 = None),
        ("index", |h| h.head_chunk_index = 1),
        ("uppercase key", |h| {
            h.relay_pubkey_hex = h.relay_pubkey_hex.to_uppercase()
        }),
    ];
    for (name, edit) in edits {
        let mut bad = head.clone();
        edit(&mut bad);
        relay.sign(&mut bad);
        assert!(verify_relay_head(&bad, &trusted).is_err(), "{name}");
    }
}

// ---- syncing --------------------------------------------------------------------------------

#[test]
fn multi_chunk_sync_then_incremental() {
    let obj = objects();
    let mut relay = Relay::new("happy");
    let (_, _, dbl_hash) = &obj.records["dbl"];
    relay.write_directory(&[
        json!({
            "cell": "dbl", "package": "pkg-dbl", "seq": 1, "author_fp": obj.author_fp,
            "bundle_id": "cd".repeat(32), "signature": "(i64) -> (i64)",
            "summary": "directory copy", "license": "MIT", "args": ["i64"],
            "results": ["i64"], "effects": [], "core_hash": "11".repeat(32),
        }),
        json!({
            "cell": "aaa", "package": "aaa", "seq": 9, "author_fp": "ab".repeat(32),
            "bundle_id": "cd".repeat(32), "signature": "(i64) -> (i64)",
            "summary": "dbl lookalike", "license": "MIT", "core_hash": "22".repeat(32),
        }),
    ]);
    relay.add_record("dbl");
    relay.add_record("gone");
    relay.add_msg(&obj.retract);
    relay.add_bundles(97);
    assert_eq!(relay.entries.len(), 100);
    relay.add_record("bad");
    relay.add_msg(&obj.advisory);
    relay.add_msg(&obj.note);
    relay.publish();

    let report = relay.sync();
    assert_eq!(report["warnings"], json!([]), "{report}");
    assert_eq!(report["wrote_index"], true);
    let requests = relay.requests();
    assert!(
        requests.iter().all(|(p, _)| !p.contains("/bundle/")),
        "{requests:?}"
    );
    assert_eq!(
        requests
            .iter()
            .filter(|(p, _)| p.contains("/log/0"))
            .count(),
        2
    );

    // The signed record replaces the directory's claim about the same cell, and ranks above
    // an unsigned cell with a higher seq.
    let found = relay.search(&["dbl"]);
    let matches = found["matches"].as_array().unwrap();
    assert_eq!(matches.len(), 2, "{found}");
    assert_eq!(matches[0]["verified_source"], "relay_signed");
    assert_eq!(matches[0]["core_hash"], *dbl_hash);
    assert_eq!(matches[0]["advisory_status"], "clean");
    assert_eq!(matches[1]["verified_source"], "directory_unverified");

    // Only the messages that arrived through the relay hide these two.
    let all = relay.search(&[]);
    assert_eq!(
        all["hidden_by_status"],
        json!({ "retracted": 1, "security": 1 })
    );
    let messages = relay.cache().join("advisories").join("messages");
    for (id, _) in [&obj.retract, &obj.advisory] {
        assert!(messages.join(format!("{id}.bmsg.json")).is_file());
    }
    assert!(!messages.join(format!("{}.bmsg.json", obj.note.0)).exists());

    // A new head over the same log needs no chunk and no object.
    relay.publish();
    assert_eq!(relay.sync()["warnings"], json!([]));
    assert_eq!(relay.requests(), [("/v1/log/head".to_string(), 200)]);

    // The same head again is a 304.
    let report = relay.sync();
    assert!(report["not_modified"].as_u64().unwrap() >= 1, "{report}");
    assert_eq!(relay.requests(), [("/v1/log/head".to_string(), 304)]);
    assert_eq!(relay.cells(), ["aaa", "bad", "dbl", "gone"]);

    // An append touches the tail chunk and the new object only.
    relay.add_record("late");
    relay.publish();
    assert_eq!(relay.sync()["warnings"], json!([]));
    let late = format!("/v1/record/{}", obj.records["late"].0);
    let want = ["/v1/log/head", "/v1/log/000001.jsonl", late.as_str()];
    let got: Vec<String> = relay.requests().into_iter().map(|(p, _)| p).collect();
    assert_eq!(got, want);
    assert_eq!(relay.cells(), ["aaa", "bad", "dbl", "gone", "late"]);

    // A damaged local chunk is noticed and fetched again.
    let raw = relay.cache().join("raw");
    let fp = sha(&relay.pubkey);
    let chunk0 = raw.join(format!("relay-{fp}-chunk-000000.jsonl"));
    assert_eq!(
        std::fs::read(&chunk0).unwrap(),
        relay.get("/v1/log/000000.jsonl")
    );
    std::fs::write(&chunk0, "damaged").unwrap();
    assert_eq!(relay.sync()["warnings"], json!([]));
    assert_eq!(
        std::fs::read(&chunk0).unwrap(),
        relay.get("/v1/log/000000.jsonl")
    );
}

#[test]
fn sources_and_summary_surface_relays() {
    let relay = Relay::with_dbl("sources");
    let cache = relay.cache();
    let (url, key) = (relay.url(), relay.dir.join("relay.bpub.json"));
    let added = run_ok(
        &relay.dir,
        &[
            "canon",
            "sources",
            "add-relay",
            &url,
            "--trust",
            s(&key),
            "--cache",
            s(&cache),
            "--json",
        ],
    );
    let added: Value = serde_json::from_str(&added).unwrap();
    assert_eq!(
        (&added["id"], &added["kind"]),
        (&json!("relay-1"), &json!("relay"))
    );
    for bad in [
        vec!["canon", "sources", "add-relay", &url, "--cache", s(&cache)],
        vec!["canon", "sync", "--relay", &url, "--cache", s(&cache)],
        vec![
            "canon",
            "sync",
            "--relay",
            &url,
            "--index",
            &url,
            "--cache",
            s(&cache),
        ],
    ] {
        assert!(!run(&relay.dir, &bad).status.success(), "{bad:?}");
    }
    // The same relay given as flags is the same source.
    relay.baseline();
    let list = run_ok(
        &relay.dir,
        &["canon", "sources", "list", "--cache", s(&cache)],
    );
    assert_eq!(list.matches(" relay ").count(), 1, "{list}");

    let ring = binaric::trust::TrustRing::empty();
    let summary = binaric::canon::cache_summary(&cache, &ring).unwrap();
    assert_eq!((summary.relay_signed, summary.catalog_signed), (1, 0));
    assert_eq!((summary.verified_cells, summary.total_cells), (1, 1));

    let mut mcp = Command::new(env!("CARGO_BIN_EXE_binaric"))
        .args(["mcp", "--offline", "--cache", s(&cache)])
        .env("HOME", &relay.dir)
        .env("BINARIC_ADVISORY_CACHE", relay.dir.join("adv-cache"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = mcp.stdin.take().unwrap();
    for request in [
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": { "name": "canon_inspect", "arguments": { "selector": "dbl" } } }),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "resources/read",
                "params": { "uri": "binaric://canon/summary" } }),
    ] {
        writeln!(stdin, "{request}").unwrap();
    }
    drop(stdin);
    let out = mcp.wait_with_output().unwrap();
    let replies = String::from_utf8(out.stdout).unwrap();
    let reply = |id: u64| {
        let parse = |l: &str| serde_json::from_str::<Value>(l).unwrap();
        let mut replies = replies.lines().map(parse);
        replies.find(|r| r["id"] == id).unwrap().to_string()
    };
    assert!(reply(2).contains("relay_signed"), "{replies}");
    assert!(reply(3).contains("relay_signed"), "{replies}");

    // Removing the relay drops its cells although nothing else changed.
    run_ok(
        &relay.dir,
        &[
            "canon",
            "sources",
            "remove",
            "relay-1",
            "--cache",
            s(&cache),
        ],
    );
    let directory = format!("file://{}", relay.dir.join("directory").display());
    let ghsa = format!("file://{}", relay.dir.join("ghsa.json").display());
    run_ok(
        &relay.dir,
        &[
            "canon",
            "sync",
            "--cache",
            s(&cache),
            "--directory",
            &directory,
            "--advisory-source",
            &ghsa,
        ],
    );
    assert!(relay.cells().is_empty());
}

#[test]
fn stale_head_and_single_source_warn() {
    let mut relay = Relay::new("stale");
    relay.timestamp = now() - 8 * 24 * 60 * 60;
    relay.add_record("dbl");
    relay.publish();
    let key = relay.dir.join("relay.bpub.json");
    // Fresh download, then a 304: both are old. The content is still used.
    for _ in 0..2 {
        assert!(warned(&relay.sync(), "stale head"));
        assert_eq!(relay.cells(), ["dbl"]);
    }
    let relaxed = relay.sync_args(&key, "ghsa.json", &["--max-head-age-secs", "864000"]);
    assert_eq!(relaxed["warnings"], json!([]));

    // The advisory feed fails, which leaves the relay as the only source.
    let report = relay.sync_args(&key, "no-such-feed.json", &[]);
    assert!(warned(&report, "a single source can omit"), "{report}");
}

#[test]
fn unserved_object_warns_and_is_retried() {
    let obj = objects();
    let mut relay = Relay::with_dbl("missing");
    relay.add_msg(&obj.retract);
    relay.add_record("gone");
    relay.publish();
    let path = format!("/v1/msg/{}", obj.retract.0);
    relay.served.files.lock().unwrap().remove(&path);
    for _ in 0..2 {
        assert!(warned(&relay.sync(), "does not serve"));
        assert_eq!(relay.cells(), ["dbl", "gone"]);
    }
    relay.put(&path, obj.retract.1.clone());
    assert_eq!(relay.sync()["warnings"], json!([]));
    assert_eq!(
        relay.search(&[])["hidden_by_status"],
        json!({ "retracted": 1 })
    );
}

// ---- refusals -------------------------------------------------------------------------------

#[test]
fn bad_heads_are_refused() {
    let mut relay = Relay::with_dbl("heads");
    let good = relay.baseline();
    let first = relay.head();
    relay.add_record("late");
    relay.publish();
    let second = relay.head();

    let mut head = second.clone();
    let flipped = if head.signature_hex.starts_with('0') {
        "1"
    } else {
        "0"
    };
    head.signature_hex.replace_range(0..1, flipped);
    relay.put_head(&head);
    relay.assert_refused(&good, "signature verification failed");

    let mut head = second.clone();
    head.head_sha256 = "00".repeat(32);
    relay.put_head(&head);
    relay.assert_refused(&good, "head_sha256 does not match");

    // Correctly signed by another key that claims this relay's place.
    let (pubkey, seckey) = mldsa87_keygen().unwrap();
    let mut head = second.clone();
    head.relay_pubkey_hex = encode_hex_bytes(&pubkey);
    head.relay_fp = sha(&pubkey);
    let preimage = canonical_head_bytes(&head).unwrap();
    head.head_sha256 = sha(&preimage);
    let sig = mldsa87_sign(&seckey, &preimage, RUNTIME_CRYPTO_CTX).unwrap();
    head.signature_hex = encode_hex_bytes(&sig);
    relay.put_head(&head);
    relay.assert_refused(&good, "does not match the pinned --trust key");

    // Same seq as the verified head, other contents.
    let mut head = first.clone();
    head.timestamp_unix += 1;
    relay.sign(&mut head);
    relay.put_head(&head);
    relay.assert_refused(&good, "EQUIVOCATION");

    // The next seq, but built on a head this client never saw.
    let mut head = second.clone();
    head.prev_head_sha256 = Some("ab".repeat(32));
    relay.sign(&mut head);
    relay.put_head(&head);
    relay.assert_refused(&good, "EQUIVOCATION");

    // The untouched head is accepted, so nothing above was refused by accident.
    relay.put_head(&second);
    assert_eq!(relay.sync()["warnings"], json!([]));
    assert_eq!(relay.cells(), ["dbl", "late"]);
    let advanced = relay.relay_state();
    relay.put_head(&first);
    assert!(warned(&relay.sync(), "ROLLBACK"));
    assert_eq!(relay.relay_state(), advanced);
    assert_eq!(relay.cells(), ["dbl", "late"]);
}

#[test]
fn wrong_trust_key_is_refused() {
    let relay = Relay::with_dbl("trust");
    let (other, _) = mldsa87_keygen().unwrap();
    let wrong = relay.write_key("wrong.bpub.json", &other);
    let report = relay.sync_args(&wrong, "ghsa.json", &[]);
    assert!(
        warned(&report, "does not match the pinned --trust key"),
        "{report}"
    );
    assert_eq!(relay.relay_state(), json!({}));
    assert!(relay.cells().is_empty());
    let asked: Vec<String> = relay.requests().into_iter().map(|(p, _)| p).collect();
    assert_eq!(asked, ["/v1/log/head"]);
}

#[test]
fn bad_chunks_are_refused() {
    let mut relay = Relay::with_dbl("chunks");
    let good = relay.baseline();
    relay.add_bundles(99);
    relay.add_record("late");
    let chunks = relay.chunks();
    assert_eq!(chunks.len(), 2);
    let total = relay.entries.len();
    // Each case is signed as the successor of the verified head.
    let verified = relay.head();

    let link = sha(chunks[0].as_bytes());
    let unlinked = chunks[1].replace(&link, &"ab".repeat(32));
    relay.publish_after(&verified, &[chunks[0].clone(), unlinked], total);
    relay.assert_refused(&good, "log chunk 000000 does not match its signed SHA-256");

    let gap = chunks[1].replace("\"log_seq\":100", "\"log_seq\":101");
    assert_ne!(gap, chunks[1]);
    relay.publish_after(&verified, &[chunks[0].clone(), gap], total);
    relay.assert_refused(&good, "log_seq 101 where 100 was expected");

    relay.publish_after(&verified, &chunks, total + 1);
    relay.assert_refused(&good, "has 1 entries where the head implies 2");

    // A consistent log that replaced an entry this client had already verified.
    let mut rewritten = Relay::new("rewritten");
    rewritten.add_bundles(2);
    let other = rewritten.chunks();
    relay.publish_after(&verified, &other, 2);
    relay.assert_refused(&good, "rewrites entries that were already verified");

    relay.publish_after(&verified, &[], 0);
    relay.assert_refused(&good, "shorter than the part already verified");

    // Bytes changed after the head was signed.
    relay.publish_after(&verified, &chunks, total);
    let corrupt = chunks[1].replace("1700000000", "1700000009");
    assert_ne!(corrupt, chunks[1]);
    relay.put("/v1/log/000001.jsonl", corrupt);
    relay.assert_refused(&good, "log chunk 000001 does not match its signed SHA-256");

    relay.put("/v1/log/000001.jsonl", chunks[1].as_bytes());
    assert_eq!(relay.sync()["warnings"], json!([]));
    assert_eq!(relay.cells(), ["dbl", "late"]);
}

#[test]
fn bad_objects_are_refused_without_losing_retractions() {
    let obj = objects();
    let mut relay = Relay::with_dbl("objects");
    let good = relay.baseline();
    relay.add_record("late");
    relay.add_msg(&obj.advisory);
    relay.add_msg(&obj.retract);
    relay.publish();
    let (late_id, late, _) = &obj.records["late"];
    let record_path = format!("/v1/record/{late_id}");
    let msg_path = format!("/v1/msg/{}", obj.advisory.0);

    // Another author-signed record under this digest.
    relay.put(&record_path, obj.records["bad"].1.clone());
    relay.assert_refused(&good, "contents do not match the digest");
    // The signature is outside the digest, so it needs its own check.
    let mut forged: Value = serde_json::from_slice(late).unwrap();
    let sig = find_signature(&mut forged);
    let flipped = if sig.starts_with('0') { "1" } else { "0" };
    sig.replace_range(0..1, flipped);
    relay.put(&record_path, forged.to_string());
    relay.assert_refused(&good, "invalid author signature");
    relay.put(&record_path, late.clone());

    // A valid message under the wrong id, and a sealed one.
    let kept = relay.cache().join("advisories").join("messages");
    let advisory_file = kept.join(format!("{}.bmsg.json", obj.advisory.0));
    assert!(advisory_file.is_file());
    std::fs::remove_file(&advisory_file).unwrap();
    relay.put(&msg_path, obj.note.1.clone());
    relay.assert_refused(&good, "contents do not match the id");
    relay.put(&msg_path, r#"{"format":"binaric-msg-sealed-v1","ct":"00"}"#);
    relay.assert_refused(&good, "binaric-msg-sealed-v1 is not allowed");
    assert!(!advisory_file.exists());
    // The valid retraction next to them was kept throughout.
    assert!(kept.join(format!("{}.bmsg.json", obj.retract.0)).is_file());

    relay.put(&msg_path, obj.advisory.1.clone());
    assert_eq!(relay.sync()["warnings"], json!([]));
    assert_eq!(relay.cells(), ["dbl", "late"]);
    assert!(obj.root.is_dir());
}

/// The author signature's hex string inside a record document.
fn find_signature(record: &mut Value) -> &mut String {
    fn longest(v: &mut Value) -> Option<&mut String> {
        match v {
            Value::String(s) => Some(s),
            Value::Object(map) => map.values_mut().filter_map(longest).max_by_key(|s| s.len()),
            _ => None,
        }
    }
    longest(&mut record["signature"]).expect("record signature")
}
