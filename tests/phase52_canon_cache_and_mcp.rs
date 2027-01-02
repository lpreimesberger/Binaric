//! v0.28 Slice 1: local Canon cache and read-only stdio MCP discovery. Fully offline.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_binaric")
}

fn tmp(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("binaric-phase52-{name}-{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(bin())
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("spawn {args:?}: {e}"))
}

fn run_ok(args: &[&str]) -> String {
    let out = run(args);
    assert!(
        out.status.success(),
        "command {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn file_url(path: &Path) -> String {
    format!("file://{}", path.canonicalize().unwrap().display())
}

const DBL: &str = r#"(program [] ((%x i64)) -> (i64)
  (%two (const i64 2))
  (%d (prim mul %x %two))
  (results %d))
"#;

fn keygen(prefix: &Path) {
    run_ok(&["bundle", "keygen", "-o", prefix.to_str().unwrap()]);
}

struct Fixture {
    root: PathBuf,
    cache: PathBuf,
    trust: PathBuf,
    dir_origin: PathBuf,
    catalog_origin: PathBuf,
    ghsa: PathBuf,
    author_fp: String,
    cell_hash: String,
    bad_hash: String,
    gone_hash: String,
}

fn build_fixture() -> Fixture {
    let root = tmp("fx");
    let author = root.join("author");
    let catalog = root.join("catalog");
    let auditor = root.join("auditor");
    keygen(&author);
    keygen(&catalog);
    keygen(&auditor);

    let src = root.join("dbl.sexpr");
    std::fs::write(&src, DBL).unwrap();
    let store = root.join("store");
    run_ok(&[
        "store",
        "put",
        src.to_str().unwrap(),
        "--name",
        "dbl",
        "--store",
        store.to_str().unwrap(),
    ]);
    let bundle = root.join("dbl.bnr");
    run_ok(&[
        "store",
        "export",
        "dbl",
        "-o",
        bundle.to_str().unwrap(),
        "--store",
        store.to_str().unwrap(),
    ]);
    run_ok(&[
        "bundle",
        "sign",
        bundle.to_str().unwrap(),
        "--key",
        &format!("{}.bkey.json", author.display()),
    ]);
    let record = root.join("dbl.pkg.json");
    run_ok(&[
        "pkg",
        "record",
        bundle.to_str().unwrap(),
        "--key",
        &format!("{}.bkey.json", author.display()),
        "--name",
        "canon-dbl",
        "--seq",
        "1",
        "--license",
        "MIT",
        "--copyright",
        "Copyright (c) 2026 Test",
        "--summary",
        "double an integer",
        "-o",
        record.to_str().unwrap(),
    ]);
    let catalog_dir = root.join("catalog-dir");
    run_ok(&[
        "pkg",
        "catalog-add",
        catalog_dir.to_str().unwrap(),
        "--record",
        record.to_str().unwrap(),
        "--bundle",
        bundle.to_str().unwrap(),
        "--catalog-key",
        &format!("{}.bkey.json", catalog.display()),
        "--author-trust",
        &format!("{}.bpub.json", author.display()),
    ]);
    let catalog_origin = root.join("mirror");
    run_ok(&[
        "pkg",
        "catalog-export",
        catalog_dir.to_str().unwrap(),
        "-o",
        catalog_origin.to_str().unwrap(),
    ]);

    let rec: Value = serde_json::from_str(&std::fs::read_to_string(&record).unwrap()).unwrap();
    let author_fp = rec["author"]["pubkey_sha256"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| {
            // Record JSON stores the raw key; fingerprint is sha256, exposed after export via CLI search.
            String::new()
        });
    let cell_hash = rec["root_hashes"]["dbl"].as_str().unwrap().to_string();
    let author_fp = if author_fp.is_empty() {
        // pubkey_sha256 is not stored; derive by trusting the exported key through inspect after sync.
        pubkey_fp(&format!("{}.bpub.json", author.display()))
    } else {
        author_fp
    };

    let bad_hash = "11".repeat(32);
    let gone_hash = "22".repeat(32);
    let dir_origin = root.join("directory");
    std::fs::create_dir_all(dir_origin.join("v1")).unwrap();
    let cells = json!({
        "format": "binaric-directory-cells/1",
        "cells": [
            {
                "cell": "dbl",
                "package": "canon-dbl",
                "seq": 1,
                "author_fp": author_fp,
                "bundle_id": rec["bundle_id"],
                "signature": "(i64) -> (i64)",
                "summary": "directory copy",
                "license": "MIT",
                "args": ["i64"],
                "results": ["i64"],
                "effects": [],
                "core_hash": cell_hash
            },
            {
                "cell": "zeta",
                "package": "dir-only",
                "seq": 1,
                "author_fp": "ab".repeat(32),
                "bundle_id": "cd".repeat(32),
                "signature": "(i64) -> (i64)",
                "summary": "unsigned directory cell",
                "license": "MIT",
                "args": ["i64"],
                "results": ["i64"]
            },
            {
                "cell": "bad",
                "package": "dir-bad",
                "seq": 1,
                "author_fp": "ab".repeat(32),
                "bundle_id": "cd".repeat(32),
                "signature": "(i64) -> (i64)",
                "summary": "security finding",
                "license": "MIT",
                "core_hash": bad_hash
            },
            {
                "cell": "gone",
                "package": "dir-gone",
                "seq": 2,
                "author_fp": author_fp,
                "bundle_id": "cd".repeat(32),
                "signature": "(i64) -> (i64)",
                "summary": "retracted cell",
                "license": "MIT",
                "core_hash": gone_hash
            }
        ]
    });
    std::fs::write(
        dir_origin.join("v1").join("cells.json"),
        serde_json::to_vec_pretty(&cells).unwrap(),
    )
    .unwrap();

    let retract = root.join("retract.bmsg.json");
    run_ok(&[
        "pkg",
        "retract",
        &gone_hash,
        "--severity",
        "security",
        "--reason",
        "withdrawn",
        "--key",
        &format!("{}.bkey.json", author.display()),
        "--seq",
        "1",
        "-o",
        retract.to_str().unwrap(),
    ]);
    let advisory = root.join("advisory.bmsg.json");
    run_ok(&[
        "advisory",
        "create",
        "--target",
        &bad_hash,
        "--severity",
        "security",
        "--title",
        "unsafe cell",
        "--description",
        "auditor finding",
        "--key",
        &format!("{}.bkey.json", auditor.display()),
        "--seq",
        "1",
        "-o",
        advisory.to_str().unwrap(),
    ]);
    let retract_json = std::fs::read_to_string(&retract).unwrap();
    let advisory_json = std::fs::read_to_string(&advisory).unwrap();
    let ghsa = root.join("ghsa.json");
    let feed = json!([
        {
            "state": "published",
            "ghsa_id": "GHSA-canon-1",
            "severity": "high",
            "summary": "Canon findings",
            "description": format!(
                "```binaric-msg-v1\n{}\n```\n```binaric-msg-v1\n{}\n```\n",
                retract_json.trim(),
                advisory_json.trim()
            )
        }
    ]);
    std::fs::write(&ghsa, serde_json::to_vec_pretty(&feed).unwrap()).unwrap();

    let trust = root.join("trust");
    run_ok(&[
        "trust",
        "add",
        &format!("{}.bpub.json", author.display()),
        "--label",
        "author",
        "--role",
        "author",
        "--trust-dir",
        trust.to_str().unwrap(),
    ]);
    run_ok(&[
        "trust",
        "add",
        &format!("{}.bpub.json", auditor.display()),
        "--label",
        "auditor",
        "--role",
        "auditor",
        "--trust-dir",
        trust.to_str().unwrap(),
    ]);

    Fixture {
        cache: root.join("cache"),
        root,
        trust,
        dir_origin,
        catalog_origin,
        ghsa,
        author_fp,
        cell_hash,
        bad_hash,
        gone_hash,
    }
}

fn pubkey_fp(path: &str) -> String {
    let raw: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    raw["pubkey_sha256"].as_str().unwrap().to_string()
}

fn sync_file(fx: &Fixture) {
    run_ok(&[
        "canon",
        "sync",
        "--cache",
        fx.cache.to_str().unwrap(),
        "--directory",
        &file_url(&fx.dir_origin),
        "--index",
        &file_url(&fx.catalog_origin),
        "--trust",
        &format!("{}.bpub.json", fx.root.join("catalog").display()),
        "--advisory-source",
        &file_url(&fx.ghsa),
        "--json",
    ]);
}

#[test]
fn canon_sync_join_rank_and_advisories() {
    let fx = build_fixture();
    sync_file(&fx);

    let hits: Value = serde_json::from_str(&run_ok(&[
        "canon",
        "search",
        "--cache",
        fx.cache.to_str().unwrap(),
        "--trust-dir",
        fx.trust.to_str().unwrap(),
        "--include-advised",
        "--json",
    ]))
    .unwrap();
    let hits = hits["matches"].as_array().unwrap();
    let dbl = hits.iter().find(|h| h["cell"] == "dbl").expect("dbl cell");
    assert_eq!(dbl["verified_source"], "catalog_signed");
    assert_eq!(dbl["core_hash"], fx.cell_hash);
    assert_eq!(dbl["author_trusted"], true);

    let hidden: Value = serde_json::from_str(&run_ok(&[
        "canon",
        "search",
        "--cache",
        fx.cache.to_str().unwrap(),
        "--trust-dir",
        fx.trust.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    assert_eq!(hidden["hidden"], 2);
    let hidden_matches = hidden["matches"].as_array().unwrap();
    assert!(hidden_matches
        .iter()
        .all(|h| h["cell"] != "bad" && h["cell"] != "gone"));
    assert!(hits
        .iter()
        .any(|h| h["cell"] == "bad" && h["advisory_status"] == "security"));
    assert!(hits
        .iter()
        .any(|h| h["cell"] == "gone" && h["advisory_status"] == "retracted"));

    let ranked: Value = serde_json::from_str(&run_ok(&[
        "canon",
        "search",
        "dbl",
        "--cache",
        fx.cache.to_str().unwrap(),
        "--trust-dir",
        fx.trust.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    let ranked = ranked["matches"].as_array().unwrap();
    assert_eq!(ranked[0]["cell"], "dbl");
    assert_eq!(ranked[0]["author_trusted"], true);

    let inspect: Value = serde_json::from_str(&run_ok(&[
        "canon",
        "inspect",
        &fx.cell_hash,
        "--cache",
        fx.cache.to_str().unwrap(),
        "--trust-dir",
        fx.trust.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    assert_eq!(inspect["cell"], "dbl");
    let _ = (&fx.bad_hash, &fx.gone_hash, &fx.author_fp);
}

struct Mirror {
    port: u16,
    hits: Arc<Mutex<usize>>,
}

fn serve_tree(root: PathBuf) -> Mirror {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(Mutex::new(0usize));
    let hits2 = hits.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut req = String::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                if line == "\r\n" {
                    break;
                }
                req.push_str(&line);
            }
            *hits2.lock().unwrap() += 1;
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
            let inm = req.lines().find_map(|l| {
                l.to_ascii_lowercase()
                    .strip_prefix("if-none-match:")
                    .map(|v| v.trim().to_string())
            });
            let rel = path.trim_start_matches('/');
            let file = root.join(rel);
            let etag = "\"canon-v1\"";
            if inm.as_deref() == Some(etag) {
                let _ = write!(
                    stream,
                    "HTTP/1.1 304 Not Modified\r\nETag: {etag}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                continue;
            }
            match std::fs::read(&file) {
                Ok(body) => {
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(&body);
                }
                Err(_) => {
                    let _ = write!(
                        stream,
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                }
            }
        }
    });
    thread::sleep(Duration::from_millis(30));
    Mirror { port, hits }
}

#[test]
fn canon_etag_304_skips_index_rewrite() {
    let fx = build_fixture();
    // Serve the directory, catalog mirror, and GHSA feed from one loopback tree.
    let tree = fx.root.join("http");
    std::fs::create_dir_all(tree.join("dir")).unwrap();
    copy_dir(&fx.dir_origin, &tree.join("dir"));
    copy_dir(&fx.catalog_origin, &tree.join("mirror"));
    std::fs::copy(&fx.ghsa, tree.join("ghsa.json")).unwrap();
    let mirror = serve_tree(tree);
    let base = format!("http://127.0.0.1:{}", mirror.port);
    let cache = fx.root.join("http-cache");
    let sync = |force: bool| {
        let mut args = vec![
            "canon".to_string(),
            "sync".to_string(),
            "--cache".to_string(),
            cache.display().to_string(),
            "--directory".to_string(),
            format!("{base}/dir"),
            "--index".to_string(),
            format!("{base}/mirror"),
            "--trust".to_string(),
            format!("{}.bpub.json", fx.root.join("catalog").display()),
            "--advisory-source".to_string(),
            format!("{base}/ghsa.json"),
            "--json".to_string(),
        ];
        if force {
            args.push("--force".to_string());
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let text = run_ok(&refs);
        serde_json::from_str::<Value>(&text).unwrap()
    };
    let first = sync(false);
    assert_eq!(first["wrote_index"], true);
    let index = cache.join("index.json");
    let before = std::fs::metadata(&index).unwrap().modified().unwrap();
    thread::sleep(Duration::from_millis(20));
    let second = sync(false);
    assert_eq!(second["wrote_index"], false, "{second}");
    assert!(second["not_modified"].as_u64().unwrap() >= 1);
    let after = std::fs::metadata(&index).unwrap().modified().unwrap();
    assert_eq!(before, after);

    let extra = fx.root.join("late-adv");
    std::fs::create_dir_all(&extra).unwrap();
    let late = fx.root.join("late.bmsg.json");
    run_ok(&[
        "advisory",
        "create",
        "--target",
        &fx.cell_hash,
        "--severity",
        "security",
        "--title",
        "late finding",
        "--description",
        "arrived after the first sync",
        "--key",
        &format!("{}.bkey.json", fx.root.join("auditor").display()),
        "--seq",
        "2",
        "-o",
        late.to_str().unwrap(),
    ]);
    std::fs::copy(&late, extra.join("late.bmsg.json")).unwrap();
    let third = {
        let text = run_ok(&[
            "canon",
            "sync",
            "--cache",
            cache.to_str().unwrap(),
            "--directory",
            &format!("{base}/dir"),
            "--index",
            &format!("{base}/mirror"),
            "--trust",
            &format!("{}.bpub.json", fx.root.join("catalog").display()),
            "--advisory-source",
            &format!("{base}/ghsa.json"),
            "--advisories",
            extra.to_str().unwrap(),
            "--json",
        ]);
        serde_json::from_str::<Value>(&text).unwrap()
    };
    assert_eq!(third["wrote_index"], true, "{third}");
    let _ = mirror.hits;
}

fn copy_dir(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let to = dst.join(entry.file_name());
        if entry.path().is_dir() {
            copy_dir(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), to).unwrap();
        }
    }
}

struct Mcp {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    stdout: BufReader<std::process::ChildStdout>,
    next_id: i64,
}

impl Mcp {
    fn start(args: &[&str]) -> Self {
        let mut child = Command::new(bin())
            .arg("mcp")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        }
    }

    fn notify(&mut self, method: &str) {
        let msg = json!({"jsonrpc":"2.0","method": method});
        writeln!(self.stdin, "{msg}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn call(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let msg = json!({"jsonrpc":"2.0","id": id,"method": method,"params": params});
        writeln!(self.stdin, "{msg}").unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        let value: Value = serde_json::from_str(line.trim()).unwrap_or_else(|e| {
            panic!("stdout was not JSON-RPC ({e}): {line}");
        });
        assert_eq!(value["jsonrpc"], "2.0");
        assert_eq!(value["id"], id);
        value
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

const TYPED: &str = r#"(program [sched clock] ((%s (cap sched)) (%m (cap mono))) -> ((cap sched) (cap mono) i64)
  (%ms (const i64 1))
  ((%s1 %ch) (typed chan_new_t (sum () ()) %s))
  ((%m1 %e) (match %ch
    (arm 0 (%tx %rx)
      ((%m1 %hs) (typed chan_send_after_t (sum () ()) 0 %m %ms %tx))
      (%e1 (match %hs
        (arm 0 () (results 0))
        (arm 1 (%back %err)
          ((%_1 %_2) (typed tx_close_t/2 (sum () ()) %back))
          (results %err))))
      ((%_3 %_4) (typed rx_close_t/2 (sum () ()) %rx))
      (results %m1 %e1))
    (arm 1 (%e) (results %m %e))))
  (results %s1 %m1 %e))
"#;

#[test]
fn mcp_stdio_session_is_json_rpc_and_gated() {
    let fx = build_fixture();
    sync_file(&fx);
    let cache = fx.cache.to_str().unwrap();
    let trust = fx.trust.to_str().unwrap();

    let mut mcp = Mcp::start(&["--cache", cache, "--trust-dir", trust, "--offline"]);
    let init = mcp.call(
        "initialize",
        json!({"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"0"}}),
    );
    assert_eq!(init["result"]["protocolVersion"], "2024-11-05");
    let init2_probe = mcp.call(
        "initialize",
        json!({"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"0"}}),
    );
    assert_eq!(init2_probe["result"]["protocolVersion"], "2025-03-26");
    mcp.notify("notifications/initialized");
    let ping = mcp.call("ping", json!({}));
    assert!(ping.get("result").is_some());

    let tools = mcp.call("tools/list", json!({}));
    let names: Vec<String> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    for need in [
        "canon_search",
        "canon_inspect",
        "canon_advisories",
        "binaric_skill",
        "binaric_check",
    ] {
        assert!(names.iter().any(|n| n == need), "missing {need}");
    }
    assert!(!names.iter().any(|n| n == "canon_sync" || n == "canon_pin"));

    let resource = mcp.call("resources/read", json!({"uri":"binaric://canon/summary"}));
    assert!(resource["result"]["contents"][0]["text"]
        .as_str()
        .unwrap()
        .contains("total_cells"));
    let skill_res = mcp.call("resources/read", json!({"uri":"binaric://skill/compact"}));
    assert!(skill_res["result"]["contents"][0]["text"]
        .as_str()
        .unwrap()
        .contains("binaric"));

    let search = mcp.call(
        "tools/call",
        json!({"name":"canon_search","arguments":{"query":"dbl"}}),
    );
    assert_eq!(search["result"]["isError"], false);
    let search_text = search["result"]["content"][0]["text"].as_str().unwrap();
    assert!(search_text.contains("catalog_signed"), "{search_text}");
    assert!(search_text.contains("\"hidden\""), "{search_text}");
    assert!(!search_text.contains("\"cell\": \"gone\""));
    let filtered = mcp.call(
        "tools/call",
        json!({"name":"canon_search","arguments":{"query":"dbl","args":"i64","results":"i64"}}),
    );
    assert_eq!(filtered["result"]["isError"], false, "{filtered}");
    assert!(filtered["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("dbl"));

    let inspect = mcp.call(
        "tools/call",
        json!({"name":"canon_inspect","arguments":{"selector":"dbl"}}),
    );
    assert_eq!(inspect["result"]["isError"], false);

    let adv = mcp.call(
        "tools/call",
        json!({"name":"canon_advisories","arguments":{"core_hash": fx.bad_hash}}),
    );
    assert_eq!(adv["result"]["isError"], false);
    assert!(adv["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("security"));

    let skill = mcp.call(
        "tools/call",
        json!({"name":"binaric_skill","arguments":{"op":"add"}}),
    );
    assert_eq!(skill["result"]["isError"], false);

    let checked = mcp.call(
        "tools/call",
        json!({"name":"binaric_check","arguments":{"source": DBL}}),
    );
    assert_eq!(checked["result"]["isError"], false, "{checked}");

    let native = mcp.call(
        "tools/call",
        json!({"name":"binaric_check","arguments":{"source": TYPED, "native": true}}),
    );
    assert_eq!(native["result"]["isError"], true, "{native}");
    assert!(
        native["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("chan_send_after_t"),
        "{native}"
    );

    let sync_denied = mcp.call("tools/call", json!({"name":"canon_sync","arguments":{}}));
    assert!(
        sync_denied.get("error").is_some() || sync_denied["result"]["isError"] == true,
        "{sync_denied}"
    );
    let pin_denied = mcp.call(
        "tools/call",
        json!({"name":"canon_pin","arguments":{"selector":"dbl"}}),
    );
    assert!(
        pin_denied.get("error").is_some() || pin_denied["result"]["isError"] == true,
        "{pin_denied}"
    );
    drop(mcp);

    let mut allowed = Mcp::start(&[
        "--cache",
        cache,
        "--trust-dir",
        trust,
        "--allow-sync",
        "--project",
        fx.root.to_str().unwrap(),
    ]);
    let _ = allowed.call(
        "initialize",
        json!({"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"0"}}),
    );
    let allowed_tools = allowed.call("tools/list", json!({}));
    let allowed_names: Vec<String> = allowed_tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert!(allowed_names.iter().any(|n| n == "canon_sync"));
    assert!(allowed_names.iter().any(|n| n == "canon_pin"));
    let synced = allowed.call("tools/call", json!({"name":"canon_sync","arguments":{}}));
    assert_eq!(synced["result"]["isError"], false, "{synced}");
    let pinned = allowed.call(
        "tools/call",
        json!({"name":"canon_pin","arguments":{"selector": format!("{}/canon-dbl@1", fx.author_fp)}}),
    );
    assert_eq!(pinned["result"]["isError"], false, "{pinned}");
    let manifest = std::fs::read_to_string(fx.root.join("binaric.json")).unwrap();
    assert!(manifest.contains("canon-dbl"));
    let escaped = allowed.call(
        "tools/call",
        json!({"name":"canon_pin","arguments":{"selector":"dbl","path":"../outside.json"}}),
    );
    assert_eq!(escaped["result"]["isError"], true, "{escaped}");
    let slashed = allowed.call(
        "tools/call",
        json!({"name":"canon_pin","arguments":{"selector":"..\\outside"}}),
    );
    assert_eq!(slashed["result"]["isError"], true, "{slashed}");
}

fn export_signed_catalog(root: &Path, label: &str, cell: &str) -> (PathBuf, PathBuf) {
    let author = root.join(format!("{label}-author"));
    let catalog = root.join(format!("{label}-catalog"));
    keygen(&author);
    keygen(&catalog);
    let src = root.join(format!("{label}.sexpr"));
    std::fs::write(&src, DBL).unwrap();
    let store = root.join(format!("{label}-store"));
    run_ok(&[
        "store",
        "put",
        src.to_str().unwrap(),
        "--name",
        cell,
        "--store",
        store.to_str().unwrap(),
    ]);
    let bundle = root.join(format!("{label}.bnr"));
    run_ok(&[
        "store",
        "export",
        cell,
        "-o",
        bundle.to_str().unwrap(),
        "--store",
        store.to_str().unwrap(),
    ]);
    run_ok(&[
        "bundle",
        "sign",
        bundle.to_str().unwrap(),
        "--key",
        &format!("{}.bkey.json", author.display()),
    ]);
    let record = root.join(format!("{label}.pkg.json"));
    run_ok(&[
        "pkg",
        "record",
        bundle.to_str().unwrap(),
        "--key",
        &format!("{}.bkey.json", author.display()),
        "--name",
        &format!("{label}-pkg"),
        "--seq",
        "1",
        "--license",
        "MIT",
        "--copyright",
        "Copyright (c) 2026 Test",
        "-o",
        record.to_str().unwrap(),
    ]);
    let catalog_dir = root.join(format!("{label}-catalog-dir"));
    run_ok(&[
        "pkg",
        "catalog-add",
        catalog_dir.to_str().unwrap(),
        "--record",
        record.to_str().unwrap(),
        "--bundle",
        bundle.to_str().unwrap(),
        "--catalog-key",
        &format!("{}.bkey.json", catalog.display()),
        "--author-trust",
        &format!("{}.bpub.json", author.display()),
    ]);
    let mirror = root.join(format!("{label}-mirror"));
    run_ok(&[
        "pkg",
        "catalog-export",
        catalog_dir.to_str().unwrap(),
        "-o",
        mirror.to_str().unwrap(),
    ]);
    (mirror, catalog)
}

#[test]
fn catalog_snapshot_must_match_trusted_head() {
    let fx = build_fixture();
    let (attacker_mirror, _) = export_signed_catalog(&fx.root, "attacker", "forged");
    let head: Value = serde_json::from_str(
        &std::fs::read_to_string(fx.catalog_origin.join("catalog").join("head.json")).unwrap(),
    )
    .unwrap();
    let victim_hash = head["snapshot_hash"].as_str().unwrap();
    let attacker_head: Value = serde_json::from_str(
        &std::fs::read_to_string(attacker_mirror.join("catalog").join("head.json")).unwrap(),
    )
    .unwrap();
    let attacker_hash = attacker_head["snapshot_hash"].as_str().unwrap();
    std::fs::copy(
        attacker_mirror
            .join("catalog")
            .join(format!("{attacker_hash}.json")),
        fx.catalog_origin
            .join("catalog")
            .join(format!("{victim_hash}.json")),
    )
    .unwrap();

    let report: Value = serde_json::from_str(&run_ok(&[
        "canon",
        "sync",
        "--cache",
        fx.cache.to_str().unwrap(),
        "--directory",
        &file_url(&fx.dir_origin),
        "--index",
        &file_url(&fx.catalog_origin),
        "--trust",
        &format!("{}.bpub.json", fx.root.join("catalog").display()),
        "--advisory-source",
        &file_url(&fx.ghsa),
        "--json",
    ]))
    .unwrap();
    let warnings = report["warnings"].as_array().unwrap();
    assert!(
        warnings.iter().any(|w| w
            .as_str()
            .unwrap_or("")
            .contains("embedded head does not match")),
        "{report}"
    );
    let hits: Value = serde_json::from_str(&run_ok(&[
        "canon",
        "search",
        "--cache",
        fx.cache.to_str().unwrap(),
        "--include-advised",
        "--json",
    ]))
    .unwrap();
    let matches = hits["matches"].as_array().unwrap();
    assert!(matches.iter().all(|h| h["cell"] != "forged"), "{hits}");
    let dbl = matches
        .iter()
        .find(|h| h["cell"] == "dbl")
        .expect("directory dbl");
    assert_eq!(dbl["verified_source"], "directory_unverified");
}

#[test]
fn foreign_retraction_does_not_hide_another_authors_cell() {
    let fx = build_fixture();
    let stranger = fx.root.join("stranger");
    keygen(&stranger);
    run_ok(&[
        "trust",
        "add",
        &format!("{}.bpub.json", stranger.display()),
        "--label",
        "stranger",
        "--role",
        "author",
        "--trust-dir",
        fx.trust.to_str().unwrap(),
    ]);
    let msg = fx.root.join("foreign.bmsg.json");
    run_ok(&[
        "pkg",
        "retract",
        &fx.cell_hash,
        "--severity",
        "critical",
        "--reason",
        "not mine",
        "--key",
        &format!("{}.bkey.json", stranger.display()),
        "--seq",
        "9",
        "-o",
        msg.to_str().unwrap(),
    ]);
    let adv = fx.root.join("foreign-adv");
    std::fs::create_dir_all(&adv).unwrap();
    std::fs::copy(&msg, adv.join("foreign.bmsg.json")).unwrap();
    run_ok(&[
        "canon",
        "sync",
        "--cache",
        fx.cache.to_str().unwrap(),
        "--directory",
        &file_url(&fx.dir_origin),
        "--index",
        &file_url(&fx.catalog_origin),
        "--trust",
        &format!("{}.bpub.json", fx.root.join("catalog").display()),
        "--advisory-source",
        &file_url(&fx.ghsa),
        "--advisories",
        adv.to_str().unwrap(),
        "--json",
    ]);
    let hits: Value = serde_json::from_str(&run_ok(&[
        "canon",
        "search",
        "dbl",
        "--cache",
        fx.cache.to_str().unwrap(),
        "--trust-dir",
        fx.trust.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    let dbl = hits["matches"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["cell"] == "dbl")
        .expect("dbl stays visible");
    assert_ne!(dbl["advisory_status"], "retracted");
}

#[test]
fn highest_retraction_seq_wins() {
    let fx = build_fixture();
    let newer = fx.root.join("retract2.bmsg.json");
    let replacement = "33".repeat(32);
    run_ok(&[
        "pkg",
        "retract",
        &fx.gone_hash,
        "--severity",
        "bug",
        "--reason",
        "replaced",
        "--superseded-by",
        &replacement,
        "--key",
        &format!("{}.bkey.json", fx.root.join("author").display()),
        "--seq",
        "2",
        "-o",
        newer.to_str().unwrap(),
    ]);
    let adv = fx.root.join("seq-adv");
    std::fs::create_dir_all(&adv).unwrap();
    std::fs::copy(&newer, adv.join("retract2.bmsg.json")).unwrap();
    sync_file(&fx);
    run_ok(&[
        "canon",
        "sync",
        "--cache",
        fx.cache.to_str().unwrap(),
        "--directory",
        &file_url(&fx.dir_origin),
        "--index",
        &file_url(&fx.catalog_origin),
        "--trust",
        &format!("{}.bpub.json", fx.root.join("catalog").display()),
        "--advisory-source",
        &file_url(&fx.ghsa),
        "--advisories",
        adv.to_str().unwrap(),
        "--json",
    ]);
    let inspect: Value = serde_json::from_str(&run_ok(&[
        "canon",
        "inspect",
        "gone",
        "--cache",
        fx.cache.to_str().unwrap(),
        "--trust-dir",
        fx.trust.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    assert_eq!(inspect["advisory_status"], "retracted");
    assert_eq!(inspect["superseded_by"], replacement);
}

#[test]
fn canon_help_lists_subcommands() {
    let out = run_ok(&["canon", "--help"]);
    assert!(out.contains("sync"));
    assert!(out.contains("search"));
    let mcp = run_ok(&["mcp", "--help"]);
    assert!(mcp.contains("binaric mcp"));
}
