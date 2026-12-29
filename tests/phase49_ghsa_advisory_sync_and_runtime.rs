//! GHSA advisory sync, bundle advisory verification, and non-blocking runtime "UPDATE ME"
//! warnings. All network tests use a local loopback server (zero external calls).

use binaric::advisory::{
    parse_release_version, sign_payload, version_is_affected, RuntimeAdvisory, RuntimeComponent,
    Severity, TargetOs,
};
use binaric::advisory_sync::{
    extract_envelopes_from_markdown, format_markdown_block, parse_ghsa_feed,
};
use binaric::bundle::load_key_file;
use binaric::msg::SigningKey;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

const BIN: &str = env!("CARGO_BIN_EXE_binaric");

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "binaric-phase49-{label}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_bin(cwd: &Path, envs: &[(&str, &str)], args: &[&str]) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(cwd)
        .args(args)
        .env("BINARIC_NO_UPDATE_CHECK", "1")
        .env_remove("BINARIC_RUNTIME_ADVISORY_URL")
        .env_remove("BINARIC_ADVISORY_CACHE")
        .env_remove("BINARIC_TRUST_DIR");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("run binaric")
}

fn run_ok(cwd: &Path, envs: &[(&str, &str)], args: &[&str]) -> String {
    let out = run_bin(cwd, envs, args);
    assert!(
        out.status.success(),
        "binaric {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn gen_key(dir: &Path, prefix: &str) -> (PathBuf, PathBuf) {
    let out = dir.join(prefix);
    run_ok(
        dir,
        &[],
        &[
            "bundle",
            "keygen",
            "--alg",
            "ed25519",
            "-o",
            out.to_str().unwrap(),
        ],
    );
    (
        dir.join(format!("{prefix}.bkey.json")),
        dir.join(format!("{prefix}.bpub.json")),
    )
}

#[test]
fn version_parsing_and_dev_never_matches() {
    assert_eq!(parse_release_version("0.1+44"), Some((0, 1, 44)));
    assert_eq!(parse_release_version("v0.1+45"), Some((0, 1, 45)));
    assert_eq!(parse_release_version("0.1+DEV"), None);
    assert_eq!(parse_release_version("0.1.0"), None);
    assert_eq!(parse_release_version("0.1+"), None);

    assert!(version_is_affected("0.1+43", None, "0.1+44"));
    assert!(!version_is_affected("0.1+44", None, "0.1+44"));
    assert!(!version_is_affected("0.1+45", None, "0.1+44"));
    assert!(version_is_affected("0.1+10", Some("0.1+10"), "0.1+44"));
    assert!(!version_is_affected("0.1+9", Some("0.1+10"), "0.1+44"));
    assert!(!version_is_affected("0.1+DEV", None, "9.9+999"));
}

#[test]
fn markdown_extraction_and_ghsa_parser() {
    let tmp = TempDir::new("md-parse");
    let (sk_path, _pk_path) = gen_key(tmp.path(), "rel");
    let sk = SigningKey::from_key_file(&load_key_file(&sk_path).unwrap()).unwrap();
    let rt = RuntimeAdvisory {
        component: RuntimeComponent::Binaric,
        os: TargetOs::Windows,
        affected_before: "0.1+45".to_string(),
        affected_from: Some("0.1+10".to_string()),
        severity: Severity::Critical,
        affected_effects: vec!["fs".to_string()],
        title: "Windows path escape".to_string(),
        description: "Upgrade to 0.1+45.".to_string(),
        url: Some("https://github.com/lpreimesberger/Binaric/security/advisories/GHSA-1111".into()),
        seq: 1,
    };
    let env_json = sign_payload(&rt, &sk).unwrap().to_json().unwrap();
    let mut tampered: serde_json::Value = serde_json::from_str(&env_json).unwrap();
    tampered["seq"] = serde_json::json!(99);
    let md = format!(
        "Intro text\n```json\n{{\"ignored\": true}}\n```\n{}\n```binaric-msg-v1\n{}\n```\n```binaric-msg-v1\nunclosed",
        format_markdown_block(&env_json),
        tampered
    );
    let (envs, warns) = extract_envelopes_from_markdown(&md);
    assert_eq!(envs.len(), 1);
    assert_eq!(
        warns.len(),
        2,
        "expected tampered + unclosed warnings: {warns:?}"
    );

    let ghsa = serde_json::json!([
        {
            "state": "published",
            "ghsa_id": "GHSA-rt-1",
            "severity": "critical",
            "summary": "Runtime fix",
            "description": format_markdown_block(&env_json),
            "html_url": "https://github.com/lpreimesberger/Binaric/security/advisories/GHSA-rt-1",
            "vulnerabilities": [
                {
                    "package": { "name": "binaric-ui" },
                    "first_patched_version": { "identifier": "0.1+46" },
                    "vulnerable_version_range": ">= 0.1+20, < 0.1+46",
                    "os": "windows"
                },
                {
                    "package": { "name": "binaric-embed" },
                    "patched_versions": "0.1+47"
                },
                {
                    "package": { "name": "bhttpd" },
                    "first_patched_version": "0.1+6"
                }
            ]
        },
        {
            "state": "withdrawn",
            "ghsa_id": "GHSA-withdrawn",
            "severity": "critical",
            "summary": "Should be skipped",
            "description": "",
            "vulnerabilities": [
                {
                    "package": { "name": "binaric" },
                    "vulnerable_version_range": "< 9.9+99"
                }
            ]
        }
    ]);
    let parsed = parse_ghsa_feed(ghsa.to_string().as_bytes(), "github:lpreimesberger/Binaric")
        .expect("parse feed");
    assert_eq!(parsed.envelopes.len(), 1);
    assert_eq!(parsed.runtime_notices.len(), 2);
    assert_eq!(
        parsed.runtime_notices[0].component,
        RuntimeComponent::BinaricUi
    );
    assert_eq!(parsed.runtime_notices[0].os, TargetOs::Windows);
    assert_eq!(parsed.runtime_notices[0].affected_before, "0.1+46");
    assert_eq!(
        parsed.runtime_notices[0].affected_from.as_deref(),
        Some("0.1+20")
    );
    assert_eq!(
        parsed.runtime_notices[1].component,
        RuntimeComponent::BinaricEmbed
    );
    assert_eq!(parsed.runtime_notices[1].affected_before, "0.1+47");
}

#[test]
fn runtime_create_and_verify_cli() {
    let tmp = TempDir::new("rt-cli");
    let (sk, pk) = gen_key(tmp.path(), "author");
    let (other_sk, _other_pk) = gen_key(tmp.path(), "stranger");
    let adv_path = tmp.path().join("rt.bmsg.json");
    let md_path = tmp.path().join("rt.md");

    run_ok(
        tmp.path(),
        &[],
        &[
            "advisory",
            "runtime-create",
            "--component",
            "binaric",
            "--os",
            "windows",
            "--affected-before",
            "0.1+45",
            "--severity",
            "critical",
            "--effects",
            "fs",
            "--title",
            "Windows sandbox fix",
            "--description",
            "Upgrade past 0.1+44",
            "--url",
            "https://github.com/lpreimesberger/Binaric/security/advisories/GHSA-win-1",
            "--key",
            sk.to_str().unwrap(),
            "--seq",
            "1",
            "-o",
            adv_path.to_str().unwrap(),
        ],
    );
    run_ok(
        tmp.path(),
        &[],
        &[
            "advisory",
            "runtime-create",
            "--component",
            "binaric",
            "--affected-before",
            "0.1+45",
            "--severity",
            "security",
            "--title",
            "Markdown wrap",
            "--description",
            "Ready for GHSA",
            "--key",
            sk.to_str().unwrap(),
            "--seq",
            "2",
            "--markdown",
            "-o",
            md_path.to_str().unwrap(),
        ],
    );
    let md = fs::read_to_string(&md_path).unwrap();
    assert!(md.starts_with("```binaric-msg-v1\n") && md.trim_end().ends_with("```"));

    let out = run_ok(
        tmp.path(),
        &[],
        &[
            "advisory",
            "verify",
            adv_path.to_str().unwrap(),
            "--trust",
            pk.to_str().unwrap(),
            "--json",
        ],
    );
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["kind"], "runtime_advisory");
    assert_eq!(v["trusted"], true);

    let untrusted = run_bin(
        tmp.path(),
        &[],
        &[
            "advisory",
            "verify",
            adv_path.to_str().unwrap(),
            "--trust",
            other_sk
                .with_extension("")
                .with_file_name("stranger.bpub.json")
                .to_str()
                .unwrap(),
        ],
    );
    assert!(!untrusted.status.success());
}

#[test]
fn end_to_end_ghsa_sync_etag_bundle_verify_run_and_runtime_scream() {
    let tmp = TempDir::new("e2e");
    let (sk, pk) = gen_key(tmp.path(), "author");
    let cache = tmp.path().join("cache");
    let store = tmp.path().join("store");

    let old_src = tmp.path().join("old.sexpr");
    let new_src = tmp.path().join("new.sexpr");
    fs::write(
        &old_src,
        "(program [] ((%x i64)) -> (i64) (results (prim add %x 1)))",
    )
    .unwrap();
    fs::write(
        &new_src,
        "(program [] ((%x i64)) -> (i64) (results (prim add %x 2)))",
    )
    .unwrap();

    let put_old = run_ok(
        tmp.path(),
        &[],
        &[
            "store",
            "put",
            old_src.to_str().unwrap(),
            "--name",
            "app",
            "--store",
            store.to_str().unwrap(),
        ],
    );
    let extract_hash = |s: &str| {
        s.split(|c: char| !c.is_ascii_hexdigit())
            .find(|tok| tok.len() == 64)
            .unwrap_or_else(|| panic!("no 64-hex hash in:\n{s}"))
            .to_ascii_lowercase()
    };
    let old_hash = extract_hash(&put_old);
    let old_unsigned = tmp.path().join("old.unsigned.bnr");
    let old_bnr = tmp.path().join("old.bnr");
    run_ok(
        tmp.path(),
        &[],
        &[
            "store",
            "export",
            "app",
            "-o",
            old_unsigned.to_str().unwrap(),
            "--store",
            store.to_str().unwrap(),
        ],
    );
    run_ok(
        tmp.path(),
        &[],
        &[
            "bundle",
            "sign",
            old_unsigned.to_str().unwrap(),
            "--key",
            sk.to_str().unwrap(),
            "-o",
            old_bnr.to_str().unwrap(),
        ],
    );

    let put_new = run_ok(
        tmp.path(),
        &[],
        &[
            "store",
            "put",
            new_src.to_str().unwrap(),
            "--name",
            "fixed",
            "--store",
            store.to_str().unwrap(),
        ],
    );
    let new_hash = extract_hash(&put_new);
    let new_unsigned = tmp.path().join("new.unsigned.bnr");
    let new_bnr = tmp.path().join("new.bnr");
    run_ok(
        tmp.path(),
        &[],
        &[
            "store",
            "export",
            "fixed",
            "-o",
            new_unsigned.to_str().unwrap(),
            "--store",
            store.to_str().unwrap(),
        ],
    );
    run_ok(
        tmp.path(),
        &[],
        &[
            "bundle",
            "sign",
            new_unsigned.to_str().unwrap(),
            "--key",
            sk.to_str().unwrap(),
            "-o",
            new_bnr.to_str().unwrap(),
        ],
    );

    let retract_path = tmp.path().join("retract.bmsg.json");
    run_ok(
        tmp.path(),
        &[],
        &[
            "pkg",
            "retract",
            &old_hash,
            "--severity",
            "security",
            "--reason",
            "TLS accept loop exits on EAGAIN",
            "--superseded-by",
            &new_hash,
            "--key",
            sk.to_str().unwrap(),
            "--seq",
            "1",
            "-o",
            retract_path.to_str().unwrap(),
        ],
    );
    let rt_path = tmp.path().join("rt.bmsg.json");
    run_ok(
        tmp.path(),
        &[],
        &[
            "advisory",
            "runtime-create",
            "--component",
            "binaric",
            "--os",
            "any",
            "--affected-before",
            "0.1+45",
            "--severity",
            "critical",
            "--title",
            "Upgrade runtime now",
            "--description",
            "Fix shipped in 0.1+45",
            "--url",
            "https://github.com/lpreimesberger/Binaric/security/advisories/GHSA-9999",
            "--key",
            sk.to_str().unwrap(),
            "--seq",
            "1",
            "-o",
            rt_path.to_str().unwrap(),
        ],
    );
    let retract_json = fs::read_to_string(&retract_path).unwrap();
    let rt_json = fs::read_to_string(&rt_path).unwrap();
    let feed = serde_json::json!([
        {
            "state": "published",
            "ghsa_id": "GHSA-test-1",
            "severity": "critical",
            "summary": "bhttpd + runtime advisory",
            "description": format!(
                "Details\n\n{}\n\n{}",
                format_markdown_block(&retract_json),
                format_markdown_block(&rt_json)
            ),
            "html_url": "https://github.com/lpreimesberger/Binaric/security/advisories/GHSA-test-1",
            "vulnerabilities": []
        },
        {
            "state": "published",
            "ghsa_id": "GHSA-win-ui",
            "severity": "high",
            "summary": "Windows UI fix",
            "description": "Windows-only issue in binaric-ui.",
            "html_url": "https://github.com/lpreimesberger/Binaric/security/advisories/GHSA-win-ui",
            "vulnerabilities": [
                {
                    "package": { "name": "binaric-ui" },
                    "first_patched_version": { "identifier": "0.1+46" },
                    "os": "windows"
                }
            ]
        },
        {
            "state": "withdrawn",
            "ghsa_id": "GHSA-skip",
            "severity": "critical",
            "summary": "Withdrawn",
            "description": "",
            "vulnerabilities": [
                { "package": { "name": "binaric" }, "vulnerable_version_range": "< 9.9+99" }
            ]
        }
    ]);
    let body = feed.to_string();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let mut reqs = Vec::new();
        for i in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            reqs.push(String::from_utf8_lossy(&buf[..n]).to_string());
            if i == 0 {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nETag: \"ghsa-1\"\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).unwrap();
            } else {
                stream
                    .write_all(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\n\r\n")
                    .unwrap();
            }
        }
        reqs
    });

    let source = format!("http://127.0.0.1:{port}/advisories");
    let sync1 = run_ok(
        tmp.path(),
        &[],
        &[
            "advisory",
            "sync",
            "--source",
            &source,
            "--cache",
            cache.to_str().unwrap(),
            "--json",
        ],
    );
    let s1: serde_json::Value = serde_json::from_str(&sync1).unwrap();
    assert_eq!(s1["total_envelopes_written"], 2);
    assert_eq!(s1["total_runtime_notices"], 1);
    assert_eq!(s1["sources"][0]["not_modified"], false);

    let sync2 = run_ok(
        tmp.path(),
        &[],
        &[
            "advisory",
            "sync",
            "--source",
            &source,
            "--cache",
            cache.to_str().unwrap(),
            "--json",
        ],
    );
    let s2: serde_json::Value = serde_json::from_str(&sync2).unwrap();
    assert_eq!(s2["sources"][0]["not_modified"], true);
    let reqs = server.join().unwrap();
    assert!(
        reqs[1].contains("If-None-Match: \"ghsa-1\"\r\n"),
        "expected If-None-Match header:\n{}",
        reqs[1]
    );

    // `bundle verify --use-advisory-cache` blocks retracted bundle and accepts fixed bundle.
    let cache_env = [("BINARIC_ADVISORY_CACHE", cache.to_str().unwrap())];
    let verify_old = run_bin(
        tmp.path(),
        &cache_env,
        &[
            "bundle",
            "verify",
            old_bnr.to_str().unwrap(),
            "--trust",
            pk.to_str().unwrap(),
            "--use-advisory-cache",
        ],
    );
    assert!(
        !verify_old.status.success(),
        "expected retracted bundle to fail verify"
    );
    let verify_err = String::from_utf8_lossy(&verify_old.stderr);
    assert!(
        verify_err.contains("TLS accept loop exits on EAGAIN"),
        "{verify_err}"
    );

    run_ok(
        tmp.path(),
        &cache_env,
        &[
            "bundle",
            "verify",
            new_bnr.to_str().unwrap(),
            "--trust",
            pk.to_str().unwrap(),
            "--use-advisory-cache",
        ],
    );

    // `binaric run --use-advisory-cache` warns on stderr and still exits 0 (never blocks).
    let run_old = run_bin(
        tmp.path(),
        &cache_env,
        &[
            "run",
            old_bnr.to_str().unwrap(),
            "--trust",
            pk.to_str().unwrap(),
            "--use-advisory-cache",
            "41",
        ],
    );
    assert!(run_old.status.success(), "run must warn only, never block");
    let run_err = String::from_utf8_lossy(&run_old.stderr);
    assert!(
        run_err.contains("TLS accept loop exits on EAGAIN"),
        "{run_err}"
    );
    assert!(run_err.contains("results=[I64(42)]"), "{run_err}");

    // `advisory check-runtime`: always exits 0, screams for affected versions/OSes only.
    let rt_old = run_bin(
        tmp.path(),
        &[],
        &[
            "advisory",
            "check-runtime",
            "--version",
            "0.1+43",
            "--cache",
            cache.to_str().unwrap(),
            "--trust",
            pk.to_str().unwrap(),
        ],
    );
    assert!(rt_old.status.success());
    let rt_old_err = String::from_utf8_lossy(&rt_old.stderr);
    assert!(rt_old_err.contains("UPDATE REQUIRED"), "{rt_old_err}");
    assert!(rt_old_err.contains("signed, trusted"), "{rt_old_err}");
    assert!(rt_old_err.contains("fixed in 0.1+45"), "{rt_old_err}");
    assert!(rt_old_err.contains("Microsoft Store"), "{rt_old_err}");

    let rt_ok = run_ok(
        tmp.path(),
        &[],
        &[
            "advisory",
            "check-runtime",
            "--version",
            "0.1+45",
            "--cache",
            cache.to_str().unwrap(),
        ],
    );
    assert!(rt_ok.contains("no matching runtime advisories"), "{rt_ok}");

    let ui_win = run_bin(
        tmp.path(),
        &[],
        &[
            "advisory",
            "check-runtime",
            "--component",
            "binaric-ui",
            "--os",
            "windows",
            "--version",
            "0.1+44",
            "--cache",
            cache.to_str().unwrap(),
        ],
    );
    assert!(ui_win.status.success());
    let ui_win_err = String::from_utf8_lossy(&ui_win.stderr);
    assert!(ui_win_err.contains("fixed in 0.1+46"), "{ui_win_err}");

    let ui_linux = run_ok(
        tmp.path(),
        &[],
        &[
            "advisory",
            "check-runtime",
            "--component",
            "binaric-ui",
            "--os",
            "linux",
            "--version",
            "0.1+44",
            "--cache",
            cache.to_str().unwrap(),
        ],
    );
    assert!(
        ui_linux.contains("no matching runtime advisories"),
        "{ui_linux}"
    );
}
