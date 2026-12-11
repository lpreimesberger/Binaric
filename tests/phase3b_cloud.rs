use binaric::bytecode::{compile_to_bytecode, vm_exec};
use binaric::cloud::init_cloud_demo_store;
use binaric::interp::{exec_with_resolver, HostArg, RecordingHost};
use binaric::ir::ResourceId;
use binaric::llvm::compile_to_native;
use binaric::store::Store;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("binaric_p3b_{name}_{}_{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn format_cloud_combined(stdout: &[String], http_response: Option<&(i64, String)>) -> String {
    let mut lines = stdout.to_vec();
    if let Some((status, body)) = http_response {
        lines.push(format!("HTTP {status}"));
        lines.push(body.clone());
    }
    lines.join("\n")
}

fn send_http(addr: &str, raw_req: &str) -> (String, String) {
    let mut stream = TcpStream::connect(addr).expect("failed to connect to binaric cloud serve");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(raw_req.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut raw_resp = String::new();
    stream.read_to_string(&mut raw_resp).unwrap();
    let (hdrs, body) = raw_resp
        .split_once("\r\n\r\n")
        .expect("invalid HTTP response missing CRLFCRLF");
    (hdrs.to_string(), body.to_string())
}

#[test]
fn cloud_api_handler_three_way_equivalence() {
    let tmp = TempDir::new("diff3");
    let store = Store::open(&tmp.path).unwrap();
    let hashes = init_cloud_demo_store(&store).unwrap();
    let api_prog = store.get(hashes.api_handler).unwrap();

    let image = compile_to_bytecode(&api_prog);
    let elf_path = tmp.path.join("api_handler_native");
    compile_to_native(&api_prog, &store, &elf_path).unwrap();

    let fixed_ms = 1_700_000_000_000i64;
    let mut secrets = BTreeMap::new();
    secrets.insert("API_KEY".to_string(), "s3cr3t".to_string());

    for (path, key, api_key) in [
        ("/health", "home", ""),
        ("/hit", "home", "wrong"),
        ("/hit", "home", "s3cr3t"),
    ] {
        let args = vec![
            HostArg::Cap(ResourceId::Stdout),
            HostArg::Cap(ResourceId::Kv),
            HostArg::Cap(ResourceId::Secret),
            HostArg::Cap(ResourceId::Clock),
            HostArg::Cap(ResourceId::Http),
            HostArg::Str(path.to_string()),
            HostArg::Str(key.to_string()),
            HostArg::Str(api_key.to_string()),
        ];

        let mut h_interp = RecordingHost {
            secrets: secrets.clone(),
            clock_ms: fixed_ms,
            ..Default::default()
        };
        exec_with_resolver(&api_prog, args.clone(), &mut h_interp, &store, 50_000).unwrap();
        let out_interp = format_cloud_combined(&h_interp.lines, h_interp.http_response.as_ref());

        let mut h_vm = RecordingHost {
            secrets: secrets.clone(),
            clock_ms: fixed_ms,
            ..Default::default()
        };
        vm_exec(&image, args, &mut h_vm, &store, 50_000).unwrap();
        let out_vm = format_cloud_combined(&h_vm.lines, h_vm.http_response.as_ref());

        let nat = Command::new(&elf_path)
            .args([path, key, api_key])
            .env("BINARIC_SECRET_API_KEY", "s3cr3t")
            .env("BINARIC_CLOCK_MS", fixed_ms.to_string())
            .output()
            .unwrap();
        assert!(
            nat.status.success(),
            "native ELF failed: {}",
            String::from_utf8_lossy(&nat.stderr)
        );
        let out_native = String::from_utf8_lossy(&nat.stdout)
            .trim_end_matches('\n')
            .to_string();

        assert_eq!(out_interp, out_vm, "interp vs VM mismatch on {path}");
        assert_eq!(out_interp, out_native, "interp vs ELF mismatch on {path}");
    }
}

#[test]
fn cli_cloud_audit_policy_enforcement() {
    let bin = env!("CARGO_BIN_EXE_binaric");
    let tmp = TempDir::new("cli_audit");
    let store_str = tmp.path.to_str().unwrap();

    let init = Command::new(bin)
        .args(["cloud", "init-demo", "--store", store_str])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "cloud init-demo failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let audit_ok = Command::new(bin)
        .args(["cloud", "audit", "api_handler", "--store", store_str])
        .output()
        .unwrap();
    assert!(
        audit_ok.status.success(),
        "cloud audit failed: {}",
        String::from_utf8_lossy(&audit_ok.stderr)
    );
    let audit_json: serde_json::Value = serde_json::from_slice(&audit_ok.stdout).unwrap();
    assert_eq!(audit_json["policy"], "PASS");
    assert_eq!(audit_json["subgraphs"].as_array().unwrap().len(), 4);
    assert!(audit_json["total_birc_exec_bytes"].as_u64().unwrap() > 0);

    let audit_deny_secret = Command::new(bin)
        .args([
            "cloud",
            "audit",
            "api_handler",
            "--store",
            store_str,
            "--deny",
            "secret",
        ])
        .output()
        .unwrap();
    assert!(!audit_deny_secret.status.success());
    assert!(
        String::from_utf8_lossy(&audit_deny_secret.stderr).contains("CBOM policy violation"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&audit_deny_secret.stderr)
    );

    let audit_pure_ok = Command::new(bin)
        .args([
            "cloud",
            "audit",
            "format_hit_json",
            "--store",
            store_str,
            "--allow",
            "pure",
        ])
        .output()
        .unwrap();
    assert!(
        audit_pure_ok.status.success(),
        "pure audit failed: {}",
        String::from_utf8_lossy(&audit_pure_ok.stderr)
    );

    let audit_bump_ok = Command::new(bin)
        .args([
            "cloud",
            "audit",
            "bump_counter",
            "--store",
            store_str,
            "--deny",
            "secret",
        ])
        .output()
        .unwrap();
    assert!(
        audit_bump_ok.status.success(),
        "bump_counter audit failed: {}",
        String::from_utf8_lossy(&audit_bump_ok.stderr)
    );
}

#[test]
fn cli_cloud_serve_live_http_and_headers() {
    let bin = env!("CARGO_BIN_EXE_binaric");
    let tmp = TempDir::new("cli_serve");
    let store_str = tmp.path.to_str().unwrap();

    let init = Command::new(bin)
        .args(["cloud", "init-demo", "--store", store_str])
        .output()
        .unwrap();
    assert!(init.status.success());

    let mut child = Command::new(bin)
        .args([
            "cloud",
            "serve",
            "api_handler",
            "--store",
            store_str,
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--max-requests",
            "4",
            "--secret",
            "API_KEY=s3cr3t",
            "--clock-ms",
            "1700000000000",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout = child.stdout.take().unwrap();
    let mut guard = ChildGuard(Some(child));

    let mut reader = BufReader::new(stdout);
    let mut banner = String::new();
    reader.read_line(&mut banner).unwrap();
    let addr = banner
        .trim()
        .strip_prefix("LISTENING http://")
        .unwrap_or_else(|| panic!("unexpected serve banner: {banner:?}"))
        .to_string();

    let (h1, b1) = send_http(
        &addr,
        "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(h1.starts_with("HTTP/1.1 200 OK"), "headers: {h1}");
    assert!(h1.contains("X-Binaric-Hash:"), "missing hash header: {h1}");
    assert!(
        h1.contains("X-Binaric-Effects:"),
        "missing effects header: {h1}"
    );
    assert!(
        h1.contains("X-Binaric-Exec-Us:"),
        "missing exec header: {h1}"
    );
    assert_eq!(b1, r#"{"status":"healthy"}"#);

    let (h2, b2) = send_http(
        &addr,
        "GET /hit?key=home HTTP/1.1\r\nHost: localhost\r\nX-Api-Key: wrong\r\nConnection: close\r\n\r\n",
    );
    assert!(h2.starts_with("HTTP/1.1 401 Unauthorized"), "headers: {h2}");
    assert_eq!(b2, r#"{"error":"unauthorized"}"#);

    let (h3, b3) = send_http(
        &addr,
        "GET /hit?key=home HTTP/1.1\r\nHost: localhost\r\nX-Api-Key: s3cr3t\r\nConnection: close\r\n\r\n",
    );
    assert!(h3.starts_with("HTTP/1.1 200 OK"), "headers: {h3}");
    assert_eq!(
        b3,
        r#"{"ok":true,"key":"home","hits":1,"ts":1700000000000}"#
    );

    let (h4, b4) = send_http(
        &addr,
        "GET /hit?key=home HTTP/1.1\r\nHost: localhost\r\nX-Api-Key: s3cr3t\r\nConnection: close\r\n\r\n",
    );
    assert!(h4.starts_with("HTTP/1.1 200 OK"), "headers: {h4}");
    assert_eq!(
        b4,
        r#"{"ok":true,"key":"home","hits":2,"ts":1700000000000}"#
    );

    let mut finished_child = guard.0.take().unwrap();
    let status = finished_child.wait().unwrap();
    assert!(status.success(), "serve did not exit 0 cleanly");
}

#[test]
fn cli_cloud_demo_passes() {
    let bin = env!("CARGO_BIN_EXE_binaric");
    let out = Command::new(bin).args(["cloud", "demo"]).output().unwrap();
    assert!(
        out.status.success(),
        "cloud demo failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("PASS"), "unexpected demo stdout: {stdout}");
}
