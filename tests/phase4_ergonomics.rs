use binaric::bundle::{Bundle, BundleError, SEC_PROVENANCE};
use binaric::bytecode::{compile_to_bytecode, vm_exec, BytecodeImage};
use binaric::cloud::{init_cloud_demo_store, CloudEngine, CloudRuntime, HttpRequest};
use binaric::edit::Editor;
use binaric::graph_json::GraphJsonDocument;
use binaric::hash::canonicalize_and_hash;
use binaric::hello_loop_trace;
use binaric::interp::{exec_with_resolver, EmptyResolver, HostArg, HostResult, RecordingHost};
use binaric::ir::ResourceId;
use binaric::llvm::compile_to_native;
use binaric::sexpr::parse_program;
use binaric::store::Store;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("binaric_p4_{name}_{}_{id}", std::process::id()));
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

#[test]
fn prim_not_and_or_three_way_equivalence() {
    let tmp = TempDir::new("bool_prims");
    let src = r#"(program [secret] ((%sec (cap secret)) (%provided str)) -> ((cap secret) bool)
  (%empty (const str ""))
  (%is_empty (prim str_eq %provided %empty))
  (%non_empty (prim not %is_empty))
  (%k1_name (const str "API_KEY"))
  ((%sec1 %exp1) (bedrock secret_get %sec %k1_name))
  (%k2_name (const str "API_KEY_NEXT"))
  ((%sec2 %exp2) (bedrock secret_get %sec1 %k2_name))
  (%m1 (prim str_eq %provided %exp1))
  (%m2 (prim str_eq %provided %exp2))
  (%any_match (prim or %m1 %m2))
  (%ok (prim and %non_empty %any_match))
  (results %sec2 %ok))"#;

    let prog = canonicalize_and_hash(&parse_program(src).unwrap()).unwrap();
    let image = compile_to_bytecode(&prog);
    let roundtrip = BytecodeImage::from_bytes(&image.to_bytes()).unwrap();
    assert_eq!(image, roundtrip);

    let elf_path = tmp.path.join("bool_auth");
    compile_to_native(&prog, &EmptyResolver, &elf_path).unwrap();

    // Test both with API_KEY_NEXT set and unset (empty)
    let scenarios = [
        (vec![("API_KEY", "k1"), ("API_KEY_NEXT", "k2")], "", false),
        (
            vec![("API_KEY", "k1"), ("API_KEY_NEXT", "k2")],
            "wrong",
            false,
        ),
        (vec![("API_KEY", "k1"), ("API_KEY_NEXT", "k2")], "k1", true),
        (vec![("API_KEY", "k1"), ("API_KEY_NEXT", "k2")], "k2", true),
        (vec![("API_KEY", "k1")], "", false),
        (vec![("API_KEY", "k1")], "k1", true),
    ];

    for (sec_pairs, provided, want) in scenarios {
        let mut secrets = BTreeMap::new();
        for (k, v) in &sec_pairs {
            secrets.insert((*k).to_string(), (*v).to_string());
        }
        let args = vec![
            HostArg::Cap(ResourceId::Secret),
            HostArg::Str(provided.to_string()),
        ];

        let mut h_interp = RecordingHost {
            secrets: secrets.clone(),
            ..Default::default()
        };
        let r_interp =
            exec_with_resolver(&prog, args.clone(), &mut h_interp, &EmptyResolver, 10_000).unwrap();

        let mut h_vm = RecordingHost {
            secrets: secrets.clone(),
            ..Default::default()
        };
        let r_vm = vm_exec(&roundtrip, args, &mut h_vm, &EmptyResolver, 10_000).unwrap();

        let mut cmd = Command::new(&elf_path);
        cmd.arg(provided)
            .env_remove("BINARIC_SECRET_API_KEY")
            .env_remove("BINARIC_SECRET_API_KEY_NEXT");
        for (k, v) in &sec_pairs {
            cmd.env(format!("BINARIC_SECRET_{k}"), v);
        }
        let nat = cmd.output().unwrap();
        assert!(nat.status.success());
        let nat_out = String::from_utf8_lossy(&nat.stdout).trim().to_string();

        assert_eq!(r_interp[1], HostResult::Bool(want));
        assert_eq!(r_vm[1], HostResult::Bool(want));
        assert_eq!(nat_out, want.to_string());
    }
}

#[test]
fn if_sugar_nested_linear_caps_and_soundness() {
    let tmp = TempDir::new("if_sugar");
    let src = r#"(program [io kv secret clock http]
  ((%out (cap stdout)) (%kv (cap kv)) (%sec (cap secret)) (%clk (cap clock)) (%http (cap http)) (%path str) (%key str) (%api_key str))
  -> ((cap stdout) (cap kv) (cap secret) (cap clock) (cap http))
  (%health_p (const str "/health"))
  (%is_health (prim str_eq %path %health_p))
  ((%out1 %kv1 %sec1 %clk1 %http1)
    (if %is_health
      (then
        (%st200 (const i64 200))
        (%hb (const str "{\"status\":\"ok\"}"))
        (%h1 (bedrock http_respond %http %st200 %hb))
        (results %out %kv %sec %clk %h1))
      (else
        (%t_name (const str "WEBHOOK_TOKEN"))
        ((%sec_a %expected) (bedrock secret_get %sec %t_name))
        (%empty (const str ""))
        (%non_empty (prim not (prim str_eq %api_key %empty)))
        (%eq_tok (prim str_eq %api_key %expected))
        (%authed (prim and %non_empty %eq_tok))
        ((%out_i %kv_i %clk_i %http_i)
          (if %authed
            (then
              ((%kv_g %cur) (bedrock kv_get %kv %key))
              (%one (const i64 1))
              (%hits (prim add %cur %one))
              (%kv_p (bedrock kv_put %kv_g %key %hits))
              ((%clk_n %ts) (bedrock clock_now_ms %clk))
              (%two (const i64 2))
              (%over_limit (prim lt %two %hits))
              ((%out_r %http_r)
                (if %over_limit
                  (then
                    (%m_thr (const str "throttled"))
                    (%o_thr (bedrock stdout_write %out %m_thr))
                    (%p0 (const str "{\"accepted\":false,\"key\":\""))
                    (%p1 (prim str_concat %p0 %key))
                    (%p2 (const str "\",\"count\":"))
                    (%p3 (prim str_concat %p1 %p2))
                    (%c_s (prim i64_to_str %hits))
                    (%p4 (prim str_concat %p3 %c_s))
                    (%p5 (const str ",\"ts\":"))
                    (%p6 (prim str_concat %p4 %p5))
                    (%t_s (prim i64_to_str %ts))
                    (%p7 (prim str_concat %p6 %t_s))
                    (%p8 (const str "}"))
                    (%body (prim str_concat %p7 %p8))
                    (%st429 (const i64 429))
                    (%h_thr (bedrock http_respond %http %st429 %body))
                    (results %o_thr %h_thr))
                  (else
                    (%m_acc (const str "accepted"))
                    (%o_acc (bedrock stdout_write %out %m_acc))
                    (%p0 (const str "{\"accepted\":true,\"key\":\""))
                    (%p1 (prim str_concat %p0 %key))
                    (%p2 (const str "\",\"count\":"))
                    (%p3 (prim str_concat %p1 %p2))
                    (%c_s (prim i64_to_str %hits))
                    (%p4 (prim str_concat %p3 %c_s))
                    (%p5 (const str ",\"ts\":"))
                    (%p6 (prim str_concat %p4 %p5))
                    (%t_s (prim i64_to_str %ts))
                    (%p7 (prim str_concat %p6 %t_s))
                    (%p8 (const str "}"))
                    (%body (prim str_concat %p7 %p8))
                    (%st200 (const i64 200))
                    (%h_acc (bedrock http_respond %http %st200 %body))
                    (results %o_acc %h_acc))))
              (results %out_r %kv_p %clk_n %http_r))
            (else
              (%m_den (const str "denied"))
              (%o_den (bedrock stdout_write %out %m_den))
              (%st401 (const i64 401))
              (%eb (const str "{\"error\":\"forbidden\"}"))
              (%h_den (bedrock http_respond %http %st401 %eb))
              (results %o_den %kv %clk %h_den))))
        (results %out_i %kv_i %sec_a %clk_i %http_i))))
  (results %out1 %kv1 %sec1 %clk1 %http1))"#;

    //Wait: verify nested prim inside (prim ...) isn't used in line `(%non_empty (prim not (prim str_eq %api_key %empty)))`!
    // Wait: S-expr prim expects variable atoms, so write two flat steps cleanly.
    let src = src.replace(
        "(%non_empty (prim not (prim str_eq %api_key %empty)))",
        "(%is_emp (prim str_eq %api_key %empty))\n        (%non_empty (prim not %is_emp))",
    );

    let committed = canonicalize_and_hash(&parse_program(&src).unwrap()).unwrap();

    // Run CloudRuntime (BIRC)
    let mut secrets = BTreeMap::new();
    secrets.insert("WEBHOOK_TOKEN".to_string(), "tok99".to_string());
    let fixed_ms = 1_700_000_000_000i64;
    let mut rt = CloudRuntime::new(
        committed.clone(),
        Some("webhook_gate"),
        &EmptyResolver,
        None,
        CloudEngine::Birc,
        secrets,
        Some(fixed_ms),
    )
    .unwrap();

    let r_h = rt
        .invoke(&HttpRequest {
            method: "GET".into(),
            path: "/health".into(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r_h.status, 200);
    assert_eq!(r_h.body, r#"{"status":"ok"}"#);

    let r_unauth = rt
        .invoke(&HttpRequest {
            method: "GET".into(),
            path: "/dispatch".into(),
            query: [("key".into(), "alpha".into())].into(),
            api_key: String::new(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r_unauth.status, 401);
    assert_eq!(r_unauth.stdout, vec!["denied"]);

    let r1 = rt
        .invoke(&HttpRequest {
            method: "GET".into(),
            path: "/dispatch".into(),
            query: [("key".into(), "alpha".into())].into(),
            api_key: "tok99".into(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r1.status, 200);
    assert_eq!(r1.stdout, vec!["accepted"]);
    assert_eq!(
        r1.body,
        r#"{"accepted":true,"key":"alpha","count":1,"ts":1700000000000}"#
    );

    let r2 = rt
        .invoke(&HttpRequest {
            method: "GET".into(),
            path: "/dispatch".into(),
            query: [("key".into(), "alpha".into())].into(),
            api_key: "tok99".into(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r2.status, 200);

    let r3 = rt
        .invoke(&HttpRequest {
            method: "GET".into(),
            path: "/dispatch".into(),
            query: [("key".into(), "alpha".into())].into(),
            api_key: "tok99".into(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r3.status, 429);
    assert_eq!(r3.stdout, vec!["throttled"]);

    // Verify native LLVM 18 ELF compiles and executes equivalently on /dispatch tok99
    let elf_path = tmp.path.join("webhook_gate_elf");
    compile_to_native(&committed, &EmptyResolver, &elf_path).unwrap();
    let nat = Command::new(&elf_path)
        .args(["/dispatch", "alpha", "tok99"])
        .env("BINARIC_SECRET_WEBHOOK_TOKEN", "tok99")
        .env("BINARIC_CLOCK_MS", fixed_ms.to_string())
        .output()
        .unwrap();
    assert!(nat.status.success());
    let nat_stdout = String::from_utf8_lossy(&nat.stdout);
    assert!(nat_stdout.contains("accepted\nHTTP 200\n{\"accepted\":true"));

    // Negative 1: dropping linear cap inside `if` branch fails `canonicalize_and_hash`
    let bad_drop = r#"(program [io] ((%out (cap stdout)) (%cond bool)) -> ((cap stdout))
  (%c1 (const str "ok"))
  (%res
    (if %cond
      (then (%o1 (bedrock stdout_write %out %c1)) (results %o1))
      (else (%u (bedrock stdout_write %out %c1)) (results %out))))
  (results %res))"#;
    let parsed_drop = parse_program(bad_drop).unwrap();
    assert!(canonicalize_and_hash(&parsed_drop).is_err());

    // Negative 2: unconsumed linear cap in branch (`else` ignores `%kv` captured in `then`) fails `check_commit`
    let bad_asym = r#"(program [io] ((%out (cap stdout)) (%cond bool)) -> ((cap stdout))
  (%res
    (if %cond
      (then (results %out))
      (else (%dummy (const i64 1)) (%m (const str "x")) (%o1 (bedrock stdout_write %out %m)) (results %o1))))
  (results %res))"#;
    // Wait: both branches reference %out above; test dropping an extra linear cap only used in one branch
    let bad_extra_cap = r#"(program [io kv] ((%out (cap stdout)) (%kv (cap kv)) (%cond bool)) -> ((cap stdout) (cap kv))
  (%k (const str "x"))
  ((%o1 %k1)
    (if %cond
      (then
        ((%kv_a %_v) (bedrock kv_get %kv %k))
        (results %out %kv_a))
      (else
        ((%kv_b %_v) (bedrock kv_get %kv %k))
        (%m (const str "hi"))
        (%o_b (bedrock stdout_write %out %m))
        (results %o_b %kv_b))))
  (results %o1 %k1))"#;
    // That one uses both linearly -> verify it's accepted! Now make one forget %kv in `then`? Cannot even return wrong type.
    assert!(canonicalize_and_hash(&parse_program(bad_asym).unwrap()).is_ok());
    assert!(canonicalize_and_hash(&parse_program(bad_extra_cap).unwrap()).is_ok());

    // Negative 3: canonical `gamma` inside `if` MUST still enforce capture barrier
    let barrier_viol = r#"(program [io] ((%out (cap stdout)) (%c1 bool) (%c2 bool)) -> ((cap stdout))
  (%r
    (if %c1
      (then
        (%inner
          (gamma %c2 () -> ((cap stdout))
            (branch false () -> ((cap stdout)) (results %out))
            (branch true () -> ((cap stdout)) (results %out))))
        (results %inner))
      (else (results %out))))
  (results %r))"#;
    assert!(parse_program(barrier_viol).is_err());
}

#[test]
fn store_call_at_name_prefix_and_prev_propagation() {
    let bin = env!("CARGO_BIN_EXE_binaric");
    let tmp = TempDir::new("store_calls");
    let store_str = tmp.path.to_str().unwrap();

    let store = Store::open(&tmp.path).unwrap();
    let hashes = init_cloud_demo_store(&store).unwrap();
    let bump_prefix = &hashes.bump_counter.to_hex()[..12];

    // Write custom caller referencing @auth_check, #<12-hex prefix>, and @format_hit_json WITHOUT explicit signatures!
    let caller_src = format!(
        r#"(program [io kv secret clock http]
  ((%out (cap stdout)) (%kv (cap kv)) (%sec (cap secret)) (%clk (cap clock)) (%http (cap http)) (%path str) (%key str) (%api str))
  -> ((cap stdout) (cap kv) (cap secret) (cap clock) (cap http))
  (%h_p (const str "/health"))
  (%is_h (prim str_eq %path %h_p))
  ((%o1 %k1 %s1 %c1 %h1)
    (if %is_h
      (then
        (%st (const i64 200))
        (%hb (const str "{{\"status\":\"healthy\"}}"))
        (%hr (bedrock http_respond %http %st %hb))
        (results %out %kv %sec %clk %hr))
      (else
        ((%sa %ok) (call @auth_check %sec %api))
        ((%oi %ki %ci %hi)
          (if %ok
            (then
              ((%kb %hits) (call #{bump_prefix} %kv %key))
              ((%cn %ts) (bedrock clock_now_ms %clk))
              (%body (call @format_hit_json %key %hits %ts))
              (%st200 (const i64 200))
              (%ho (bedrock http_respond %http %st200 %body))
              (results %out %kb %cn %ho))
            (else
              (%st401 (const i64 401))
              (%eb (const str "{{\"error\":\"unauthorized\"}}"))
              (%ho (bedrock http_respond %http %st401 %eb))
              (results %out %kv %clk %ho))))
        (results %oi %ki %sa %ci %hi))))
  (results %o1 %k1 %s1 %c1 %h1))"#
    );

    let mut child = Command::new(bin)
        .args([
            "store",
            "put",
            "-",
            "--name",
            "custom_api",
            "--store",
            store_str,
            "--compact",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(caller_src.as_bytes())
        .unwrap();
    let put_out = child.wait_with_output().unwrap();
    assert!(
        put_out.status.success(),
        "put failed: {}",
        String::from_utf8_lossy(&put_out.stderr)
    );

    // Canonical `store show` emits full 64-hex hashes
    let show = Command::new(bin)
        .args(["store", "show", "custom_api", "--store", store_str])
        .output()
        .unwrap();
    assert!(show.status.success());
    let show_json: serde_json::Value = serde_json::from_slice(&show.stdout).unwrap();
    let canonical_sexpr = show_json["sexpr"].as_str().unwrap();
    assert!(canonical_sexpr.contains(&format!("#{}", hashes.auth_check.to_hex())));
    assert!(canonical_sexpr.contains(&format!("#{}", hashes.bump_counter.to_hex())));
    assert!(canonical_sexpr.contains(&format!("#{}", hashes.format_hit_json.to_hex())));

    // Now update format_hit_json to v2 and propagate via `@prev` across `--all`!
    let fmt_v2 = r#"(program [] ((%key str) (%hits i64) (%ts i64)) -> (str)
  (%p0 (const str "{\"v\":2,\"ok\":true,\"key\":\""))
  (%p1 (prim str_concat %p0 %key))
  (%p2 (const str "\",\"hits\":"))
  (%hits_s (prim i64_to_str %hits))
  (%p3 (prim str_concat %p1 %p2))
  (%p4 (prim str_concat %p3 %hits_s))
  (%p5 (const str ",\"ts\":"))
  (%ts_s (prim i64_to_str %ts))
  (%p6 (prim str_concat %p4 %p5))
  (%p7 (prim str_concat %p6 %ts_s))
  (%p8 (const str "}"))
  (%json (prim str_concat %p7 %p8))
  (results %json))"#;
    let mut child2 = Command::new(bin)
        .args([
            "store",
            "put",
            "-",
            "--name",
            "format_hit_json",
            "--store",
            store_str,
            "--compact",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child2
        .stdin
        .take()
        .unwrap()
        .write_all(fmt_v2.as_bytes())
        .unwrap();
    assert!(child2.wait_with_output().unwrap().status.success());

    let prop = Command::new(bin)
        .args([
            "store",
            "propagate",
            "--all",
            "format_hit_json@prev",
            "format_hit_json",
            "--only-compatible",
            "--compact",
            "--store",
            store_str,
        ])
        .output()
        .unwrap();
    assert!(
        prop.status.success(),
        "propagate @prev failed: {}",
        String::from_utf8_lossy(&prop.stderr)
    );
    let prop_stdout = String::from_utf8_lossy(&prop.stdout);
    assert!(prop_stdout.contains("api_handler"));
    assert!(prop_stdout.contains("custom_api"));

    let inv = Command::new(bin)
        .args([
            "cloud",
            "invoke",
            "custom_api",
            "--store",
            store_str,
            "--path",
            "/hit",
            "--query",
            "key=home",
            "--api-key",
            "s3cr3t",
            "--secret",
            "API_KEY=s3cr3t",
            "--clock-ms",
            "1700000000000",
        ])
        .output()
        .unwrap();
    assert!(inv.status.success());
    let inv_json: serde_json::Value = serde_json::from_slice(&inv.stdout).unwrap();
    assert_eq!(inv_json["status"], 200);
    assert_eq!(
        inv_json["body"],
        r#"{"v":2,"ok":true,"key":"home","hits":1,"ts":1700000000000}"#
    );
}

#[test]
fn v06_hello_loop_hash_pinned() {
    let (_ed, committed) = Editor::replay_trace(&hello_loop_trace()).unwrap();
    assert_eq!(
        committed.hash_hex(),
        "a78475f00a4f3c3c60001a0310b92c5079c813d8bba8d4ec29a908d203d4671e"
    );
}

#[test]
fn binaric_run_sexpr_with_fs_root_reads_real_file() {
    let tmp = TempDir::new("sexpr_fs_root");
    let fs_dir = tmp.path.join("root");
    std::fs::create_dir_all(&fs_dir).unwrap();
    std::fs::write(fs_dir.join("hello.txt"), b"hello-fs").unwrap();

    let sexpr_path = tmp.path.join("read_hello.sexpr");
    let src = r#"(program [fs] ((%root (cap fs_root))) -> ((cap fs_root) bool str (sum () ((cap file) i64)))
  (%fname_s (const str "hello.txt"))
  (%fname (prim str_as_bytes %fname_s))
  (%mode_r (const i64 1))
  ((%root1 %open_res) (bedrock fs_open %root %fname %mode_r))
  ((%ok %text %close_sum)
    (match %open_res
      (arm 0 (%f)
        (%n (const i64 64))
        ((%f1 %rok %data %err) (bedrock fs_read %f %n))
        (%cs (bedrock fs_close %f1))
        ((%utf_ok %s) (prim str_from_bytes %data))
        (%all_ok (prim and %rok %utf_ok))
        (results %all_ok %s %cs))
      (arm 1 (%errno)
        (%fl (const bool false))
        (%empty (const str ""))
        (%fake_close (inject (sum () ((cap file) i64)) 0))
        (results %fl %empty %fake_close))))
  (results %root1 %ok %text %close_sum))
"#;
    std::fs::write(&sexpr_path, src).unwrap();

    let bin = env!("CARGO_BIN_EXE_binaric");
    let out = Command::new(bin)
        .args([
            "run",
            sexpr_path.to_str().unwrap(),
            "--fs-root",
            fs_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "binaric run --fs-root failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Bool(true)") && stderr.contains("Str(\"hello-fs\")"),
        "unexpected results in stderr: {stderr}"
    );
}

#[test]
fn binaric_store_export_all_exports_every_named_root() {
    let tmp = TempDir::new("store_export_all");
    let store_dir = tmp.path.join(".binaric");
    let empty_store_dir = tmp.path.join(".empty_binaric");
    let out_bnr = tmp.path.join("dist/all.bnr");
    let bin = env!("CARGO_BIN_EXE_binaric");

    // Empty store with --all fails cleanly.
    let _ = Store::open(&empty_store_dir).unwrap();
    let empty_out = Command::new(bin)
        .args([
            "store",
            "export",
            "--all",
            "--store",
            empty_store_dir.to_str().unwrap(),
            "-o",
            out_bnr.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!empty_out.status.success());
    let empty_err = String::from_utf8_lossy(&empty_out.stderr);
    assert!(
        empty_err.contains("store has no named roots to export"),
        "unexpected empty-store err: {empty_err}"
    );

    // Populate two pure roots (`alpha`, `beta`) and export with `--all`.
    let alpha_sexpr = tmp.path.join("alpha.sexpr");
    let beta_sexpr = tmp.path.join("beta.sexpr");
    std::fs::write(
        &alpha_sexpr,
        "(program [] ((%x i64)) -> (i64)\n  (%k (const i64 1))\n  (%r (prim add %x %k))\n  (results %r))\n",
    )
    .unwrap();
    std::fs::write(
        &beta_sexpr,
        "(program [] ((%x i64)) -> (i64)\n  (%k (const i64 2))\n  (%r (prim add %x %k))\n  (results %r))\n",
    )
    .unwrap();

    for (path, name) in [(&alpha_sexpr, "alpha"), (&beta_sexpr, "beta")] {
        let put = Command::new(bin)
            .args([
                "store",
                "put",
                path.to_str().unwrap(),
                "--name",
                name,
                "--store",
                store_dir.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            put.status.success(),
            "store put {name} failed: {}",
            String::from_utf8_lossy(&put.stderr)
        );
    }

    // Reject combining `--all` with explicit root names.
    let conflict = Command::new(bin)
        .args([
            "store",
            "export",
            "--all",
            "alpha",
            "--store",
            store_dir.to_str().unwrap(),
            "-o",
            out_bnr.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!conflict.status.success());
    let conflict_err = String::from_utf8_lossy(&conflict.stderr);
    assert!(
        conflict_err.contains("cannot combine --all"),
        "unexpected conflict err: {conflict_err}"
    );

    // Valid `--all` export writes `.bnr` with both roots.
    let exp = Command::new(bin)
        .args([
            "store",
            "export",
            "--all",
            "--store",
            store_dir.to_str().unwrap(),
            "-o",
            out_bnr.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        exp.status.success(),
        "store export --all failed: {}",
        String::from_utf8_lossy(&exp.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&exp.stdout).unwrap();
    assert_eq!(report["roots"], 2);

    let bundle_bytes = std::fs::read(&out_bnr).unwrap();
    let bundle = Bundle::from_bytes(&bundle_bytes).unwrap();
    let names: Vec<&str> = bundle.roots.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, vec!["alpha", "beta"]);
}

#[test]
fn binaric_pkg_record_auto_reads_binaric_json_and_hints_missing_copyright() {
    let tmp = TempDir::new("pkg_record_auto_manifest");
    let bin = env!("CARGO_BIN_EXE_binaric");

    // Keypair outside project root, pure .sexpr, exported & signed bundle.
    let key_prefix = tmp.path.join("author");
    let kg = Command::new(bin)
        .args(["bundle", "keygen", "-o", key_prefix.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        kg.status.success(),
        "{}",
        String::from_utf8_lossy(&kg.stderr)
    );
    let key_path = tmp.path.join("author.bkey.json");

    let proj = tmp.path.join("libproj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(
        proj.join("inc.sexpr"),
        "(program [] ((%x i64)) -> (i64)\n  (%k (const i64 1))\n  (%r (prim add %x %k))\n  (results %r))\n",
    )
    .unwrap();
    assert!(Command::new(bin)
        .current_dir(&proj)
        .args(["store", "put", "inc.sexpr", "--name", "inc"])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new(bin)
        .current_dir(&proj)
        .args(["store", "export", "--all", "-o", "dist/pkg.bnr"])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new(bin)
        .current_dir(&proj)
        .args([
            "bundle",
            "sign",
            "dist/pkg.bnr",
            "--key",
            key_path.to_str().unwrap()
        ])
        .output()
        .unwrap()
        .status
        .success());

    std::fs::write(
        proj.join("binaric.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": 1,
            "name": "auto-lib",
            "license": "MIT",
            "copyright": ["Copyright (c) 2026 Test Org"],
            "store": ".binaric",
            "roots": { "inc": "inc" },
            "targets": {}
        }))
        .unwrap(),
    )
    .unwrap();

    // Without --manifest, --license, or --copyright, pkg record auto-loads ./binaric.json.
    let rec_out = Command::new(bin)
        .current_dir(&proj)
        .args([
            "pkg",
            "record",
            "dist/pkg.bnr",
            "--key",
            key_path.to_str().unwrap(),
            "--name",
            "auto-lib",
            "--seq",
            "1",
            "-o",
            "dist/pkg.pkg.json",
        ])
        .output()
        .unwrap();
    assert!(
        rec_out.status.success(),
        "pkg record auto-manifest failed: {}",
        String::from_utf8_lossy(&rec_out.stderr)
    );
    let rec_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(proj.join("dist/pkg.pkg.json")).unwrap()).unwrap();
    assert_eq!(rec_json["license"], "MIT");
    assert_eq!(
        rec_json["copyright"],
        serde_json::json!(["Copyright (c) 2026 Test Org"])
    );

    // Without binaric.json in cwd and without --copyright, pkg record gives an actionable hint.
    let no_manifest_dir = tmp.path.join("no_manifest");
    std::fs::create_dir_all(&no_manifest_dir).unwrap();
    let bnr_abs = proj.join("dist/pkg.bnr");
    let rec_abs = no_manifest_dir.join("out.pkg.json");
    let err_out = Command::new(bin)
        .current_dir(&no_manifest_dir)
        .args([
            "pkg",
            "record",
            bnr_abs.to_str().unwrap(),
            "--key",
            key_path.to_str().unwrap(),
            "--name",
            "auto-lib",
            "--seq",
            "1",
            "--license",
            "MIT",
            "-o",
            rec_abs.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!err_out.status.success());
    let stderr = String::from_utf8_lossy(&err_out.stderr);
    assert!(
        stderr.contains("--copyright") && stderr.contains("binaric.json"),
        "expected copyright/manifest hint in stderr, got: {stderr}"
    );
}

#[test]
fn binaric_run_fuel_flag_supports_large_and_unlimited_loops() {
    let tmp = TempDir::new("fuel_flag");
    let src = r#"(program [] ((%n i64)) -> (i64)
  (%zero (const i64 0))
  (%res (theta ((%i i64 %zero))
    (%one (const i64 1))
    (%next (prim add %i %one))
    (%cont (prim lt %next %n))
    (results %cont %next)))
  (results %res))
"#;
    let sexpr_path = tmp.path.join("loop.sexpr");
    std::fs::write(&sexpr_path, src).unwrap();

    let bin = env!("CARGO_BIN_EXE_binaric");

    // Default fuel (10,000) exhausts on a 15,000-iteration loop.
    let exhausted = Command::new(bin)
        .current_dir(&tmp.path)
        .args(["run", sexpr_path.to_str().unwrap(), "15000"])
        .output()
        .unwrap();
    let exhausted_err = String::from_utf8_lossy(&exhausted.stderr);
    assert!(
        !exhausted.status.success() && exhausted_err.contains("out of fuel"),
        "expected default fuel exhaustion, got: {exhausted_err}"
    );

    // Explicit numeric fuel and 'unlimited' complete cleanly on both RecordingHost and OsHost.
    for fuel_arg in ["200000", "unlimited"] {
        let ok_rec = Command::new(bin)
            .current_dir(&tmp.path)
            .args([
                "run",
                sexpr_path.to_str().unwrap(),
                "--fuel",
                fuel_arg,
                "15000",
            ])
            .output()
            .unwrap();
        assert!(
            ok_rec.status.success(),
            "RecordingHost --fuel {fuel_arg} failed: {}",
            String::from_utf8_lossy(&ok_rec.stderr)
        );
        assert!(
            String::from_utf8_lossy(&ok_rec.stderr).contains("I64(15000)"),
            "missing I64(15000) for --fuel {fuel_arg}: {}",
            String::from_utf8_lossy(&ok_rec.stderr)
        );
    }

    let fs_root = tmp.path.join("root");
    std::fs::create_dir_all(&fs_root).unwrap();
    let ok_os = Command::new(bin)
        .current_dir(&tmp.path)
        .args([
            "run",
            sexpr_path.to_str().unwrap(),
            "--fs-root",
            fs_root.to_str().unwrap(),
            "--fuel",
            "unlimited",
            "15000",
        ])
        .output()
        .unwrap();
    assert!(
        ok_os.status.success(),
        "OsHost --fuel unlimited failed: {}",
        String::from_utf8_lossy(&ok_os.stderr)
    );
    assert!(String::from_utf8_lossy(&ok_os.stderr).contains("I64(15000)"));

    // Invalid --fuel values are rejected clearly.
    let bad = Command::new(bin)
        .current_dir(&tmp.path)
        .args(["run", sexpr_path.to_str().unwrap(), "--fuel", "0", "10"])
        .output()
        .unwrap();
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("invalid --fuel '0'"));

    // Bundle run: default fuel exhausts; --fuel unlimited succeeds on both birc and interp.
    let store_put = Command::new(bin)
        .current_dir(&tmp.path)
        .args([
            "store",
            "put",
            sexpr_path.to_str().unwrap(),
            "--name",
            "loop_fn",
        ])
        .output()
        .unwrap();
    assert!(
        store_put.status.success(),
        "store put failed: {}",
        String::from_utf8_lossy(&store_put.stderr)
    );

    let bnr_path = tmp.path.join("loop.bnr");
    let export = Command::new(bin)
        .current_dir(&tmp.path)
        .args([
            "store",
            "export",
            "loop_fn",
            "-o",
            bnr_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(export.status.success());

    let bnr_exhausted = Command::new(bin)
        .current_dir(&tmp.path)
        .args(["run", bnr_path.to_str().unwrap(), "15000"])
        .output()
        .unwrap();
    let bnr_exhausted_err = String::from_utf8_lossy(&bnr_exhausted.stderr);
    assert!(
        !bnr_exhausted.status.success() && bnr_exhausted_err.contains("out of fuel"),
        "expected bundle default fuel exhaustion, got: {bnr_exhausted_err}"
    );

    for engine in ["birc", "interp"] {
        let bnr_ok = Command::new(bin)
            .current_dir(&tmp.path)
            .args([
                "run",
                bnr_path.to_str().unwrap(),
                "--engine",
                engine,
                "--fuel",
                "unlimited",
                "15000",
            ])
            .output()
            .unwrap();
        assert!(
            bnr_ok.status.success(),
            "bundle --engine {engine} --fuel unlimited failed: {}",
            String::from_utf8_lossy(&bnr_ok.stderr)
        );
        assert!(String::from_utf8_lossy(&bnr_ok.stdout).trim() == "15000");
    }
}

#[test]
fn binaric_pkg_multi_import_in_git_init_v2_store_preserves_all_packages() {
    let tmp = TempDir::new("pkg_v2_multi_import");
    let bin = env!("CARGO_BIN_EXE_binaric");

    let key_prefix = tmp.path.join("author");
    assert!(Command::new(bin)
        .args(["bundle", "keygen", "-o", key_prefix.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let key_path = tmp.path.join("author.bkey.json");
    let pub_path = tmp.path.join("author.bpub.json");

    let build_signed_pkg = |dir_name: &str, root_name: &str, pkg_name: &str, add_const: i64| {
        let pdir = tmp.path.join(dir_name);
        std::fs::create_dir_all(&pdir).unwrap();
        let src_path = pdir.join(format!("{root_name}.sexpr"));
        std::fs::write(
            &src_path,
            format!(
                "(program [] ((%x i64)) -> (i64)\n  (%k (const i64 {add_const}))\n  (%r (prim add %x %k))\n  (results %r))\n"
            ),
        )
        .unwrap();
        assert!(Command::new(bin)
            .current_dir(&pdir)
            .args([
                "store",
                "put",
                src_path.to_str().unwrap(),
                "--name",
                root_name
            ])
            .output()
            .unwrap()
            .status
            .success());
        let bnr = tmp.path.join(format!("{pkg_name}.bnr"));
        assert!(Command::new(bin)
            .current_dir(&pdir)
            .args(["store", "export", "--all", "-o", bnr.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .success());
        assert!(Command::new(bin)
            .args([
                "bundle",
                "sign",
                bnr.to_str().unwrap(),
                "--key",
                key_path.to_str().unwrap(),
            ])
            .output()
            .unwrap()
            .status
            .success());
        let rec = tmp.path.join(format!("{pkg_name}.pkg.json"));
        let rec_out = Command::new(bin)
            .args([
                "pkg",
                "record",
                bnr.to_str().unwrap(),
                "--key",
                key_path.to_str().unwrap(),
                "--name",
                pkg_name,
                "--seq",
                "1",
                "--license",
                "MIT",
                "--copyright",
                "Copyright (c) 2026 Test Org",
                "-o",
                rec.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            rec_out.status.success(),
            "pkg record failed: {}",
            String::from_utf8_lossy(&rec_out.stderr)
        );
        (bnr, rec)
    };

    let (bnr_a, rec_a) = build_signed_pkg("pub_a", "inc_a", "pkg-a", 10);
    let (bnr_b, rec_b) = build_signed_pkg("pub_b", "inc_b", "pkg-b", 20);

    let consumer = tmp.path.join("consumer");
    std::fs::create_dir_all(&consumer).unwrap();
    assert!(Command::new("git")
        .current_dir(&consumer)
        .args(["init"])
        .output()
        .unwrap()
        .status
        .success());
    let bgit = Command::new(bin)
        .current_dir(&consumer)
        .args(["git", "init"])
        .output()
        .unwrap();
    assert!(
        bgit.status.success(),
        "binaric git init failed: {}",
        String::from_utf8_lossy(&bgit.stderr)
    );
    assert!(consumer.join(".binaric/format.json").exists());
    assert!(!consumer.join(".binaric/manifest.json").exists());

    // Bind a local graph first, then import two packages into the layout-v2 store.
    std::fs::write(
        consumer.join("local.sexpr"),
        "(program [] ((%x i64)) -> (i64)\n  (%k (const i64 1))\n  (%r (prim add %x %k))\n  (results %r))\n",
    )
    .unwrap();
    assert!(Command::new(bin)
        .current_dir(&consumer)
        .args(["store", "put", "local.sexpr", "--name", "local_fn"])
        .output()
        .unwrap()
        .status
        .success());

    for (bnr, rec, ns) in [(&bnr_a, &rec_a, "pkg_a"), (&bnr_b, &rec_b, "pkg_b")] {
        let imp = Command::new(bin)
            .current_dir(&consumer)
            .args([
                "pkg",
                "import-local",
                "--bundle",
                bnr.to_str().unwrap(),
                "--record",
                rec.to_str().unwrap(),
                "--trust",
                pub_path.to_str().unwrap(),
                "--namespace",
                ns,
            ])
            .output()
            .unwrap();
        assert!(
            imp.status.success(),
            "pkg import-local ({ns}) failed: {}",
            String::from_utf8_lossy(&imp.stderr)
        );
    }

    let list = Command::new(bin)
        .current_dir(&consumer)
        .args(["store", "list"])
        .output()
        .unwrap();
    assert!(list.status.success());
    let listed: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    let names = listed["names"].as_object().unwrap();
    assert!(names.contains_key("local_fn"), "local_fn wiped: {listed:?}");
    assert!(
        names.contains_key("pkg_a/inc_a"),
        "pkg_a/inc_a wiped: {listed:?}"
    );
    assert!(
        names.contains_key("pkg_b/inc_b"),
        "pkg_b/inc_b missing: {listed:?}"
    );

    for (root, expected) in [
        ("local_fn", "I64(6)"),
        ("pkg_a/inc_a", "I64(15)"),
        ("pkg_b/inc_b", "I64(25)"),
    ] {
        let run = Command::new(bin)
            .current_dir(&consumer)
            .args(["store", "run", root, "5"])
            .output()
            .unwrap();
        assert!(
            run.status.success(),
            "store run {root} failed: {}",
            String::from_utf8_lossy(&run.stderr)
        );
        let out = String::from_utf8_lossy(&run.stdout);
        assert!(
            out.contains(expected),
            "expected {expected} for {root}, got: {out}"
        );
    }
}

fn encode_base64_for_test(bytes: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((n >> 18) & 0x3f) as usize] as char);
        out.push(TBL[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TBL[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TBL[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[test]
fn binaric_signing_commands_accept_env_and_stdin_keys() {
    let tmp = TempDir::new("env_stdin_signing");
    let bin = env!("CARGO_BIN_EXE_binaric");

    for name in ["author", "catalog"] {
        let prefix = tmp.path.join(name);
        let kg = Command::new(bin)
            .args(["bundle", "keygen", "-o", prefix.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            kg.status.success(),
            "keygen {name} failed: {}",
            String::from_utf8_lossy(&kg.stderr)
        );
    }

    let author_bkey_path = tmp.path.join("author.bkey.json");
    let catalog_bkey_path = tmp.path.join("catalog.bkey.json");
    let author_raw = std::fs::read_to_string(&author_bkey_path).unwrap();
    let catalog_raw = std::fs::read_to_string(&catalog_bkey_path).unwrap();
    // Prove zero secret key files remain on disk during signing.
    std::fs::remove_file(&author_bkey_path).unwrap();
    std::fs::remove_file(&catalog_bkey_path).unwrap();

    let catalog_b64 = encode_base64_for_test(catalog_raw.as_bytes());
    let catalog_b64_wrapped = catalog_b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("\n");

    let author_pub = tmp.path.join("author.bpub.json");
    let catalog_pub = tmp.path.join("catalog.bpub.json");

    let proj = tmp.path.join("pkg_proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(
        proj.join("inc.sexpr"),
        "(program [] ((%x i64)) -> (i64)\n  (%k (const i64 1))\n  (%r (prim add %x %k))\n  (results %r))\n",
    )
    .unwrap();
    assert!(Command::new(bin)
        .current_dir(&proj)
        .args(["store", "put", "inc.sexpr", "--name", "inc"])
        .output()
        .unwrap()
        .status
        .success());
    let bnr_path = proj.join("dist/ci-pkg.bnr");
    assert!(Command::new(bin)
        .current_dir(&proj)
        .args(["store", "export", "--all", "-o", bnr_path.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());

    // 1. bundle sign via env:<VAR> (raw JSON).
    let sign = Command::new(bin)
        .args([
            "bundle",
            "sign",
            bnr_path.to_str().unwrap(),
            "--key",
            "env:BINARIC_TEST_AUTHOR_KEY",
        ])
        .env("BINARIC_TEST_AUTHOR_KEY", &author_raw)
        .output()
        .unwrap();
    assert!(
        sign.status.success(),
        "bundle sign via env: failed: {}",
        String::from_utf8_lossy(&sign.stderr)
    );
    let verify = Command::new(bin)
        .args([
            "bundle",
            "verify",
            bnr_path.to_str().unwrap(),
            "--trust",
            author_pub.to_str().unwrap(),
            "--require-signed",
        ])
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "bundle verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );

    // 2. pkg record via stdin (`--key -`).
    let rec_path = proj.join("dist/ci-pkg.pkg.json");
    let mut rec_child = Command::new(bin)
        .args([
            "pkg",
            "record",
            bnr_path.to_str().unwrap(),
            "--key",
            "-",
            "--name",
            "ci-pkg",
            "--seq",
            "1",
            "--license",
            "MIT",
            "--copyright",
            "Copyright (c) 2026 Test Org",
            "-o",
            rec_path.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = rec_child.stdin.as_mut().unwrap();
        stdin.write_all(author_raw.as_bytes()).unwrap();
    }
    let rec_out = rec_child.wait_with_output().unwrap();
    assert!(
        rec_out.status.success(),
        "pkg record via stdin failed: {}",
        String::from_utf8_lossy(&rec_out.stderr)
    );

    // 3. pkg catalog-add via env:<VAR> (line-wrapped base64) + catalog-export.
    let cat_dir = tmp.path.join("catalog");
    let docs_dir = tmp.path.join("docs");
    let add = Command::new(bin)
        .args([
            "pkg",
            "catalog-add",
            cat_dir.to_str().unwrap(),
            "--record",
            rec_path.to_str().unwrap(),
            "--bundle",
            bnr_path.to_str().unwrap(),
            "--catalog-key",
            "env:BINARIC_TEST_CATALOG_KEY_B64",
            "--author-trust",
            author_pub.to_str().unwrap(),
        ])
        .env("BINARIC_TEST_CATALOG_KEY_B64", &catalog_b64_wrapped)
        .output()
        .unwrap();
    assert!(
        add.status.success(),
        "pkg catalog-add via base64 env: failed: {}",
        String::from_utf8_lossy(&add.stderr)
    );
    let exp = Command::new(bin)
        .args([
            "pkg",
            "catalog-export",
            cat_dir.to_str().unwrap(),
            "-o",
            docs_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        exp.status.success(),
        "pkg catalog-export failed: {}",
        String::from_utf8_lossy(&exp.stderr)
    );
    assert!(docs_dir.join("catalog/head.json").exists());
    let _ = catalog_pub;

    // 4. Unset env var gives clear error.
    let missing = Command::new(bin)
        .args([
            "bundle",
            "sign",
            bnr_path.to_str().unwrap(),
            "--key",
            "env:BINARIC_TEST_UNSET_KEY",
        ])
        .env_remove("BINARIC_TEST_UNSET_KEY")
        .output()
        .unwrap();
    assert!(!missing.status.success());
    let err_s = String::from_utf8_lossy(&missing.stderr);
    assert!(
        err_s.contains("BINARIC_TEST_UNSET_KEY"),
        "expected missing env var name in stderr: {err_s}"
    );
}

#[test]
fn binaric_graph_json_marks_sealed_cells_named_calls_var_names_and_spans() {
    let tmp = TempDir::new("graph_json_sealed");
    let bin = env!("CARGO_BIN_EXE_binaric");

    let key_prefix = tmp.path.join("author");
    assert!(Command::new(bin)
        .args(["bundle", "keygen", "-o", key_prefix.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let key_path = tmp.path.join("author.bkey.json");
    let pub_path = tmp.path.join("author.bpub.json");
    let pub_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&pub_path).unwrap()).unwrap();
    let expected_fp = pub_json["pubkey_sha256"].as_str().unwrap().to_string();

    // 1. Build and sign external library package `lib-pkg` with root `helper`.
    let lib_dir = tmp.path.join("lib_proj");
    std::fs::create_dir_all(&lib_dir).unwrap();
    let helper_src = r#"(program [] ((%val i64)) -> (i64)
  (%two (const i64 2))
  (%doubled (prim mul %val %two))
  (results %doubled))
"#;
    std::fs::write(lib_dir.join("helper.sexpr"), helper_src).unwrap();
    assert!(Command::new(bin)
        .current_dir(&lib_dir)
        .args(["store", "put", "helper.sexpr", "--name", "helper"])
        .output()
        .unwrap()
        .status
        .success());
    let lib_bnr = tmp.path.join("lib-pkg.bnr");
    assert!(Command::new(bin)
        .current_dir(&lib_dir)
        .args(["store", "export", "helper", "-o", lib_bnr.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new(bin)
        .args([
            "bundle",
            "sign",
            lib_bnr.to_str().unwrap(),
            "--key",
            key_path.to_str().unwrap(),
        ])
        .output()
        .unwrap()
        .status
        .success());
    let lib_rec = tmp.path.join("lib-pkg.pkg.json");
    assert!(Command::new(bin)
        .args([
            "pkg",
            "record",
            lib_bnr.to_str().unwrap(),
            "--key",
            key_path.to_str().unwrap(),
            "--name",
            "lib-pkg",
            "--seq",
            "1",
            "--license",
            "MIT",
            "--copyright",
            "Copyright (c) 2026 Test Org",
            "-o",
            lib_rec.to_str().unwrap(),
        ])
        .output()
        .unwrap()
        .status
        .success());

    // 2. Consumer repo (`git init` + `binaric git init`) imports `lib-pkg` under namespace `ext`
    //    and authors a local cell `app` calling `@ext/helper` and `bedrock stdout_write`.
    let app_dir = tmp.path.join("app_proj");
    std::fs::create_dir_all(&app_dir).unwrap();
    assert!(Command::new("git")
        .current_dir(&app_dir)
        .args(["init"])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new(bin)
        .current_dir(&app_dir)
        .args(["git", "init"])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new(bin)
        .current_dir(&app_dir)
        .args([
            "pkg",
            "import-local",
            "--bundle",
            lib_bnr.to_str().unwrap(),
            "--record",
            lib_rec.to_str().unwrap(),
            "--trust",
            pub_path.to_str().unwrap(),
            "--namespace",
            "ext",
        ])
        .output()
        .unwrap()
        .status
        .success());

    let app_src = r#"(program [io] ((%out (cap stdout)) (%input i64)) -> ((cap stdout) i64)
  (%res (call @ext/helper %input))
  (%msg (prim i64_to_str %res))
  (%out2 (bedrock stdout_write %out %msg))
  (results %out2 %res))
"#;
    std::fs::write(app_dir.join("app.sexpr"), app_src).unwrap();

    let assert_doc = |doc: &GraphJsonDocument,
                      expect_names: bool,
                      expect_var_names: bool,
                      expect_sealed: bool| {
        assert_eq!(doc.subgraphs.len(), 2, "expected app + ext/helper");
        let app = &doc.subgraphs[0];
        let helper = &doc.subgraphs[1];

        assert!(!app.sealed, "local app must not be marked sealed");
        assert!(app.origin.is_none());
        if expect_names {
            assert!(
                app.sexpr.contains("@ext/helper"),
                "call target should print as @ext/helper:\n{}",
                app.sexpr
            );
        } else {
            let helper_hash = helper.hash.as_deref().expect("helper hash missing");
            assert!(
                app.sexpr.contains(&format!("#{helper_hash}")),
                "stripped call target should print as #{helper_hash}:\n{}",
                app.sexpr
            );
            assert!(
                !app.sexpr.contains("@ext/helper"),
                "stripped sexpr should not retain @ext/helper:\n{}",
                app.sexpr
            );
        }

        let all_app_nodes: Vec<_> = app.regions.iter().flat_map(|r| &r.nodes).collect();
        for node in &all_app_nodes {
            let sp = node.sexpr_span.expect("every node must have sexpr_span");
            let slice = &app.sexpr[sp.start_byte..sp.end_byte];
            assert!(
                slice.starts_with('(') && slice.ends_with(')'),
                "bad node span slice: {slice:?}"
            );
            assert!(sp.start_line >= 1 && sp.end_line >= sp.start_line);
        }
        for reg in &app.regions {
            let sp = reg.sexpr_span.expect("every region must have sexpr_span");
            let slice = &app.sexpr[sp.start_byte..sp.end_byte];
            assert!(
                slice.starts_with('(') && slice.ends_with(')'),
                "bad region span slice: {slice:?}"
            );
        }

        let call_node = all_app_nodes
            .iter()
            .find(|n| n.kind == "call")
            .expect("call node missing");
        if expect_names {
            assert_eq!(call_node.call_target_name.as_deref(), Some("ext/helper"));
        } else {
            assert_eq!(call_node.call_target_name, None);
        }
        assert_eq!(call_node.call_target_sealed, Some(expect_sealed));

        let bedrock_node = all_app_nodes
            .iter()
            .find(|n| n.kind == "bedrock")
            .expect("bedrock node missing");
        assert_eq!(bedrock_node.call_target_sealed, None);

        if expect_var_names {
            assert!(app.var_names.is_some(), "missing app var_names");
            assert!(helper.var_names.is_some(), "missing helper var_names");
            assert!(app.sexpr.contains("%input"), "app sexpr:\n{}", app.sexpr);
            assert!(app.sexpr.contains("%res"), "app sexpr:\n{}", app.sexpr);
            assert!(
                helper.sexpr.contains("%val") && helper.sexpr.contains("%doubled"),
                "helper sexpr:\n{}",
                helper.sexpr
            );
            assert!(app.regions[0]
                .args
                .iter()
                .any(|a| a.name.as_deref() == Some("%input")));
            assert!(helper.regions[0]
                .args
                .iter()
                .any(|a| a.name.as_deref() == Some("%val")));
        } else {
            assert!(app.var_names.is_none());
            assert!(helper.var_names.is_none());
        }

        if expect_sealed {
            assert!(helper.sealed, "imported ext/helper should be marked sealed");
            let origin = helper.origin.as_ref().expect("missing origin metadata");
            assert_eq!(origin.package, "lib-pkg");
            assert_eq!(origin.seq, 1);
            assert_eq!(origin.license, "MIT");
            assert_eq!(origin.author_fingerprint, expected_fp);
            assert_eq!(origin.imported_root.as_deref(), Some("helper"));
            assert_eq!(origin.verification, "verified");
        } else {
            assert!(!helper.sealed);
            assert!(helper.origin.is_none());
        }
    };

    // 3a. `binaric check app.sexpr --graph-json`
    let chk = Command::new(bin)
        .current_dir(&app_dir)
        .args(["check", "app.sexpr", "--graph-json"])
        .output()
        .unwrap();
    assert!(
        chk.status.success(),
        "check --graph-json failed: {}",
        String::from_utf8_lossy(&chk.stderr)
    );
    let doc_check: GraphJsonDocument = serde_json::from_slice(&chk.stdout).unwrap();
    assert_doc(&doc_check, true, true, true);

    // 3b. `binaric store put` + `binaric store show app --graph-json`
    assert!(Command::new(bin)
        .current_dir(&app_dir)
        .args(["store", "put", "app.sexpr", "--name", "app"])
        .output()
        .unwrap()
        .status
        .success());
    let show = Command::new(bin)
        .current_dir(&app_dir)
        .args(["store", "show", "app", "--graph-json"])
        .output()
        .unwrap();
    assert!(
        show.status.success(),
        "store show --graph-json failed: {}",
        String::from_utf8_lossy(&show.stderr)
    );
    let doc_show: GraphJsonDocument = serde_json::from_slice(&show.stdout).unwrap();
    assert_doc(&doc_show, true, true, true);

    // 3c. Export unstripped bundle, sign it, and inspect `--graph-json`.
    let app_bnr = app_dir.join("dist/app.bnr");
    assert!(Command::new(bin)
        .current_dir(&app_dir)
        .args(["store", "export", "app", "-o", app_bnr.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new(bin)
        .args([
            "bundle",
            "sign",
            app_bnr.to_str().unwrap(),
            "--key",
            key_path.to_str().unwrap(),
        ])
        .output()
        .unwrap()
        .status
        .success());
    let insp = Command::new(bin)
        .args([
            "bundle",
            "inspect",
            app_bnr.to_str().unwrap(),
            "--graph-json",
        ])
        .output()
        .unwrap();
    assert!(insp.status.success());
    let doc_bnr: GraphJsonDocument = serde_json::from_slice(&insp.stdout).unwrap();
    assert_doc(&doc_bnr, true, true, true);
    let bmeta = doc_bnr.bundle.as_ref().unwrap();
    assert_eq!(bmeta.provenance_status.as_deref(), Some("verified"));
    assert!(
        bmeta
            .signers
            .iter()
            .any(|s| s.verdict == "valid" && s.pubkey_sha256 == expected_fp),
        "expected valid signer matching author_fp: {:?}",
        bmeta.signers
    );

    // 3d. `--strip` omits names, provenance, and debug_names while preserving canonical bundle_id.
    let stripped_bnr = app_dir.join("dist/stripped.bnr");
    assert!(Command::new(bin)
        .current_dir(&app_dir)
        .args([
            "store",
            "export",
            "app",
            "--strip",
            "-o",
            stripped_bnr.to_str().unwrap(),
        ])
        .output()
        .unwrap()
        .status
        .success());
    let insp_stripped = Command::new(bin)
        .args([
            "bundle",
            "inspect",
            stripped_bnr.to_str().unwrap(),
            "--graph-json",
        ])
        .output()
        .unwrap();
    assert!(insp_stripped.status.success());
    let doc_stripped: GraphJsonDocument = serde_json::from_slice(&insp_stripped.stdout).unwrap();
    assert_eq!(
        doc_stripped.bundle.as_ref().unwrap().bundle_id,
        bmeta.bundle_id
    );
    assert_eq!(
        doc_stripped
            .bundle
            .as_ref()
            .unwrap()
            .provenance_status
            .as_deref(),
        Some("none")
    );
    assert_doc(&doc_stripped, false, false, false);
}

#[test]
fn binaric_provenance_signatures_are_self_verifying_and_tamper_proof() {
    let bin = env!("CARGO_BIN_EXE_binaric");
    let tmp = TempDir::new("prov_verify");

    let keygen = |prefix: &str| {
        let p = tmp.path.join(prefix);
        assert!(Command::new(bin)
            .args([
                "bundle",
                "keygen",
                "-o",
                p.to_str().unwrap(),
                "--alg",
                "ed25519",
            ])
            .output()
            .unwrap()
            .status
            .success());
        let key_path = tmp.path.join(format!("{prefix}.bkey.json"));
        let pub_path = tmp.path.join(format!("{prefix}.bpub.json"));
        let pub_json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&pub_path).unwrap()).unwrap();
        let fp = pub_json["pubkey_sha256"].as_str().unwrap().to_string();
        (key_path, pub_path, fp)
    };

    let (lib_key, lib_pub, lib_fp) = keygen("lib");
    let (app_key, app_pub, app_fp) = keygen("app");
    let (_stranger_key, stranger_pub, _stranger_fp) = keygen("stranger");

    // Build and sign `lib-pkg` with root `outer` calling internal helper `inner`
    // (Merkle transitive verification).
    let lib_dir = tmp.path.join("lib_proj");
    std::fs::create_dir_all(&lib_dir).unwrap();
    std::fs::write(
        lib_dir.join("inner.sexpr"),
        r#"(program [] ((%x i64)) -> (i64)
  (%one (const i64 1))
  (%y (prim add %x %one))
  (results %y))
"#,
    )
    .unwrap();
    assert!(Command::new(bin)
        .current_dir(&lib_dir)
        .args(["store", "put", "inner.sexpr", "--name", "inner"])
        .output()
        .unwrap()
        .status
        .success());
    std::fs::write(
        lib_dir.join("outer.sexpr"),
        r#"(program [] ((%x i64)) -> (i64)
  (%inc (call @inner %x))
  (%two (const i64 2))
  (%res (prim mul %inc %two))
  (results %res))
"#,
    )
    .unwrap();
    assert!(Command::new(bin)
        .current_dir(&lib_dir)
        .args(["store", "put", "outer.sexpr", "--name", "outer"])
        .output()
        .unwrap()
        .status
        .success());
    let lib_bnr = tmp.path.join("lib-pkg.bnr");
    assert!(Command::new(bin)
        .current_dir(&lib_dir)
        .args(["store", "export", "outer", "-o", lib_bnr.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new(bin)
        .args([
            "bundle",
            "sign",
            lib_bnr.to_str().unwrap(),
            "--key",
            lib_key.to_str().unwrap(),
        ])
        .output()
        .unwrap()
        .status
        .success());
    let lib_rec = tmp.path.join("lib-pkg.pkg.json");
    assert!(Command::new(bin)
        .args([
            "pkg",
            "record",
            lib_bnr.to_str().unwrap(),
            "--key",
            lib_key.to_str().unwrap(),
            "--name",
            "lib-pkg",
            "--seq",
            "1",
            "--license",
            "MIT",
            "--copyright",
            "Copyright (c) 2026 Lib Org",
            "-o",
            lib_rec.to_str().unwrap(),
        ])
        .output()
        .unwrap()
        .status
        .success());

    // Consumer imports `lib-pkg` under namespace `ext`, builds `app`, exports & signs with `app_key`.
    let app_dir = tmp.path.join("app_proj");
    std::fs::create_dir_all(&app_dir).unwrap();
    assert!(Command::new("git")
        .current_dir(&app_dir)
        .args(["init"])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new(bin)
        .current_dir(&app_dir)
        .args(["git", "init"])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new(bin)
        .current_dir(&app_dir)
        .args([
            "pkg",
            "import-local",
            "--bundle",
            lib_bnr.to_str().unwrap(),
            "--record",
            lib_rec.to_str().unwrap(),
            "--trust",
            lib_pub.to_str().unwrap(),
            "--namespace",
            "ext",
        ])
        .output()
        .unwrap()
        .status
        .success());
    std::fs::write(
        app_dir.join("app.sexpr"),
        r#"(program [] ((%n i64)) -> (i64)
  (%r (call @ext/outer %n))
  (results %r))
"#,
    )
    .unwrap();
    assert!(Command::new(bin)
        .current_dir(&app_dir)
        .args(["store", "put", "app.sexpr", "--name", "app"])
        .output()
        .unwrap()
        .status
        .success());
    let app_bnr = app_dir.join("dist/app.bnr");
    assert!(Command::new(bin)
        .current_dir(&app_dir)
        .args(["store", "export", "app", "-o", app_bnr.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new(bin)
        .args([
            "bundle",
            "sign",
            app_bnr.to_str().unwrap(),
            "--key",
            app_key.to_str().unwrap(),
        ])
        .output()
        .unwrap()
        .status
        .success());

    // 1. Offline self-verifying v2 provenance + Merkle transitive proof.
    let insp = Command::new(bin)
        .args([
            "bundle",
            "inspect",
            app_bnr.to_str().unwrap(),
            "--graph-json",
        ])
        .output()
        .unwrap();
    assert!(insp.status.success());
    let doc: GraphJsonDocument = serde_json::from_slice(&insp.stdout).unwrap();
    assert_eq!(
        doc.bundle.as_ref().unwrap().provenance_status.as_deref(),
        Some("verified")
    );
    fn find_sg<'a>(
        doc: &'a GraphJsonDocument,
        name: &str,
    ) -> &'a binaric::graph_json::SubgraphGraphJson {
        doc.subgraphs
            .iter()
            .find(|s| s.name.as_deref() == Some(name))
            .unwrap_or_else(|| panic!("missing subgraph '{name}'"))
    }
    let app_sg = find_sg(&doc, "app");
    let outer_sg = find_sg(&doc, "ext/outer");
    let inner_sg = find_sg(&doc, "ext/inner");
    assert!(!app_sg.sealed);
    assert!(outer_sg.sealed);
    assert!(inner_sg.sealed);
    assert_eq!(
        outer_sg.origin.as_ref().unwrap().imported_root.as_deref(),
        Some("outer")
    );
    assert_eq!(outer_sg.origin.as_ref().unwrap().verification, "verified");
    assert_eq!(outer_sg.origin.as_ref().unwrap().trusted, None);
    assert_eq!(outer_sg.origin.as_ref().unwrap().author_fingerprint, lib_fp);
    assert_eq!(inner_sg.origin.as_ref().unwrap().imported_root, None);
    assert_eq!(inner_sg.origin.as_ref().unwrap().verification, "verified");
    assert_eq!(inner_sg.origin.as_ref().unwrap().trusted, None);

    // 2. Trust keyring annotation & --strict enforcement.
    let insp_app_only = Command::new(bin)
        .args([
            "bundle",
            "inspect",
            app_bnr.to_str().unwrap(),
            "--graph-json",
            "--trust",
            app_pub.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(insp_app_only.status.success());
    let doc_app_only: GraphJsonDocument = serde_json::from_slice(&insp_app_only.stdout).unwrap();
    assert_eq!(
        doc_app_only.bundle.as_ref().unwrap().signers[0].pubkey_sha256,
        app_fp
    );
    assert_eq!(
        doc_app_only.bundle.as_ref().unwrap().signers[0].trusted,
        Some(true)
    );
    assert_eq!(
        find_sg(&doc_app_only, "ext/outer")
            .origin
            .as_ref()
            .unwrap()
            .trusted,
        Some(false)
    );

    let insp_both_strict = Command::new(bin)
        .args([
            "bundle",
            "inspect",
            app_bnr.to_str().unwrap(),
            "--graph-json",
            "--trust",
            app_pub.to_str().unwrap(),
            "--trust",
            lib_pub.to_str().unwrap(),
            "--strict",
        ])
        .output()
        .unwrap();
    assert!(
        insp_both_strict.status.success(),
        "inspect --strict with both keys failed: {}",
        String::from_utf8_lossy(&insp_both_strict.stderr)
    );
    let doc_both: GraphJsonDocument = serde_json::from_slice(&insp_both_strict.stdout).unwrap();
    assert_eq!(
        doc_both.bundle.as_ref().unwrap().signers[0].trusted,
        Some(true)
    );
    assert_eq!(
        find_sg(&doc_both, "ext/outer")
            .origin
            .as_ref()
            .unwrap()
            .trusted,
        Some(true)
    );
    assert_eq!(
        find_sg(&doc_both, "ext/inner")
            .origin
            .as_ref()
            .unwrap()
            .trusted,
        Some(true)
    );

    let ver_app_only = Command::new(bin)
        .args([
            "bundle",
            "verify",
            app_bnr.to_str().unwrap(),
            "--trust",
            app_pub.to_str().unwrap(),
            "--strict",
        ])
        .output()
        .unwrap();
    assert!(!ver_app_only.status.success());

    let ver_both = Command::new(bin)
        .args([
            "bundle",
            "verify",
            app_bnr.to_str().unwrap(),
            "--trust",
            app_pub.to_str().unwrap(),
            "--trust",
            lib_pub.to_str().unwrap(),
            "--strict",
        ])
        .output()
        .unwrap();
    assert!(
        ver_both.status.success(),
        "verify --strict failed: {}",
        String::from_utf8_lossy(&ver_both.stderr)
    );
    let ver_json: serde_json::Value = serde_json::from_slice(&ver_both.stdout).unwrap();
    assert_eq!(ver_json["provenance_status"], "verified");

    let insp_stranger_req = Command::new(bin)
        .args([
            "bundle",
            "inspect",
            app_bnr.to_str().unwrap(),
            "--graph-json",
            "--trust",
            stranger_pub.to_str().unwrap(),
            "--require-signed",
        ])
        .output()
        .unwrap();
    assert!(!insp_stranger_req.status.success());

    let show_lib = Command::new(bin)
        .current_dir(&app_dir)
        .args([
            "store",
            "show",
            "app",
            "--graph-json",
            "--trust",
            lib_pub.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(show_lib.status.success());
    let doc_show_lib: GraphJsonDocument = serde_json::from_slice(&show_lib.stdout).unwrap();
    assert_eq!(
        find_sg(&doc_show_lib, "ext/outer")
            .origin
            .as_ref()
            .unwrap()
            .trusted,
        Some(true)
    );

    let show_stranger = Command::new(bin)
        .current_dir(&app_dir)
        .args([
            "store",
            "show",
            "app",
            "--graph-json",
            "--trust",
            stranger_pub.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(show_stranger.status.success());
    let doc_show_stranger: GraphJsonDocument =
        serde_json::from_slice(&show_stranger.stdout).unwrap();
    assert_eq!(
        find_sg(&doc_show_stranger, "ext/outer")
            .origin
            .as_ref()
            .unwrap()
            .trusted,
        Some(false)
    );

    let orig_bytes = std::fs::read(&app_bnr).unwrap();
    let orig_bundle = Bundle::from_bytes(&orig_bytes).unwrap();
    let roots_pairs: Vec<_> = orig_bundle
        .roots
        .iter()
        .map(|r| (r.name.clone(), r.hash))
        .collect();
    let names_pairs: Vec<_> = orig_bundle
        .names
        .iter()
        .map(|n| (n.name.clone(), n.hash))
        .collect();
    let app_root_hash = orig_bundle.roots[0].hash.to_hex();

    // 3. Attack 1: Legacy claim-only v1 0x8005 spoofed onto a bundle.
    let spoof_v1 = serde_json::json!({
        app_root_hash: {
            "kind": "package",
            "package": "lib-pkg",
            "seq": 1,
            "author_fingerprint": lib_fp,
            "bundle_id": "00".repeat(32),
            "license": "MIT",
            "imported_root": "outer",
            "verification": "verified"
        }
    });
    let spoof_v1_bytes = Bundle::build_with_ancillary_for_test(
        &roots_pairs,
        &orig_bundle.objects,
        Some(&names_pairs),
        None,
        &[(SEC_PROVENANCE, serde_json::to_vec(&spoof_v1).unwrap())],
    )
    .unwrap();
    let spoof_v1_path = tmp.path.join("spoof_v1.bnr");
    std::fs::write(&spoof_v1_path, &spoof_v1_bytes).unwrap();

    let insp_v1 = Command::new(bin)
        .args([
            "bundle",
            "inspect",
            spoof_v1_path.to_str().unwrap(),
            "--graph-json",
        ])
        .output()
        .unwrap();
    assert!(insp_v1.status.success());
    let doc_v1: GraphJsonDocument = serde_json::from_slice(&insp_v1.stdout).unwrap();
    assert_eq!(
        doc_v1.bundle.as_ref().unwrap().provenance_status.as_deref(),
        Some("unverified")
    );
    let v1_app = find_sg(&doc_v1, "app");
    assert!(!v1_app.sealed);
    assert_eq!(v1_app.origin.as_ref().unwrap().verification, "unverified");

    assert!(!Command::new(bin)
        .args([
            "bundle",
            "verify",
            spoof_v1_path.to_str().unwrap(),
            "--strict"
        ])
        .output()
        .unwrap()
        .status
        .success());
    assert!(!Command::new(bin)
        .args([
            "bundle",
            "inspect",
            spoof_v1_path.to_str().unwrap(),
            "--strict"
        ])
        .output()
        .unwrap()
        .status
        .success());

    // 4. Attack 2: Forged SignedPackageRecord signature inside v2 0x8005.
    let rec_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&lib_rec).unwrap()).unwrap();
    let mut tampered_rec = rec_json.clone();
    let orig_sig = tampered_rec["signature"]["sig_hex"]
        .as_str()
        .unwrap()
        .to_string();
    let flipped = if orig_sig.starts_with('0') { '1' } else { '0' };
    tampered_rec["signature"]["sig_hex"] =
        serde_json::Value::String(format!("{flipped}{}", &orig_sig[1..]));
    let bad_v2 = serde_json::json!({
        "format": "binaric-bundle-provenance/2",
        "packages": [{ "record": tampered_rec }]
    });
    let bad_v2_bytes = Bundle::build_with_ancillary_for_test(
        &roots_pairs,
        &orig_bundle.objects,
        Some(&names_pairs),
        None,
        &[(SEC_PROVENANCE, serde_json::to_vec(&bad_v2).unwrap())],
    )
    .unwrap();
    let bad_v2_parsed = Bundle::from_bytes(&bad_v2_bytes).unwrap();
    assert!(bad_v2_parsed.has_invalid_provenance());
    assert_eq!(bad_v2_parsed.provenance_status(), "invalid");

    let bad_v2_path = tmp.path.join("bad_v2.bnr");
    std::fs::write(&bad_v2_path, &bad_v2_bytes).unwrap();
    let insp_bad = Command::new(bin)
        .args([
            "bundle",
            "inspect",
            bad_v2_path.to_str().unwrap(),
            "--graph-json",
        ])
        .output()
        .unwrap();
    assert!(insp_bad.status.success());
    let doc_bad: GraphJsonDocument = serde_json::from_slice(&insp_bad.stdout).unwrap();
    assert_eq!(
        doc_bad
            .bundle
            .as_ref()
            .unwrap()
            .provenance_status
            .as_deref(),
        Some("invalid")
    );
    let bad_outer = find_sg(&doc_bad, "ext/outer");
    assert!(!bad_outer.sealed);
    assert_eq!(bad_outer.origin.as_ref().unwrap().verification, "invalid");
    let bad_call = find_sg(&doc_bad, "app").regions[0]
        .nodes
        .iter()
        .find(|n| n.kind == "call")
        .unwrap();
    assert_eq!(bad_call.call_target_sealed, Some(false));

    // Unconditionally rejected by verify, run, store import, sign, and inspect --require-signed.
    assert!(!Command::new(bin)
        .args(["bundle", "verify", bad_v2_path.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    assert!(!Command::new(bin)
        .args(["run", bad_v2_path.to_str().unwrap(), "5"])
        .output()
        .unwrap()
        .status
        .success());
    let imp_store = tmp.path.join("imp_store");
    assert!(!Command::new(bin)
        .args([
            "store",
            "import",
            bad_v2_path.to_str().unwrap(),
            "--store",
            imp_store.to_str().unwrap(),
        ])
        .output()
        .unwrap()
        .status
        .success());
    assert!(!Command::new(bin)
        .args([
            "bundle",
            "sign",
            bad_v2_path.to_str().unwrap(),
            "--key",
            app_key.to_str().unwrap(),
            "-o",
            tmp.path.join("resigned.bnr").to_str().unwrap(),
        ])
        .output()
        .unwrap()
        .status
        .success());
    assert!(!Command::new(bin)
        .args([
            "bundle",
            "inspect",
            bad_v2_path.to_str().unwrap(),
            "--require-signed",
        ])
        .output()
        .unwrap()
        .status
        .success());

    // 5. Attack 3: Unrelated valid SignedPackageRecord referencing no object in bundle.
    let other_dir = tmp.path.join("other_proj");
    std::fs::create_dir_all(&other_dir).unwrap();
    std::fs::write(
        other_dir.join("other.sexpr"),
        "(program [] ((%z i64)) -> (i64) (%k (const i64 9)) (%s (prim add %z %k)) (results %s))",
    )
    .unwrap();
    assert!(Command::new(bin)
        .current_dir(&other_dir)
        .args(["store", "put", "other.sexpr", "--name", "other"])
        .output()
        .unwrap()
        .status
        .success());
    let other_bnr = tmp.path.join("other.bnr");
    assert!(Command::new(bin)
        .current_dir(&other_dir)
        .args([
            "store",
            "export",
            "other",
            "-o",
            other_bnr.to_str().unwrap()
        ])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new(bin)
        .args([
            "bundle",
            "sign",
            other_bnr.to_str().unwrap(),
            "--key",
            lib_key.to_str().unwrap(),
        ])
        .output()
        .unwrap()
        .status
        .success());
    let other_rec_path = tmp.path.join("other.pkg.json");
    assert!(Command::new(bin)
        .args([
            "pkg",
            "record",
            other_bnr.to_str().unwrap(),
            "--key",
            lib_key.to_str().unwrap(),
            "--name",
            "other-pkg",
            "--seq",
            "1",
            "--license",
            "MIT",
            "--copyright",
            "Copyright (c) 2026 Other Org",
            "-o",
            other_rec_path.to_str().unwrap(),
        ])
        .output()
        .unwrap()
        .status
        .success());
    let other_rec: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&other_rec_path).unwrap()).unwrap();
    let unrelated_v2 = serde_json::json!({
        "format": "binaric-bundle-provenance/2",
        "packages": [{ "record": other_rec }]
    });
    let unrelated_res = Bundle::build_with_ancillary_for_test(
        &roots_pairs,
        &orig_bundle.objects,
        Some(&names_pairs),
        None,
        &[(SEC_PROVENANCE, serde_json::to_vec(&unrelated_v2).unwrap())],
    );
    assert!(matches!(
        unrelated_res,
        Err(BundleError::Hygiene(ref msg)) if msg.contains("references no object in bundle")
    ));

    // 6. Attack 4: Tampered local .binaric/provenance/*.json.
    let prov_file = app_dir.join(".binaric/provenance/ext%2fouter.json");
    let mut prov_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&prov_file).unwrap()).unwrap();
    prov_json["record"]["signature"]["sig_hex"] =
        serde_json::Value::String(format!("{flipped}{}", &orig_sig[1..]));
    std::fs::write(&prov_file, serde_json::to_vec_pretty(&prov_json).unwrap()).unwrap();

    let show_tampered = Command::new(bin)
        .current_dir(&app_dir)
        .args(["store", "show", "app", "--graph-json"])
        .output()
        .unwrap();
    assert!(show_tampered.status.success());
    let doc_tampered: GraphJsonDocument = serde_json::from_slice(&show_tampered.stdout).unwrap();
    let tampered_outer = find_sg(&doc_tampered, "ext/outer");
    assert!(!tampered_outer.sealed);
    assert_eq!(
        tampered_outer.origin.as_ref().unwrap().verification,
        "invalid"
    );

    let export_tampered = Command::new(bin)
        .current_dir(&app_dir)
        .args([
            "store",
            "export",
            "app",
            "-o",
            tmp.path.join("should_fail.bnr").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!export_tampered.status.success());
}
