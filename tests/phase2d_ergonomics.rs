use serde_json::Value;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_binaric")
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "binaric_phase2d_test_{label}_{}_{id}",
            std::process::id()
        ));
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

fn run_with_stdin(args: &[&str], stdin_data: &str) -> std::process::Output {
    let mut child = Command::new(bin_path())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn binaric");
    {
        let stdin = child.stdin.as_mut().expect("stdin piped");
        stdin.write_all(stdin_data.as_bytes()).expect("write stdin");
    }
    child.wait_with_output().expect("wait binaric")
}

#[test]
fn cli_session_apply_batch_compact_sum_to_n_and_hello_loop() {
    let dir = TempDir::new("session_batch");
    let sum_session = dir.path.join("sum.json");
    let sum_str = sum_session.to_str().unwrap();

    // 1. session new --compact + session apply-batch - --compact for sum_to_n
    let new_out = Command::new(bin_path())
        .args(["session", "new", sum_str, "pure", "i64", "i64", "--compact"])
        .output()
        .unwrap();
    assert!(
        new_out.status.success(),
        "{}",
        String::from_utf8_lossy(&new_out.stderr)
    );
    let new_stdout = String::from_utf8_lossy(&new_out.stdout);
    assert!(new_stdout.contains("ok new ops=0/0 rejects=0"));
    assert!(new_stdout.contains("?h0 : i64 @ r0.res0"));

    let sum_batch = r#"
splice-hole r0.res0 gamma (i64) -> (i64) -> $g
splice-hole $g.in0 prim lt -> $cond
wire r0.a0 $g.in1
splice-hole $cond.in0 const i64 0
wire r0.a0 $cond.in1
splice-hole $g.false.res0 const i64 0
splice-hole $g.true.res0 theta (i64 i64) out 1 -> $loop
wire $g.true.a0 $loop.in0
splice-hole $loop.in1 const i64 0
splice-hole $loop.body.res0 prim lt -> $cont
splice-hole $loop.body.res1 prim sub -> $rem
splice-hole $loop.body.res2 prim add -> $acc
wire $loop.body.a0 $rem.in0
splice-hole $rem.in1 const i64 1
wire $loop.body.a1 $acc.in0
wire $loop.body.a0 $acc.in1
splice-hole $cont.in0 const i64 0
wire $rem $cont.in1
commit
"#;
    let apply_out = run_with_stdin(
        &["session", "apply-batch", sum_str, "-", "--compact"],
        sum_batch,
    );
    assert!(
        apply_out.status.success(),
        "{}",
        String::from_utf8_lossy(&apply_out.stderr)
    );
    let apply_stdout = String::from_utf8_lossy(&apply_out.stdout);
    assert_eq!(
        apply_stdout.trim(),
        "ok committed hash=ce2424ab92f2c98522e6fb5762f333a0728baba7969eaf1fbe6368a3e4dcc970 ops=19/19 rejects=0"
    );

    for (n, want) in [("0", "I64(0)"), ("3", "I64(6)"), ("10", "I64(55)")] {
        let run_out = Command::new(bin_path())
            .args(["session", "run", sum_str, n])
            .output()
            .unwrap();
        assert!(run_out.status.success());
        let parsed: Value = serde_json::from_slice(&run_out.stdout).unwrap();
        assert_eq!(parsed["results"], serde_json::json!([want]));
    }

    // 2. session from-demo --compact + show --compact + inline apply-batch --compact
    let hello_session = dir.path.join("hello.json");
    let hello_str = hello_session.to_str().unwrap();

    let from_demo = Command::new(bin_path())
        .args(["session", "from-demo", hello_str, "--compact"])
        .output()
        .unwrap();
    assert!(from_demo.status.success());
    let fd_stdout = String::from_utf8_lossy(&from_demo.stdout);
    assert!(fd_stdout.contains("(program [io]"));
    assert!(fd_stdout.contains("holes: none"));

    let show_compact = Command::new(bin_path())
        .args(["session", "show", hello_str, "--compact"])
        .output()
        .unwrap();
    assert!(show_compact.status.success());
    assert!(String::from_utf8_lossy(&show_compact.stdout).contains("(branch false"));

    let inline_batch = "splice-edge r1.res0 bedrock stdout_write in 0 out 0 -> $w\nsplice-hole $w.in1 const str \"empty\"\ncommit";
    let h_apply = Command::new(bin_path())
        .args([
            "session",
            "apply-batch",
            hello_str,
            inline_batch,
            "--compact",
        ])
        .output()
        .unwrap();
    assert!(
        h_apply.status.success(),
        "{}",
        String::from_utf8_lossy(&h_apply.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&h_apply.stdout).trim(),
        "ok committed hash=f683af229c93c667e71b36276dda2166f757092104c318325e2cf9f8cb8e4126 ops=3/3 rejects=0"
    );

    let r0 = Command::new(bin_path())
        .args(["session", "run", hello_str, "0", "cap:stdout"])
        .output()
        .unwrap();
    let v0: Value = serde_json::from_slice(&r0.stdout).unwrap();
    assert_eq!(v0["stdout"], serde_json::json!(["empty"]));
    assert_eq!(v0["results"], serde_json::json!(["Cap(Stdout)"]));
}

#[test]
fn cli_session_apply_batch_atomic_rollback_on_failure() {
    let dir = TempDir::new("batch_rollback");
    let sess = dir.path.join("s.json");
    let sess_str = sess.to_str().unwrap();

    Command::new(bin_path())
        .args([
            "session",
            "new",
            sess_str,
            "pure",
            "i64",
            "i64",
            "--compact",
        ])
        .output()
        .unwrap();

    let bad_batch = r#"splice-hole r0.res0 prim add -> $a
wire r0.a0 $a.in0
splice-hole $a.in1 const str "bad"
commit"#;
    let out = run_with_stdin(
        &["session", "apply-batch", sess_str, "--compact"],
        bad_batch,
    );
    assert!(!out.status.success(), "failing batch must exit non-zero");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("line 3"), "stderr={stderr}");

    // Original single-hole session must remain intact, with telemetry rejects=1
    let show = Command::new(bin_path())
        .args(["session", "show", sess_str, "--compact"])
        .output()
        .unwrap();
    let show_out = String::from_utf8_lossy(&show.stdout);
    assert!(show_out.contains("ops=0/1 rejects=1"), "show={show_out}");
    assert!(show_out.contains("?h0 : i64 @ r0.res0"));
}

#[test]
fn cli_store_stdin_compact_list_and_bulk_propagate() {
    let dir = TempDir::new("store_bulk_cli");
    let store_dir = dir.path.join(".binaric");
    let store_str = store_dir.to_str().unwrap();

    let v1_src = r#"(program [] ((%x i64) (%out (cap stdout))) -> (i64 (cap stdout))
  (%two (const i64 2))
  (%one (const i64 1))
  (%mul (prim mul %x %two))
  (%res (prim add %mul %one))
  (results %res %out))"#;
    let p1 = run_with_stdin(
        &[
            "store",
            "put",
            "-",
            "--name",
            "route_score",
            "--store",
            store_str,
            "--compact",
        ],
        v1_src,
    );
    assert!(
        p1.status.success(),
        "{}",
        String::from_utf8_lossy(&p1.stderr)
    );
    let p1_line = String::from_utf8_lossy(&p1.stdout);
    assert!(p1_line.starts_with("ok route_score "), "p1={p1_line}");
    let v1_hash_12 = p1_line.split_whitespace().nth(2).unwrap().to_string();

    // Put full hash via normal store show or lookup prefix
    let show_v1 = Command::new(bin_path())
        .args(["store", "show", &v1_hash_12, "--store", store_str])
        .output()
        .unwrap();
    assert!(show_v1.status.success());
    let v1_full: String = serde_json::from_slice::<Value>(&show_v1.stdout).unwrap()["hash"]
        .as_str()
        .unwrap()
        .to_string();

    // Register 2 pure handlers + 2 IO handlers via stdin
    for i in 1..=4 {
        let name = format!("handler_{i:02}");
        let src = if i <= 2 {
            format!(
                r#"(program [] ((%x i64) (%out (cap stdout))) -> (i64 (cap stdout))
  ((%s %o1) (call #{v1_full} [] (i64 (cap stdout)) -> (i64 (cap stdout)) %x %out))
  (%b (const i64 {i}))
  (%r (prim add %s %b))
  (results %r %o1))"#
            )
        } else {
            format!(
                r#"(program [io] ((%x i64) (%out (cap stdout))) -> (i64 (cap stdout))
  ((%s %o1) (call #{v1_full} [] (i64 (cap stdout)) -> (i64 (cap stdout)) %x %out))
  (%b (const i64 {i}))
  (%r (prim add %s %b))
  (%m (const str "handled_{i:02}"))
  (%o2 (bedrock stdout_write %o1 %m))
  (results %r %o2))"#
            )
        };
        let put_h = run_with_stdin(
            &[
                "store",
                "put",
                "-",
                "--name",
                &name,
                "--store",
                store_str,
                "--compact",
            ],
            &src,
        );
        assert!(put_h.status.success());
    }

    let list_out = Command::new(bin_path())
        .args(["store", "list", "--store", store_str, "--compact"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_txt = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_txt.contains("handler_01"));
    assert!(list_txt.contains("deps=[route_score]"));

    // Put v2 (pure x*3+7) and v3 (io x*3+7 + "debug")
    let v2_src = r#"(program [] ((%x i64) (%out (cap stdout))) -> (i64 (cap stdout))
  (%three (const i64 3))
  (%seven (const i64 7))
  (%mul (prim mul %x %three))
  (%res (prim add %mul %seven))
  (results %res %out))"#;
    let p2 = run_with_stdin(
        &[
            "store",
            "put",
            "-",
            "--name",
            "route_score_v2",
            "--store",
            store_str,
            "--compact",
        ],
        v2_src,
    );
    assert!(p2.status.success());

    let v3_src = r#"(program [io] ((%x i64) (%out (cap stdout))) -> (i64 (cap stdout))
  (%three (const i64 3))
  (%seven (const i64 7))
  (%mul (prim mul %x %three))
  (%res (prim add %mul %seven))
  (%dbg (const str "debug"))
  (%o1 (bedrock stdout_write %out %dbg))
  (results %res %o1))"#;
    let p3 = run_with_stdin(
        &[
            "store",
            "put",
            "-",
            "--name",
            "route_score_v3",
            "--store",
            store_str,
            "--compact",
        ],
        v3_src,
    );
    assert!(p3.status.success());

    // Bulk propagate v1 -> v2 across all 4 handlers using --match "handler_*"
    let prop_v2 = Command::new(bin_path())
        .args([
            "store",
            "propagate",
            "--match",
            "handler_*",
            &v1_hash_12,
            "route_score_v2",
            "--store",
            store_str,
            "--compact",
        ])
        .output()
        .unwrap();
    assert!(
        prop_v2.status.success(),
        "{}",
        String::from_utf8_lossy(&prop_v2.stderr)
    );
    let prop_v2_txt = String::from_utf8_lossy(&prop_v2.stdout);
    assert!(prop_v2_txt.contains("propagated (4):"));

    // Bulk propagate v2 -> v3 with --all --only-compatible --compact
    let prop_v3 = Command::new(bin_path())
        .args([
            "store",
            "propagate",
            "--all",
            "route_score_v2",
            "route_score_v3",
            "--only-compatible",
            "--store",
            store_str,
            "--compact",
        ])
        .output()
        .unwrap();
    assert!(
        prop_v3.status.success(),
        "{}",
        String::from_utf8_lossy(&prop_v3.stderr)
    );
    let prop_v3_txt = String::from_utf8_lossy(&prop_v3.stdout);
    assert!(
        prop_v3_txt.contains("propagated (2): handler_03->"),
        "{prop_v3_txt}"
    );
    assert!(prop_v3_txt.contains("handler_04->"), "{prop_v3_txt}");
    assert!(
        prop_v3_txt.contains("rejected (2): handler_01 ["),
        "{prop_v3_txt}"
    );
    assert!(prop_v3_txt.contains("handler_02 ["), "{prop_v3_txt}");

    // Verify handler_01 stayed pure (23, []) and handler_03 got "debug" + "handled_03"
    let r1 = Command::new(bin_path())
        .args([
            "store",
            "run",
            "handler_01",
            "5",
            "cap:stdout",
            "--store",
            store_str,
        ])
        .output()
        .unwrap();
    let v1_run: Value = serde_json::from_slice(&r1.stdout).unwrap();
    assert_eq!(
        v1_run["results"],
        serde_json::json!(["I64(23)", "Cap(Stdout)"])
    );
    assert_eq!(v1_run["stdout"], serde_json::json!([]));

    let r3 = Command::new(bin_path())
        .args([
            "store",
            "run",
            "handler_03",
            "5",
            "cap:stdout",
            "--store",
            store_str,
        ])
        .output()
        .unwrap();
    let v3_run: Value = serde_json::from_slice(&r3.stdout).unwrap();
    assert_eq!(
        v3_run["results"],
        serde_json::json!(["I64(25)", "Cap(Stdout)"])
    );
    assert_eq!(v3_run["stdout"], serde_json::json!(["debug", "handled_03"]));
}
