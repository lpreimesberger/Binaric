//! CLI reliability fixes: parallel `store put --name` (#41) and piped stdin for
//! `binaric run` (#42).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_binaric"))
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "binaric-cli-reliability-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn put_eight_in_parallel(work: &Path, store: &Path) {
    let children: Vec<_> = (0..8)
        .map(|i| {
            let file = work.join(format!("p{i}.sexpr"));
            std::fs::write(
                &file,
                format!("(program [] () -> (i64) (%x (const i64 {i})) (results %x))"),
            )
            .unwrap();
            bin()
                .args(["store", "put"])
                .arg(&file)
                .args(["--name", &format!("n{i}"), "--store"])
                .arg(store)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    for (i, child) in children.into_iter().enumerate() {
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "put n{i} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let out = bin()
        .args(["store", "list", "--store"])
        .arg(store)
        .output()
        .unwrap();
    assert!(out.status.success());
    let listing = String::from_utf8_lossy(&out.stdout);
    for i in 0..8 {
        assert!(
            listing.contains(&format!("n{i}")),
            "name n{i} lost; list:\n{listing}"
        );
    }
}

#[test]
fn parallel_store_put_keeps_every_name_v1() {
    let work = temp_dir("put-v1");
    let store = work.join("st");
    put_eight_in_parallel(&work, &store);
    assert!(store.join("manifest.json").exists(), "expected a v1 store");
}

#[test]
fn parallel_store_put_keeps_every_name_v2() {
    let work = temp_dir("put-v2");
    let store = work.join("st");
    let out = bin()
        .args(["store", "upgrade-layout", "--store"])
        .arg(&store)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(store.join("format.json").exists(), "expected a v2 store");
    put_eight_in_parallel(&work, &store);
}

const READ_TWICE: &str =
    "(program [io] ((%s (cap stdin))) -> ((cap stdin) bool bytes i64 bool bytes i64)
  (%n (const i64 4))
  ((%s1 %ok %d %e) (bedrock stream_read %s %n))
  ((%s2 %ok2 %d2 %e2) (bedrock stream_read %s1 %n))
  (results %s2 %ok %d %e %ok2 %d2 %e2))";

const READ_TO_EOF: &str =
    "(program [io] ((%s (cap stdin))) -> ((cap stdin) bool bytes i64 bool bytes i64)
  (%n (const i64 100))
  ((%s1 %ok %d %e) (bedrock stream_read %s %n))
  ((%s2 %ok2 %d2 %e2) (bedrock stream_read %s1 %n))
  (results %s2 %ok %d %e %ok2 %d2 %e2))";

fn run_with_stdin(src: &str, extra: &[&str], input: &[u8], tag: &str) -> String {
    let work = temp_dir(tag);
    let prog = work.join("in.sexpr");
    std::fs::write(&prog, src).unwrap();
    let mut cmd = bin();
    cmd.arg("run").arg(&prog);
    for a in extra {
        if *a == "@root" {
            cmd.arg(&work);
        } else {
            cmd.arg(a);
        }
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stderr).into_owned()
}

const HELLO_THEN_EOF: &str = "results=[Cap(Stdin), Bool(true), Bytes([104, 101, 108, 108, 111, 10]), I64(0), Bool(true), Bytes([]), I64(0)]";

#[test]
fn run_stream_read_sees_piped_stdin_then_eof() {
    let err = run_with_stdin(READ_TO_EOF, &[], b"hello\n", "stdin-rec");
    assert!(err.contains(HELLO_THEN_EOF), "stderr: {err}");
}

#[test]
fn run_with_fs_root_stream_read_sees_piped_stdin_then_eof() {
    let err = run_with_stdin(READ_TO_EOF, &["--fs-root", "@root"], b"hello\n", "stdin-os");
    assert!(err.contains(HELLO_THEN_EOF), "stderr: {err}");
}

#[test]
fn run_stream_read_respects_max_len() {
    let want =
        "Bool(true), Bytes([104, 101, 108, 108]), I64(0), Bool(true), Bytes([111, 10]), I64(0)]";
    for (extra, tag) in [
        (&[][..], "stdin-chunk-rec"),
        (&["--fs-root", "@root"][..], "stdin-chunk-os"),
    ] {
        let err = run_with_stdin(READ_TWICE, extra, b"hello\n", tag);
        assert!(err.contains(want), "{tag} stderr: {err}");
    }
}
