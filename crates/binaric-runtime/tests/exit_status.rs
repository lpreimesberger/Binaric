//! v0.27a: `binaric-runtime run` ends with the status the program set with `exit_set`.

use std::path::Path;
use std::process::{Command, Output};

use binaric::bundle::Bundle;
use binaric::hash::canonicalize_and_hash;
use binaric::sexpr::parse_program;
use binaric::store::Store;

const EXIT: &str = r#"(program [io] ((%x (cap exit)) (%out (cap stdout)) (%a i64) (%b i64)) -> ((cap exit) (cap stdout) i64)
  ((%x1 %_1 %_2) (bedrock exit_set %x %a))
  ((%x2 %_3 %e) (bedrock exit_set %x1 %b))
  ((%e1 %out1) (seq %e %out))
  (%out2 (bedrock stdout_write %out1 "after"))
  (results %x2 %out2 %e1))"#;

fn run(bundle: &Path, engine: &str, a: i64, b: i64) -> Output {
    Command::new(env!("CARGO_BIN_EXE_binaric-runtime"))
        .arg("run")
        .arg(bundle)
        .args(["--engine", engine, "--"])
        .args([a.to_string(), b.to_string()])
        .output()
        .unwrap()
}

#[test]
fn the_process_ends_with_the_programs_status() {
    let dir = std::env::temp_dir().join(format!("binaric-runtime-exit-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let store = Store::open(dir.join("store")).unwrap();
    let program = canonicalize_and_hash(&parse_program(EXIT).unwrap()).unwrap();
    let hash = store.put(&program).unwrap();
    store.bind_name("app", hash).unwrap();
    let (raw, _) = Bundle::export_from_store(&store, &["app".to_string()], false, None).unwrap();
    let bundle = dir.join("app.bnr");
    std::fs::write(&bundle, raw).unwrap();

    for engine in ["birc", "interp"] {
        for (a, b, status, err) in [
            (1, 0, 0, "0"),
            (0, 1, 1, "0"),
            (1, 42, 42, "0"),
            (42, 125, 125, "0"),
            (42, -1, 42, "22"),
            (42, 126, 42, "22"),
        ] {
            let out = run(&bundle, engine, a, b);
            assert_eq!(out.status.code(), Some(status), "{engine} {a} {b}: {out:?}");
            // Set before the write, and the write still happened.
            let text = String::from_utf8(out.stdout).unwrap();
            assert_eq!(text.lines().collect::<Vec<_>>(), ["after", err]);
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
