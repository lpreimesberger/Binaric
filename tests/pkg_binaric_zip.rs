//! `packages/binaric-zip`: import, check, test and build the pure-Binaric ZIP reader with the
//! `binaric` binary, then run every case of `fixtures/cases.tsv` on the BIRC VM.
//! `project test` already runs the small cases on both engines.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn binaric(dir: &Path, args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_binaric"))
        .current_dir(dir)
        .args(args)
        .output()
        .expect("spawn binaric");
    assert!(
        out.status.success(),
        "binaric {:?} failed: {}",
        &args[..args.len().min(6)],
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf-8 stdout")
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("create dir");
    for entry in fs::read_dir(from).expect("read dir") {
        let path = entry.expect("dir entry").path();
        fs::copy(&path, to.join(path.file_name().expect("name"))).expect("copy");
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn binaric_zip_package() {
    let pkg = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("packages/binaric-zip");
    let work = std::env::temp_dir().join(format!("binaric-zip-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    for sub in ["src", "tests", "fixtures"] {
        copy_dir(&pkg.join(sub), &work.join(sub));
    }
    fs::copy(pkg.join("binaric.json"), work.join("binaric.json")).expect("copy manifest");

    binaric(
        &work,
        &["project", "import-dir", "src", "--store", ".binaric"],
    );
    binaric(
        &work,
        &["project", "import-dir", "tests", "--store", ".binaric"],
    );
    binaric(&work, &["project", "check", "binaric.json"]);
    binaric(&work, &["project", "test", "binaric.json"]);
    binaric(
        &work,
        &["project", "build", "--all", "--path", "binaric.json"],
    );

    // Every published cell is pure.
    let inspect = binaric(&work, &["bundle", "inspect", "build/binaric-zip.bnr"]);
    let inspect: serde_json::Value = serde_json::from_str(&inspect).expect("inspect json");
    let roots = inspect["roots"].as_array().expect("roots");
    assert_eq!(roots.len(), 7);
    for root in roots {
        assert_eq!(root["imports"]["effects"], 0, "{}", root["name"]);
    }

    let cases = fs::read_to_string(work.join("fixtures/cases.tsv")).expect("cases");
    let mut ran = 0;
    let mut too_long = 0;
    for line in cases.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        let [id, _mode, root, args, expected] = fields[..] else {
            panic!("bad case line: {line}");
        };
        let fixture = |name: &str| {
            let bytes = fs::read(work.join("fixtures").join(name)).expect("fixture");
            format!("0x{}", hex(&bytes))
        };
        let args: Vec<String> = args
            .split(' ')
            .map(|a| {
                if let Some(name) = a.strip_prefix('@') {
                    fixture(&format!("{name}.zip"))
                } else if let Some(name) = a.strip_prefix('%') {
                    fixture(&format!("{name}.head.bin"))
                } else {
                    a.to_string()
                }
            })
            .collect();
        let mut argv = vec![
            "run",
            "build/binaric-zip-tests.bnr",
            "--root",
            root,
            "--engine",
            "birc",
            "--fuel",
            "2000000",
        ];
        argv.extend(args.iter().map(String::as_str));
        // CreateProcess takes at most 32767 characters.
        if cfg!(windows) && argv.iter().map(|a| a.len() + 3).sum::<usize>() > 32_000 {
            eprintln!("{id}: arguments too long for a Windows command line; skipping");
            too_long += 1;
            continue;
        }
        let stdout = binaric(&work, &argv);
        let got = stdout.trim_end();
        if let Some(digest) = expected.strip_prefix("sha256:") {
            let body = got
                .strip_prefix("#x\"")
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or_else(|| panic!("{id}: expected bytes, got {got}"));
            let actual = hex(&binaric_crypto_rt::sha256_digest(&unhex(body)));
            assert_eq!(actual, digest, "{id}");
        } else {
            assert_eq!(got, expected, "{id}");
        }
        ran += 1;
    }
    assert!(ran + too_long >= 60, "only {ran} cases ran");
    assert!(too_long <= 10, "{too_long} cases skipped");
    let _ = fs::remove_dir_all(&work);
}
