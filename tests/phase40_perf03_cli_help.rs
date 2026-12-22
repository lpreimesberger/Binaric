//! perf03: every subcommand answers `--help` / `-h` with exit 0 and no file access, and
//! dispatcher commands give a crisp one-line error for a missing/unknown subcommand.

use std::path::Path;
use std::process::{Command, Output};

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new() -> Self {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!(
            "binaric-perf03-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const SUBCOMMANDS: &[&str] = &[
    "demo",
    "version",
    "check",
    "run",
    "replay",
    "step",
    "session",
    "store",
    "diff",
    "git",
    "project",
    "bundle",
    "pkg",
    "device",
    "ota",
    "bytecode",
    "emit-ll",
    "compile",
    "bench-backends",
    "cloud",
    "embed",
    "fastpaths",
    "skill",
    "key",
];

fn bin(cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_binaric"))
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("spawn binaric")
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn every_subcommand_help_succeeds_without_touching_files() {
    let dir = TempDir::new();
    for cmd in SUBCOMMANDS {
        for flag in ["--help", "-h"] {
            let out = bin(dir.0.as_path(), &[cmd, flag]);
            let (so, se) = (text(&out.stdout), text(&out.stderr));
            assert!(out.status.success(), "{cmd} {flag}: {so}\n{se}");
            assert!(!so.trim().is_empty(), "{cmd} {flag}: empty stdout");
            for s in [&so, &se] {
                assert!(
                    !s.contains("No such file or directory"),
                    "{cmd} {flag}: {s}"
                );
            }
        }
    }
    assert_eq!(
        std::fs::read_dir(dir.0.as_path()).unwrap().count(),
        0,
        "help must not create files (e.g. a .binaric store)"
    );
}

#[test]
fn store_unknown_or_missing_subcommand_is_one_line_hint() {
    let dir = TempDir::new();
    for (args, want) in [
        (vec!["store", "bogus"], "unknown store subcommand 'bogus'"),
        (vec!["store"], "missing store subcommand"),
    ] {
        let out = bin(dir.0.as_path(), &args);
        assert!(!out.status.success());
        let se = text(&out.stderr);
        assert!(se.lines().count() < 5, "{se}");
        assert!(se.contains(want), "{se}");
        assert!(se.contains("binaric store help"), "{se}");
        assert!(se.contains("put, list"), "{se}");
    }
}

#[test]
fn other_dispatchers_give_short_unknown_subcommand_errors() {
    let dir = TempDir::new();
    for cmd in [
        "cloud", "project", "key", "session", "git", "bundle", "ota", "pkg", "device",
    ] {
        let out = bin(dir.0.as_path(), &[cmd, "bogus"]);
        assert!(!out.status.success(), "{cmd}");
        let se = text(&out.stderr);
        assert!(se.lines().count() < 5, "{cmd}: {se}");
        assert!(se.contains(&format!("binaric {cmd} help")), "{cmd}: {se}");
    }
}

#[test]
fn bare_help_does_not_shadow_a_real_file() {
    let dir = TempDir::new();
    let out = bin(dir.0.as_path(), &["check", "help"]);
    assert!(out.status.success());
    assert!(text(&out.stdout).contains("usage: binaric check"));

    std::fs::write(
        dir.0.as_path().join("help"),
        "(program [] () -> (i64) (%x (const i64 1)) (results %x))",
    )
    .unwrap();
    let out = bin(dir.0.as_path(), &["check", "help"]);
    assert!(!text(&out.stdout).contains("usage: binaric check"));
    assert!(out.status.success(), "{}", text(&out.stderr));
}

#[test]
fn nested_subcommand_help_succeeds_without_touching_files() {
    let dir = TempDir::new();
    let nested: &[(&[&str], bool)] = &[
        (&["store", "put"], true),
        (&["store", "show"], true),
        (&["store", "propagate"], true),
        (&["store", "run"], true),
        (&["store", "list"], true),
        (&["store", "export"], true),
        (&["store", "import"], true),
        (&["store", "--store", ".binaric", "show"], true),
        (&["cloud", "audit"], true),
        (&["cloud", "invoke"], true),
        (&["cloud", "serve"], true),
        (&["project", "check"], true),
        (&["project", "test"], true),
        (&["project", "build"], true),
        (&["project", "import-dir"], true),
        (&["bundle", "verify"], true),
        (&["bundle", "inspect"], true),
        (&["bundle", "keygen"], true),
        (&["bundle", "sign"], true),
        (&["key", "create"], true),
        (&["key", "info"], true),
        (&["key", "attest"], true),
        (&["session", "show"], true),
        (&["git", "init"], true),
        (&["ota", "sign"], true),
        (&["pkg", "search"], true),
        (&["pkg", "pin"], true),
        (&["pkg", "get"], false),
    ];
    for (prefix, concise) in nested {
        for flag in ["--help", "-h"] {
            let mut argv: Vec<&str> = prefix.to_vec();
            argv.push(flag);
            let out = bin(dir.0.as_path(), &argv);
            let (so, se) = (text(&out.stdout), text(&out.stderr));
            assert!(out.status.success(), "{argv:?}: {so}\n{se}");
            assert!(!so.trim().is_empty(), "{argv:?}: empty stdout");
            if *concise {
                assert!(so.lines().count() < 10, "{argv:?} too verbose:\n{so}");
            }
            for s in [&so, &se] {
                assert!(!s.contains("No such file or directory"), "{argv:?}: {s}");
                assert!(!s.contains("unknown option"), "{argv:?}: {s}");
            }
        }
    }
    assert_eq!(
        std::fs::read_dir(dir.0.as_path()).unwrap().count(),
        0,
        "nested help must not create files"
    );

    // Missing file on `store put` prints a concise 1-line usage hint instead of store_help().
    let out = bin(dir.0.as_path(), &["store", "put"]);
    assert!(!out.status.success());
    let se = text(&out.stderr);
    assert!(se.lines().count() < 5, "{se}");
    assert!(se.contains("usage: binaric store put"), "{se}");
}
