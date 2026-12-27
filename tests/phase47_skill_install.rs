//! `binaric skill install` writes the embedded guide as an agent skill folder.

use std::path::PathBuf;
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_binaric"))
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "binaric-skill-install-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn install_dir_writes_guide_and_card_matching_cli_output() {
    let root = temp_dir("dir");
    let dir = root.join("skills").join("binaric");
    let out = bin()
        .args(["skill", "install", "--dir"])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("installed binaric skill"));

    let skill = std::fs::read_to_string(dir.join("SKILL.md")).unwrap();
    assert!(
        skill.starts_with("---\nname: binaric\n"),
        "skill frontmatter missing"
    );
    let guide = bin().arg("skill").output().unwrap();
    assert_eq!(
        skill.as_bytes(),
        guide.stdout.as_slice(),
        "SKILL.md must equal `binaric skill`"
    );

    let card = std::fs::read_to_string(dir.join("COMPACT.md")).unwrap();
    let compact = bin().args(["skill", "--compact"]).output().unwrap();
    assert_eq!(card.as_bytes(), compact.stdout.as_slice());

    // Reinstall overwrites a stale copy.
    std::fs::write(dir.join("SKILL.md"), "stale").unwrap();
    assert!(bin()
        .args(["skill", "install", "--dir"])
        .arg(&dir)
        .status()
        .unwrap()
        .success());
    assert_eq!(
        std::fs::read_to_string(dir.join("SKILL.md")).unwrap(),
        skill
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn default_target_is_user_claude_skills_and_print_path_writes_nothing() {
    let home = temp_dir("home");
    let out = bin()
        .args(["skill", "install", "--print-path"])
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .output()
        .unwrap();
    assert!(out.status.success());
    let printed = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    assert_eq!(printed, home.join(".claude").join("skills").join("binaric"));
    assert!(!printed.exists(), "--print-path must not write");
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn install_help_and_bad_args() {
    let help = bin().args(["skill", "install", "--help"]).output().unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).starts_with("usage: binaric skill install"));

    let bad = bin().args(["skill", "install", "--nope"]).output().unwrap();
    assert!(!bad.status.success());
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("unknown skill install argument '--nope'")
    );

    let skill_help = bin().args(["skill", "--help"]).output().unwrap();
    assert!(String::from_utf8_lossy(&skill_help.stdout).contains("binaric skill install"));
}
