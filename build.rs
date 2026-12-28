// Copyright (c) 2026 Creative Artistic Technology Camp

//! Compile-time version stamping.
//!
//! Bakes the release version and git identity of the source tree into the
//! `binaric` binary so that `binaric version` works even when the shipped
//! tarball has no `.git` directory next to it.
//!
//! * `BINARIC_VERSION` is the release tag when HEAD sits exactly on a release
//!   tag (`0.1+N`, as produced by the Release workflow), otherwise `0.1+DEV`
//!   for local builds.
//! * `BINARIC_GIT_COMMIT` / `BINARIC_GIT_COMMIT_SHORT` are the full and short
//!   commit hashes, when `git` is available.
//! * `BINARIC_GIT_DIRTY` is `1` when the working tree has uncommitted changes
//!   to tracked files.

use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let text = text.trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn is_dirty() -> bool {
    match Command::new("git")
        .args(["diff", "--quiet", "HEAD"])
        .status()
    {
        Ok(status) => !status.success(),
        Err(_) => false,
    }
}

fn main() {
    // Re-run when the build script itself changes.
    println!("cargo:rerun-if-changed=build.rs");

    configure_windows_stack();
    embed_windows_icon("assets/logo/binaric.ico");

    // Re-run when the git identity changes (new commits, tags, or checkouts) so
    // the baked-in hash/version does not go stale in long-lived build dirs.
    // `--git-dir` is this checkout's HEAD (`.git` in a normal clone, the
    // worktree-specific dir when `.git` is a file); `--git-common-dir` is where
    // the shared refs (heads/tags) live.
    if let Some(git_dir) = git(&["rev-parse", "--git-dir"]) {
        println!("cargo:rerun-if-changed={git_dir}/HEAD");
    }
    if let Some(common_dir) = git(&["rev-parse", "--git-common-dir"]) {
        println!("cargo:rerun-if-changed={common_dir}/refs");
    }

    // Version: an explicit override wins (the runner can pass the release name),
    // then a release tag when HEAD is exactly on one, else a dev stamp.
    let version = std::env::var("BINARIC_VERSION")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| git(&["describe", "--tags", "--exact-match", "HEAD"]))
        .unwrap_or_else(|| "0.1+DEV".to_string());
    println!("cargo:rustc-env=BINARIC_VERSION={version}");

    // Git commit hashes, when available.
    if let Some(commit) = git(&["rev-parse", "HEAD"]) {
        println!("cargo:rustc-env=BINARIC_GIT_COMMIT={commit}");
    }
    if let Some(short) = git(&["rev-parse", "--short", "HEAD"]) {
        println!("cargo:rustc-env=BINARIC_GIT_COMMIT_SHORT={short}");
    }

    println!(
        "cargo:rustc-env=BINARIC_GIT_DIRTY={}",
        if is_dirty() { "1" } else { "0" }
    );
}

/// Match Linux's 8 MiB main-thread stack on Windows (MSVC defaults to 1 MiB, which ML-DSA-87
/// debug frames exceed).
fn configure_windows_stack() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let arg = match std::env::var("CARGO_CFG_TARGET_ENV").as_deref() {
        Ok("msvc") => "/STACK:8388608",
        Ok("gnu") => "-Wl,--stack,8388608",
        _ => return,
    };
    println!("cargo:rustc-link-arg-bins={arg}");
    println!("cargo:rustc-link-arg-tests={arg}");
}

/// Embed the Binaric icon (and version info) in Windows executables. A failure
/// only warns: the icon is cosmetic and must never break a build.
#[cfg(windows)]
fn embed_windows_icon(ico: &str) {
    println!("cargo:rerun-if-changed={ico}");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    res.set_icon(ico);
    if let Err(e) = res.compile() {
        println!("cargo:warning=could not embed the Windows icon: {e}");
    }
}

#[cfg(not(windows))]
fn embed_windows_icon(_ico: &str) {}
