// Copyright (c) 2026 Creative Artistic Technology Camp

//! Embeds the Binaric icon in the Windows executable.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    configure_windows_stack();
    embed_windows_icon("../../assets/logo/binaric.ico");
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
