// Copyright (c) 2026 Creative Artistic Technology Camp

//! Embeds the Binaric icon in the Windows executable.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    embed_windows_icon("../../assets/logo/binaric.ico");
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

