//! `binaric-ui`: the window shell for Binaric display-list UI apps (UI_BEDROCK_v0.21.md).
//!
//! [`app`] loads and verifies a program and applies the default-deny grant policy,
//! [`render`] draws BUI1 frames with tiny-skia and cosmic-text, [`headless`] runs an app
//! against scripted [`events`] without a display, and [`live`] runs it in a winit window.
//! [`pack`] bundles the shell and a `.bnr` into one executable. [`launcher`] is the permission
//! sheet a double-clicked `.bnr` opens, and [`cli`] the command line.

pub mod app;
pub mod cli;
pub mod clipboard;
pub mod events;
pub mod fonts;
pub mod headless;
pub mod images;
pub mod launcher;
pub mod live;
pub mod pack;
pub mod render;
