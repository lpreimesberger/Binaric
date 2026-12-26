//! `binaric-ui`: the window shell for Binaric display-list UI apps (UI_BEDROCK_v0.21.md).
//!
//! [`app`] loads and verifies a program and applies the default-deny grant policy,
//! [`render`] draws BUI1 frames with tiny-skia and cosmic-text, [`headless`] runs an app
//! against scripted [`events`] without a display, and [`live`] runs it in a winit window.
//! [`pack`] bundles the shell and a `.bnr` into one executable.

pub mod app;
pub mod clipboard;
pub mod events;
pub mod fonts;
pub mod headless;
pub mod images;
pub mod live;
pub mod pack;
pub mod render;
