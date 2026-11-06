//! p2pass desktop app for macOS (Slint, Skia renderer; ADR 0025).
//!
//! The crate root for `main.rs` (a thin binary over it) and for the tests in `tests/`, which use
//! `AppWindow` and `AppController`.
//!
//! macOS only (phase 1): the macOS dependencies sit in a `cfg(target_os = "macos")` section of
//! `Cargo.toml`, and the code that uses them (`platform`) has the same `cfg`.

/// The bundle id (SQ16).
pub const BUNDLE_ID: &str = "dk.fremvaerk.p2pass.desktop";

pub mod bridge;
pub mod controller;
pub mod core_api;
#[cfg(feature = "measure-first-frame")]
pub mod first_frame;
pub mod instance;
#[cfg(target_os = "macos")]
pub mod platform;
pub mod qr;
pub mod runtime;

slint::include_modules!();
