//! p2pass desktop app for macOS (Slint, Skia renderer; ADR 0025).
//!
//! The crate root for `main.rs` (a thin binary over it) and for the tests in `tests/`, which use
//! `AppWindow` and, from Task 3, `AppController`.

pub mod core_api;
pub mod platform;
pub mod runtime;

slint::include_modules!();
