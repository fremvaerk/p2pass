fn main() {
    // Debug builds (the tests among them) carry the element debug info that the element search
    // of `i-slint-backend-testing` needs (tests/snapshots.rs). Release builds (the bundle) do not.
    let debug = std::env::var("PROFILE").as_deref() == Ok("debug");
    let config = slint_build::CompilerConfiguration::new()
        .with_style("cupertino".into())
        .with_debug_info(debug);
    slint_build::compile_with_config("ui/app.slint", config).expect("compile ui/app.slint");
}
