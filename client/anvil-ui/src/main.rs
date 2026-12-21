//! The bin trunk builds (the wasm artifact's entry). The wasm32 main
//! is the module's start; the native main exists for `cargo test`.

#[cfg(target_arch = "wasm32")]
fn main() {
    anvil_ui::run();
}

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    println!("Build and serve with `trunk serve` or `trunk build --release` from client/anvil-ui.");
}
