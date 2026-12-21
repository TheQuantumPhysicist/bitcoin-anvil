//! The UI crate's Rust side: boot, then DOM wiring (D-1-1, D-1-2).
//! Every page's forms, panels, and verdicts are wired here; the JS
//! glue is only the loader Trunk generates.

pub mod dom;
pub mod nav;
pub mod pages;
pub mod persist;
pub mod report_view;
pub mod rows;

/// Boot: install the panic hook, then wire every page, then restore
/// the persisted form state (D-2-9: last, so every page's listeners
/// exist when a restored select dispatches its change). Called once
/// when the wasm module instantiates.
pub fn run() {
    console_error_panic_hook::set_once();
    let doc = dom::document();
    nav::wire(&doc);
    pages::wire_all(&doc);
    persist::init(&doc);
}

#[cfg(target_arch = "wasm32")]
mod wasm_entry {
    // The start attribute runs this at instantiation: the Trunk loader
    // has no other call to make.
    #[wasm_bindgen::prelude::wasm_bindgen(start)]
    fn start() {
        crate::run();
    }
}

#[cfg(not(target_arch = "wasm32"))]
/// The native build exists for `cargo test`; the UI itself runs only
/// in a browser.
pub fn main() {
    println!("Build and serve with `trunk serve` or `trunk build --release`.");
}
