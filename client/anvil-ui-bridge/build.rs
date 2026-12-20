// Declare `frb_expand` as a known cfg name. `flutter_rust_bridge::frb`
// expands into code gated by `#[cfg(frb_expand)]`; without this
// declaration the compiler treats the cfg as unknown and the
// `unexpected_cfgs` warning fires under the workspace's `-D warnings`
// gate.
fn main() {
    println!("cargo:rustc-check-cfg=cfg(frb_expand)");
}
