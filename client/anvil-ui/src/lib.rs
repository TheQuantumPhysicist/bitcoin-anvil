//! The UI crate's Rust side: boot, then DOM wiring (D-1-1, D-1-2).
//! Every page's forms, panels, and verdicts are wired here; the JS
//! glue is only index.html's 30s boot-timeout flip (the pending
//! state's honest failure exit) and the curtain markup's Retry.

pub mod dom;
pub mod nav;
pub mod pages;
pub mod persist;
pub mod report_view;
pub mod rows;
pub mod severity;

/// Boot: install the panic hook, then wire every page, then restore
/// the persisted form state (D-2-9: so every page's listeners exist
/// when a restored select dispatches its change), then mark the
/// shell's boot complete. Called once when the wasm module
/// instantiates.
pub fn run() {
    console_error_panic_hook::set_once();
    let doc = dom::document();
    // The round-19 secret-persistence prune runs before anything
    // renders, restores, or inventories: a stored public-key draft
    // that no longer parses as public material (an xprv pasted into
    // the xpub field by a pre-fix session) is purged from storage
    // first, so no page, restore, or Saved Data count ever sees it.
    // The purge is not silent (the round-23 finding): the boot note
    // names how many purged values classified secret-shaped, on the
    // one note strip the other boot notes render on, before any page
    // can overwrite it.
    let purged_secret_shaped = persist::prune_unparsed_public_keys();
    persist::announce_boot_prune(&doc, purged_secret_shaped);
    nav::wire(&doc);
    pages::wire_all(&doc);
    persist::init(&doc);
    // The boot's actual last act: unlock the application element the
    // static page locked (data-boot="pending" keeps the full-screen
    // boot curtain up while nothing is wired) and flip "ready", which
    // hides the curtain immediately. A panic above leaves "pending",
    // which index.html's 30s timeout honestly flips to "failed".
    dom::boot_ready(&doc);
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

#[cfg(test)]
mod tests {
    /// The served page, exactly as Trunk ships it (the file is the
    /// static surface's source of truth; the pins below are its
    /// boot-curtain contract).
    const SERVED: &str = include_str!("../index.html");

    fn has(needle: &str) -> bool {
        SERVED.contains(needle)
    }

    /// Pending shows the curtain: the body ships "pending" and the
    /// full-viewport opaque curtain ships visible in the markup (the
    /// first thing painted, before any stylesheet fetch).
    #[test]
    fn the_pending_shell_ships_the_curtain() {
        assert!(has("<body data-boot=\"pending\">"));
        assert!(has(
            "<div id=\"boot-curtain\" role=\"status\" aria-atomic=\"true\">"
        ));
        assert!(has("<span class=\"boot-wordmark\">Anvil</span>"));
        assert!(has("<span class=\"boot-spinner\" aria-hidden=\"true\">"));
        assert!(has("Starting Anvil\u{2026}"));
    }

    /// The critical overlay CSS lives INLINE in the head: the curtain
    /// covers the page at first paint, before any stylesheet fetch,
    /// so the uninitialized shell never flashes the raw page. The
    /// design's exact values pin here: the opaque surface, the
    /// z-order, the 200ms reveal delay, the 900ms spinner, the
    /// reduced-motion static ring.
    #[test]
    fn the_curtain_css_is_inline_in_the_head() {
        let head = SERVED.split("</head>").next().unwrap_or("");
        for rule in [
            "background: #0B0E12;",
            "z-index: 9999;",
            "place-items: center;",
            "animation: boot-reveal 0s linear 200ms backwards;",
            "animation: boot-rotate 900ms linear infinite;",
            "border-top-color: #F7931A;",
            "@media (prefers-reduced-motion: no-preference)",
        ] {
            assert!(
                head.contains(rule),
                "the head's critical CSS lacks {rule:?}"
            );
        }
    }

    /// Ready hides the curtain immediately (the run() last act flips
    /// the attribute; the rule is pure CSS), and the failed flip
    /// keeps the curtain up, removes the spinner, and shows the
    /// failure line and the Retry control (40px high, 8px radius,
    /// 20px below) whose own handler reloads.
    #[test]
    fn ready_hides_and_failed_shows_the_retry() {
        assert!(has(
            "body[data-boot=\"ready\"] #boot-curtain { display: none; }"
        ));
        assert!(has(
            "body[data-boot=\"failed\"] .boot-spinner,\nbody[data-boot=\"failed\"] .boot-wait { display: none; }"
        ));
        assert!(has(
            "body[data-boot=\"failed\"] .boot-fail-text { display: block; }"
        ));
        assert!(has("Anvil didn't finish starting. Reload to try again."));
        assert!(has(
            r#"<span class="boot-reason" id="boot-fail-reason"></span>"#
        ));
        assert!(has(
            "body[data-boot=\"failed\"] .boot-retry { display: inline-flex;"
        ));
        assert!(has("height: 40px;"));
        assert!(has("border-radius: 8px;"));
        assert!(has(
            "<button type=\"button\" id=\"boot-retry\" class=\"boot-retry\" onclick=\"location.reload()\">Retry</button>"
        ));
    }

    /// The pending lock is the application element (not the body): it
    /// ships inert and aria-busy, the regions lose their individual
    /// inert attributes, and the 30s glue moves focus to Retry on
    /// failure only (a successful boot never steals focus).
    #[test]
    fn the_pending_lock_is_the_application_element() {
        assert!(has("<div id=\"app\" inert aria-busy=\"true\">"));
        assert!(!has("<nav id=\"nav\" inert"));
        assert!(!has("<main id=\"main\" inert"));
        assert!(!has("<footer id=\"footer\" inert"));
        let glue = SERVED.rsplit("<script>").next().unwrap_or("");
        assert!(glue.contains("document.body.dataset.boot !== 'pending'"));
        assert!(glue.contains("getElementById('boot-retry').focus()"));
        // The failure carries the error's own one-line reason (the
        // glue's error/rejection listeners fill it; the timeout
        // names its own).
        assert!(glue.contains("if (reason && !line.textContent) line.textContent = reason;"));
        assert!(glue.contains("markBootFailed('the application script failed to load')"));
        assert!(glue.contains("markBootFailed('the application did not finish starting within 30 seconds')"));

        // A module that dies loading or running flips the failure
        // before the 30s timeout (the listener rides the module's
        // own element, so a genuine boot failure is never masked).
        assert!(glue.contains("addEventListener('error'"));
        assert!(!glue.contains("'ready'"));
    }
}
