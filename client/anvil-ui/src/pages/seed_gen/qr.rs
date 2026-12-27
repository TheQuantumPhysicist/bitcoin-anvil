//! The Seed QR card and the import-from-QR flow, over the engine's
//! seed/qr doors.
//!
//! - The CARD (the display side): the loaded mnemonic's QR, one of
//!   four payload forms (the 4-letter words form, the numeric form,
//!   the two compact byte forms), rendered as an inline SVG from the
//!   matrix the wasm door returns. The QR IS the seed: the figure
//!   exists only while the explicit reveal holds - masked until
//!   shown, cleared by the page's re-mask rule (tab switch, page
//!   leave, visibility loss, reset), and wiped on Clear session.
//! - The IMPORT (the load side): a pasted payload or an uploaded
//!   image, both through the SAME decode chain; the decoded words
//!   land in the import field (the one existing words path), the
//!   paste field clears on success (one copy of the secret on the
//!   page), and a failed decode renders the honest refusal. The
//!   image is read in-session and never persisted; large images
//!   downscale at the canvas before the luminance plane crosses to
//!   the engine. No live camera in this build: a paste and an image
//!   file are the two supported sources.

use crate::dom::{element, listen};
use crate::report_view::{render, render_error};
use anvil_wasm::report::{Badge, BadgeKind, InspectionReport, Row, Verdict};
use anvil_wasm::seed::qr::SeedQrSource;
use std::sync::atomic::{AtomicU32, Ordering};
use wasm_bindgen::JsCast;
use web_sys::{
    Document, HtmlButtonElement, HtmlCanvasElement, HtmlElement, HtmlInputElement,
    HtmlSelectElement,
};

/// The SVG namespace (the QR figure is the page's only SVG).
const SVG_NS: &str = "http://www.w3.org/2000/svg";

static IMPORT_REVISION: AtomicU32 = AtomicU32::new(0);

pub fn advance_import() -> u32 {
    IMPORT_REVISION
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1)
}

fn current_import(ticket: u32) -> bool {
    ticket == IMPORT_REVISION.load(Ordering::Relaxed)
}

#[test]
fn a_new_import_or_reset_invalidates_pending_images() {
    let older = advance_import();
    let newer = advance_import();
    assert!(!current_import(older));
    assert!(current_import(newer));
    advance_import();
    assert!(!current_import(newer));
}

pub fn wire(doc: &Document) {
    // The card's reveal toggle: show renders the matrix for the
    // chosen variant; hide clears the figure (the mask is the safe
    // default).
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlButtonElement>(doc, "seed-qr-reveal"),
        "click",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            toggle_reveal(&doc);
        },
    );
    // The variant select: a change re-renders only while revealed.
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlSelectElement>(doc, "seed-qr-variant"),
        "change",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            if revealed(&doc) {
                show_reveal(&doc);
            }
        },
    );
    listen(
        &element::<HtmlInputElement>(doc, "seed-qr-import-payload"),
        "input",
        |_: web_sys::Event| {
            advance_import();
        },
    );
    // The import's load button: the paste payload through the chain.
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlButtonElement>(doc, "seed-qr-import-load"),
        "click",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            load_pasted_payload(&doc);
        },
    );
    // The import's image input: read in-session, never persisted.
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlInputElement>(doc, "seed-qr-import-file"),
        "change",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            load_image_payload(&doc);
        },
    );
    // The camera scan: the live video through the SAME decode chain.
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlButtonElement>(doc, "seed-qr-camera-start"),
        "click",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            start_camera(&doc);
        },
    );
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlButtonElement>(doc, "seed-qr-camera-stop"),
        "click",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            stop_camera(&doc);
        },
    );
}

// --- the camera scan ----------------------------------------------------------
//
// The live scan feeds the image leg's decode chain: every grabbed
// frame downsamples at a canvas, flattens to the luminance plane and
// crosses to the engine's detector. The import ticket guards the
// loop (a new import, a reset or a page re-mask ends any older scan);
// a found QR stops the camera and lands the words through the one
// existing import path. Nothing from the camera persists.

thread_local! {
    static CAMERA_STREAM: std::cell::RefCell<Option<web_sys::MediaStream>> =
        const { std::cell::RefCell::new(None) };
    static CAMERA_RAF: std::cell::RefCell<Option<i32>> =
        const { std::cell::RefCell::new(None) };
}

fn start_camera(doc: &Document) {
    advance_import();
    let Some(window) = web_sys::window() else {
        return;
    };
    let devices = window.navigator().media_devices();
    let Ok(devices) = devices else {
        return render_camera_refusal(
            doc,
            "This browser cannot open a camera from here. Use the image upload or paste the payload.",
        );
    };
    let constraints = web_sys::MediaStreamConstraints::new();
    constraints.set_video(&true.into());
    let doc = doc.clone();
    wasm_bindgen_futures::spawn_local(async move {
        let opened = match devices.get_user_media_with_constraints(&constraints) {
            Ok(promise) => wasm_bindgen_futures::JsFuture::from(promise).await,
            Err(error) => Err(error),
        };
        if !current_import(camera_ticket()) {
            // A newer import or a reset started meanwhile: drop this
            // stream untouched.
            if let Ok(stream) = opened
                && let Ok(stream) = stream.dyn_into::<web_sys::MediaStream>()
            {
                stop_stream(&stream);
            }
            return;
        }
        match opened.and_then(|value| value.dyn_into::<web_sys::MediaStream>()) {
            Ok(stream) => {
                let video = element::<web_sys::HtmlVideoElement>(&doc, "seed-qr-camera-video");
                video.set_src_object(Some(&stream));
                CAMERA_STREAM.replace(Some(stream));
                element::<HtmlElement>(&doc, "seed-qr-camera-live").set_hidden(false);
                element::<HtmlButtonElement>(&doc, "seed-qr-camera-start").set_hidden(true);
                grab_frame(&doc, camera_ticket());
            }
            Err(_) => {
                render_camera_refusal(
                    &doc,
                    "The camera did not open (a permission was denied, no camera exists, or this page is not in a secure context). Use the image upload or paste the payload.",
                );
            }
        }
    });
}

/// The scan's ticket: the import revision at the camera's own start
/// (a camera run is itself an import; the loop dies with it).
fn camera_ticket() -> u32 {
    IMPORT_REVISION.load(Ordering::Relaxed)
}

/// One animation-frame pass: the video's next frame, decoded. A
/// found QR stops the scan and lands the words; a silent decode
/// schedules the next pass. An unsized video (the stream still
/// negotiating) waits a frame.
fn grab_frame(doc: &Document, ticket: u32) {
    if !current_import(ticket) {
        return;
    }
    let video = element::<web_sys::HtmlVideoElement>(doc, "seed-qr-camera-video");
    let (width, height) = (video.video_width(), video.video_height());
    if width == 0 || height == 0 {
        schedule_next(doc, ticket);
        return;
    }
    let (scaled_w, scaled_h) = anvil_wasm::seed::qr::downscaled_dimensions(width, height);
    let Some((context, _canvas)) = canvas_for(doc, scaled_w, scaled_h) else {
        stop_camera(doc);
        render_camera_refusal(
            doc,
            "The page could not prepare the camera frame. Use the image upload or paste the payload.",
        );
        return;
    };
    if context
        .draw_image_with_html_video_element_and_dw_and_dh(
            &video,
            0.0,
            0.0,
            f64::from(scaled_w),
            f64::from(scaled_h),
        )
        .is_err()
    {
        schedule_next(doc, ticket);
        return;
    }
    let Ok(image_data) = context.get_image_data(0.0, 0.0, f64::from(scaled_w), f64::from(scaled_h))
    else {
        schedule_next(doc, ticket);
        return;
    };
    let luma = anvil_wasm::seed::qr::luma_plane(&image_data.data().0);
    match anvil_wasm::seed::qr::decode_seed_qr_image_typed(scaled_w, scaled_h, &luma) {
        Ok(decoded) => {
            stop_camera(doc);
            element::<HtmlInputElement>(doc, "seed-import-words")
                .set_value(&decoded.mnemonic_words.join(" "));
            element::<HtmlInputElement>(doc, "seed-qr-import-payload").set_value("");
            element::<HtmlInputElement>(doc, "seed-qr-import-file").set_value("");
            dispatch_import_words(doc);
            render_loaded_report(doc, &decoded.source, decoded.mnemonic_words.len());
        }
        Err(_) => schedule_next(doc, ticket),
    }
}

/// The canvas for a frame grab: a scratch element at the scaled size.
fn canvas_for(
    doc: &Document,
    width: u32,
    height: u32,
) -> Option<(web_sys::CanvasRenderingContext2d, HtmlCanvasElement)> {
    let canvas = doc
        .create_element("canvas")
        .ok()?
        .dyn_into::<HtmlCanvasElement>()
        .ok()?;
    canvas.set_width(width);
    canvas.set_height(height);
    let context = canvas
        .get_context("2d")
        .ok()?
        .and_then(|context| context.dyn_into::<web_sys::CanvasRenderingContext2d>().ok())?;
    Some((context, canvas))
}

/// The next frame's pass (the loop's only heartbeat).
fn schedule_next(doc: &Document, ticket: u32) {
    let Some(window) = web_sys::window() else {
        return;
    };
    let doc = doc.clone();
    let callback = wasm_bindgen::closure::Closure::once(move |_: wasm_bindgen::JsValue| {
        grab_frame(&doc, ticket);
    });
    let id = window
        .request_animation_frame(callback.as_ref().unchecked_ref())
        .unwrap_or_default();
    CAMERA_RAF.replace(Some(id));
    // The once-closure must live until the frame fires: parked, and
    // dropped (cancelled) by stop_camera or replaced by the next pass.
    PARKED_RAF.replace(Some(callback));
}

type RafClosure = wasm_bindgen::closure::Closure<dyn FnMut(wasm_bindgen::JsValue)>;

thread_local! {
    static PARKED_RAF: std::cell::RefCell<Option<RafClosure>> =
        const { std::cell::RefCell::new(None) };
}

fn stop_camera(doc: &Document) {
    if let Some(id) = CAMERA_RAF.take()
        && let Some(window) = web_sys::window()
    {
        window.cancel_animation_frame(id).ok();
    }
    PARKED_RAF.take();
    if let Some(stream) = CAMERA_STREAM.take() {
        stop_stream(&stream);
    }
    element::<HtmlElement>(doc, "seed-qr-camera-live").set_hidden(true);
    element::<HtmlButtonElement>(doc, "seed-qr-camera-start").set_hidden(false);
}

/// The stream's tracks all end (the camera's indicator light clears).
fn stop_stream(stream: &web_sys::MediaStream) {
    for track in stream.get_tracks().into_iter() {
        let Ok(track) = track.dyn_into::<web_sys::MediaStreamTrack>() else {
            continue;
        };
        track.stop();
    }
}

/// The camera leg's refusal: the honest sentence in the slot.
fn render_camera_refusal(doc: &Document, detail: &str) {
    let slot = element::<HtmlElement>(doc, "seed-qr-import-verdict");
    slot.set_text_content(None);
    slot.set_hidden(true);
    render_error(
        &slot,
        detail,
        "Try the image upload, or paste the payload instead.",
        None,
    );
    slot.set_hidden(false);
    slot.set_class_name("fill-report");
}

/// The card's sync pass: the card shows exactly when the page holds
/// a valid mnemonic (either mode). The import's state is NOT cleared here: a
/// delegated input event fires for every keystroke in the paste
/// field itself, so a words-absent clear would wipe the draft being
/// typed. The import state's transitions belong to their owners:
/// the successful load, reset_downstream, and re_mask_secrets.
/// Called from the workbench's sync.
pub fn sync_qr(doc: &Document, live: bool) {
    element::<HtmlElement>(doc, "seed-qr-card").set_hidden(!live);
    if !live {
        clear_reveal(doc);
    }
}

/// The card's clear (the re-mask rule and every words reset): the
/// figure drops, the button resets. The variant choice stays (it is
/// not a secret).
pub fn clear_reveal(doc: &Document) {
    let verdict = element::<HtmlElement>(doc, "seed-qr-reveal-verdict");
    verdict.set_text_content(None);
    verdict.set_hidden(true);
    let figure = element::<HtmlElement>(doc, "seed-qr-figure");
    figure.set_text_content(None);
    figure.set_hidden(true);
    element::<HtmlButtonElement>(doc, "seed-qr-reveal").set_text_content(Some("Show Seed QR"));
}

/// The import's clear (the words died, so their source dies with
/// them): the paste field's and the file input's values, plus the
/// slot's verdict. The next successful load re-renders it.
pub fn clear_import(doc: &Document) {
    advance_import();
    element::<HtmlInputElement>(doc, "seed-qr-import-payload").set_value("");
    element::<HtmlInputElement>(doc, "seed-qr-import-file").set_value("");
    let slot = element::<HtmlElement>(doc, "seed-qr-import-verdict");
    slot.set_text_content(None);
    slot.set_hidden(true);
}

/// Whether the QR is currently revealed: the button's label is the
/// reveal state's one source (the figure's content follows it).
fn revealed(doc: &Document) -> bool {
    element::<HtmlButtonElement>(doc, "seed-qr-reveal")
        .text_content()
        .as_deref()
        == Some("Hide Seed QR")
}

/// The reveal toggle: render or clear.
fn toggle_reveal(doc: &Document) {
    if revealed(doc) {
        clear_reveal(doc);
        return;
    }
    show_reveal(doc);
}

fn show_reveal(doc: &Document) {
    clear_reveal(doc);
    match render_revealed(doc) {
        Ok(()) => element::<HtmlButtonElement>(doc, "seed-qr-reveal")
            .set_text_content(Some("Hide Seed QR")),
        Err(refusal) => {
            let slot = element::<HtmlElement>(doc, "seed-qr-reveal-verdict");
            render_error(
                &slot,
                &refusal.to_string(),
                "Check the mnemonic and the selected QR format, then try again.",
                None,
            );
            slot.set_hidden(false);
            slot.set_class_name("fill-report");
        }
    }
}

/// Renders the revealed QR from the current words: the door builds
/// the payload and the matrix, the figure draws one SVG path for the
/// dark modules (no canvas), a white tile keeps it scannable in any
/// theme.
fn render_revealed(doc: &Document) -> Result<(), anvil_wasm::seed::qr::SeedQrRefusal> {
    let words = super::current_words(doc).unwrap_or_default();
    let variant: anvil_wasm::seed::qr::SeedQrVariant =
        element::<HtmlSelectElement>(doc, "seed-qr-variant")
            .value()
            .parse()
            .map_err(|_| {
                // The select's options are the engine's names; a
                // mismatch is a markup defect, not user input.
                anvil_wasm::seed::qr::SeedQrRefusal::Unrecognized {
                    detail: "the payload form select holds an unknown name".to_owned(),
                }
            })?;
    let matrix = anvil_wasm::seed::qr::render_seed_qr_typed(&words, variant)?;
    let figure = element::<HtmlElement>(doc, "seed-qr-figure");
    figure.set_text_content(None);
    let svg = doc
        .create_element_ns(Some(SVG_NS), "svg")
        .expect("an svg element creates")
        .dyn_into::<web_sys::SvgElement>()
        .expect("an svg element is an svg");
    svg.set_attribute("viewBox", &format!("0 0 {} {}", matrix.side, matrix.side))
        .ok();
    svg.set_attribute("class", "seed-qr-svg").ok();
    svg.set_attribute("role", "img").ok();
    svg.set_attribute(
        "aria-label",
        "Seed QR code. Anyone who scans this holds the funds.",
    )
    .ok();
    let side = usize::try_from(matrix.side).expect("the matrix side is positive");
    let mut path = String::with_capacity(matrix.modules.len() * 14);
    for (position, module) in matrix.modules.chars().enumerate() {
        if module == '1' {
            let x = position % side;
            let y = position / side;
            path.push_str(&format!("M{x} {y}h1v1h-1z"));
        }
    }
    let shape = doc
        .create_element_ns(Some(SVG_NS), "path")
        .expect("a path element creates")
        .dyn_into::<web_sys::SvgPathElement>()
        .expect("a path element is a path");
    shape.set_attribute("d", &path).ok();
    shape.set_attribute("fill", "#000").ok();
    svg.append_child(&shape).ok();
    figure.append_child(&svg).ok();
    figure.set_hidden(false);
    Ok(())
}

/// The paste leg: the payload through the decode chain; on success
/// the words land in the import field (the one existing words path),
/// the paste field clears (one copy of the secret on the page), and
/// the decoded-form report renders after the words' own invalidation
/// has run. On refusal the honest report renders in the slot.
fn load_pasted_payload(doc: &Document) {
    advance_import();
    let payload_field = element::<HtmlInputElement>(doc, "seed-qr-import-payload");
    let payload = payload_field.value();
    let decoded = match anvil_wasm::seed::qr::decode_seed_qr_typed(&payload) {
        Ok(decoded) => decoded,
        Err(refusal) => return render_import_refusal(doc, &refusal.to_string()),
    };
    element::<HtmlInputElement>(doc, "seed-import-words")
        .set_value(&decoded.mnemonic_words.join(" "));
    payload_field.set_value("");
    dispatch_import_words(doc);
    render_loaded_report(doc, &decoded.source, decoded.mnemonic_words.len());
}

/// The image leg: the file input's first file, decoded in-session.
/// The bitmap downsamples at the canvas (the cap above), the pixels
/// flatten to the luminance plane (alpha over white), and the engine
/// door runs the QR detector plus the same decode chain.
fn load_image_payload(doc: &Document) {
    let ticket = advance_import();
    let Some(file) = element::<HtmlInputElement>(doc, "seed-qr-import-file")
        .files()
        .and_then(|list| list.item(0))
    else {
        return;
    };
    let Some(promise) =
        web_sys::window().and_then(|window| window.create_image_bitmap_with_blob(&file).ok())
    else {
        return render_image_refusal(
            doc,
            "The browser refused to decode this image. Try a PNG or JPEG, or paste the payload instead.",
        );
    };
    let doc = doc.clone();
    wasm_bindgen_futures::spawn_local(async move {
        let result = wasm_bindgen_futures::JsFuture::from(promise).await;
        if !current_import(ticket) {
            return;
        }
        let bitmap = match result.and_then(|value| value.dyn_into::<web_sys::ImageBitmap>()) {
            Ok(bitmap) => bitmap,
            Err(_) => {
                return render_image_refusal(
                    &doc,
                    "This image could not be opened. Save the QR as a PNG or JPEG and try again, or paste the payload instead.",
                );
            }
        };
        // The canvas downscale: the larger side at the engine's cap,
        // the aspect kept (a QR survives a smooth downsample; it does
        // not survive a megapixel plane crossing to the detector).
        let (scaled_w, scaled_h) =
            anvil_wasm::seed::qr::downscaled_dimensions(bitmap.width(), bitmap.height());
        let Some(canvas) = doc
            .create_element("canvas")
            .ok()
            .and_then(|element| element.dyn_into::<HtmlCanvasElement>().ok())
        else {
            return render_image_refusal(
                &doc,
                "The page could not prepare the image for reading. Try another image or paste the payload instead.",
            );
        };
        canvas.set_width(scaled_w);
        canvas.set_height(scaled_h);
        let Some(context) = canvas
            .get_context("2d")
            .ok()
            .flatten()
            .and_then(|value| value.dyn_into::<web_sys::CanvasRenderingContext2d>().ok())
        else {
            return render_image_refusal(
                &doc,
                "The page could not prepare the image for reading. Try another image or paste the payload instead.",
            );
        };
        if context
            .draw_image_with_image_bitmap_and_dw_and_dh(
                &bitmap,
                0.0,
                0.0,
                f64::from(scaled_w),
                f64::from(scaled_h),
            )
            .is_err()
        {
            return render_image_refusal(
                &doc,
                "The page could not draw the image for reading. Try another image or paste the payload instead.",
            );
        }
        let Ok(image_data) =
            context.get_image_data(0.0, 0.0, f64::from(scaled_w), f64::from(scaled_h))
        else {
            return render_image_refusal(
                &doc,
                "The page could not read the image pixels. Try another image or paste the payload instead.",
            );
        };
        let luma = anvil_wasm::seed::qr::luma_plane(&image_data.data().0);
        drop(bitmap);
        match anvil_wasm::seed::qr::decode_seed_qr_image_typed(scaled_w, scaled_h, &luma) {
            Ok(decoded) => {
                element::<HtmlInputElement>(&doc, "seed-import-words")
                    .set_value(&decoded.mnemonic_words.join(" "));
                element::<HtmlInputElement>(&doc, "seed-qr-import-payload").set_value("");
                element::<HtmlInputElement>(&doc, "seed-qr-import-file").set_value("");
                dispatch_import_words(&doc);
                render_loaded_report(&doc, &decoded.source, decoded.mnemonic_words.len());
            }
            Err(refusal) => {
                render_image_refusal(
                    &doc,
                    &format!(
                        "{} Try a sharper or larger photo of the QR, or paste the payload instead.",
                        refusal
                    ),
                );
            }
        }
    });
}

/// The words field's input dispatch: the load's words go through the
/// ONE existing path (the field's own listener re-checks, re-syncs,
/// and re-renders the verdict).
fn dispatch_import_words(doc: &Document) {
    super::dispatch(doc, "seed-import-words", "input");
}

/// The load's success report: the payload form and the word count,
/// rendered after the words' own invalidation (so the reset's clear
/// cannot eat it).
fn render_loaded_report(doc: &Document, source: &anvil_wasm::seed::qr::SeedQrSource, count: usize) {
    let slot = element::<HtmlElement>(doc, "seed-qr-import-verdict");
    let form: &'static str = (*source).into();
    let (kind, reason) = checksum_evidence(*source);
    render(
        &slot,
        &InspectionReport {
            heading: "Seed QR loaded".into(),
            badge: Badge::new(kind, "Payload decoded"),
            rows: vec![
                Row::text("Payload form", form_label(form)),
                Row::text("Word count", count.to_string()),
            ],
            evidence: vec![],
            verdict: Verdict {
                conclusion: format!(
                    "The QR payload decoded to a {count}-word mnemonic; the words are now in the mnemonic field."
                ),
                reason: reason.into(),
                evidence: vec![],
                next_action:
                    "Check the words field's verdict, then continue to the passphrase stage.".into(),
            },
        },
    );
}

/// The paste leg's refusal: the honest sentence in the slot, the
/// paste field focused, everything entered preserved (D-2-6).
pub fn render_import_refusal(doc: &Document, detail: &str) {
    let slot = element::<HtmlElement>(doc, "seed-qr-import-verdict");
    slot.set_text_content(None);
    slot.set_hidden(true);
    render_error(
        &slot,
        detail,
        "Paste the payload again, or type the words into the mnemonic field directly.",
        Some("seed-qr-import-payload"),
    );
    slot.set_hidden(false);
    slot.set_class_name("fill-report");
    element::<HtmlInputElement>(doc, "seed-qr-import-payload")
        .focus()
        .ok();
}

/// The image leg's refusal: the honest sentence in the slot.
fn render_image_refusal(doc: &Document, detail: &str) {
    let slot = element::<HtmlElement>(doc, "seed-qr-import-verdict");
    slot.set_text_content(None);
    slot.set_hidden(true);
    render_error(
        &slot,
        detail,
        "Try a sharper or larger photo of the QR, or paste the payload instead.",
        Some("seed-qr-import-file"),
    );
    slot.set_hidden(false);
    slot.set_class_name("fill-report");
}

const fn checksum_evidence(source: SeedQrSource) -> (BadgeKind, &'static str) {
    match source {
        SeedQrSource::Words
        | SeedQrSource::Abbreviated
        | SeedQrSource::Numeric
        | SeedQrSource::CompactCanonical => (
            BadgeKind::Verified,
            "The BIP 39 checksum was verified locally.",
        ),
        SeedQrSource::CompactEntropy | SeedQrSource::UrSeed => (
            BadgeKind::Decoded,
            "The BIP 39 checksum was generated from the entropy bytes. There was no BIP 39 checksum to verify. Changing one byte produces a different valid mnemonic.",
        ),
    }
}

#[cfg(test)]
#[test]
fn checksum_claims_follow_the_payload() {
    for source in [
        SeedQrSource::Words,
        SeedQrSource::Abbreviated,
        SeedQrSource::Numeric,
        SeedQrSource::CompactCanonical,
    ] {
        assert_eq!(
            checksum_evidence(source),
            (
                BadgeKind::Verified,
                "The BIP 39 checksum was verified locally."
            )
        );
    }
    for source in [SeedQrSource::CompactEntropy, SeedQrSource::UrSeed] {
        assert_eq!(
            checksum_evidence(source),
            (
                BadgeKind::Decoded,
                "The BIP 39 checksum was generated from the entropy bytes. There was no BIP 39 checksum to verify. Changing one byte produces a different valid mnemonic."
            )
        );
    }
}

/// The decode source's display label.
fn form_label(form: &str) -> String {
    match form {
        "words" => "Full BIP 39 words".to_owned(),
        "abbreviated" => "abbreviated words (unique prefixes)".to_owned(),
        "numeric" => "Numeric (4 digits per word)".to_owned(),
        "ur_seed" => "UR seed QR (ur:seed/)".to_owned(),
        "compact_entropy" => "Compact bytes (entropy only)".to_owned(),
        "compact_canonical" => "Canonical compact bytes".to_owned(),
        other => format!("unknown form {other:?}"),
    }
}
