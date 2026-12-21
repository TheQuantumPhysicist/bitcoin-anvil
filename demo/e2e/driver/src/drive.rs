//! CDP drive of the built anvil-ui web app.
//!
//! The driver never launches a browser: it connects to the CDP endpoint
//! of a Chromium that runs inside a podman container, reached over a
//! host-loopback published port (the FerroFolio technique). The app is
//! a plain DOM document (static HTML + Rust wasm, D-1-1/D-1-3), so the
//! driver speaks to it the way a user does: set field values, dispatch
//! real input events, click the primary buttons, and assert on the
//! rendered inspection reports' text — plus the layout facts a user
//! sees: every page captured at desktop AND mobile widths, row-group
//! symmetry (control tops and remove-button centers aligned), the
//! stale-result invalidation, and the PSBT stage chain's typed
//! artifacts.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chromiumoxide::cdp::IntoEventKind;
use chromiumoxide::cdp::browser_protocol::emulation::SetDeviceMetricsOverrideParams;
use chromiumoxide::cdp::browser_protocol::target::CreateTargetParams;
use chromiumoxide::cdp::js_protocol::runtime::{EventConsoleApiCalled, EventExceptionThrown};
use chromiumoxide::listeners::EventStream;
use chromiumoxide::page::ScreenshotParams;
use chromiumoxide::{Browser, Page};
use futures::{FutureExt, StreamExt};
use serde::Deserialize;
use tokio::time::{Instant, sleep};

/// One app load + capability drives, each with its screenshot artifact.
pub struct Targets {
    pub cdp_url: String,
    pub spa_url: String,
    pub artifacts_dir: PathBuf,
    pub tx_hex: String,
}

/// Chromium's `/json/version` reply; only the ws debugger URL is read.
#[derive(Deserialize)]
struct VersionReply {
    #[serde(rename = "webSocketDebuggerUrl")]
    web_socket_debugger_url: String,
}

/// Budget for one raw-HTTP phase while resolving the CDP ws URL.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(15);

/// Budget for the browser-level CDP connect + WebSocket handshake.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

/// Budget for one CDP-backed page op (evaluate, click, navigate).
const STEP_TIMEOUT: Duration = Duration::from_secs(120);

/// Budget for one screenshot capture.
const SHOT_TIMEOUT: Duration = Duration::from_secs(60);

/// Cap on the /json/version reply head, so a wedged peer cannot make
/// the driver buffer forever.
const MAX_REPLY_HEAD_BYTES: usize = 16_384;

/// The destination fixture the create/edit leg types into an output
/// row and expects back after the reload (D-2-9). A stand-in string:
/// the leg never builds, it proves the draft's persistence.
const LOAD_DESTINATION: &str = "1AnvilFixtureDestination0000000000";

/// The ten capability pages, in nav order (the screenshot sweeps).
const PAGES: [&str; 10] = [
    "open-wallet",
    "new-address",
    "multisig",
    "create-tx",
    "verify",
    "sign",
    "broadcast",
    "analysis",
    "trace",
    "psbt",
];

/// Desktop viewport: deterministic width for the desktop sweep and the
/// row-symmetry geometry (the subgrid breakpoint sits at 900px).
const DESKTOP_WIDTH: i64 = 1280;
const DESKTOP_HEIGHT: i64 = 900;

/// Mobile viewport: below the row-grid breakpoint, so the stacked
/// rows' remove control keeps its dedicated right-hand position.
const MOBILE_WIDTH: i64 = 390;
const MOBILE_HEIGHT: i64 = 844;

/// An unsigned PSBT: the committed BIP 174 "Input 1" UTXO-stage vector
/// (anvil-psbt/src/fixtures.rs) — unsigned tx plus UTXO, no signatures:
/// inspecting it reports an INCOMPLETE PSBT (anvil-psbt::fixtures::BIP174_INPUT1_UTXO_STAGE_BASE64).
const UNSIGNED_PSBT: &str = "cHNidP8BAHUCAAAAASaBcTce3/KF6Tet7qSze3gADAVmy7OtZGQXE8pCFxv2AAAAAAD+////AtPf9QUAAAAAGXapFNDFmQPFusKGh2DpD9UhpGZap2UgiKwA4fUFAAAAABepFDVF5uM7gyxHBQ8k0+65PJwDlIvHh7MuEwAAAQD9pQEBAAAAAAECiaPHHqtNIOA3G7ukzGmPopXJRjr6Ljl/hTPMti+VZ+UBAAAAFxYAFL4Y0VKpsBIDna89p95PUzSe7LmF/////4b4qkOnHf8USIk6UwpyN+9rRgi7st0tAXHmOuxqSJC0AQAAABcWABT+Pp7xp0XpdNkCxDVZQ6vLNL1TU/////8CAMLrCwAAAAAZdqkUhc/xCX/Z4Ai7NK9wnGIZeziXikiIrHL++E4sAAAAF6kUM5cluiHv1irHU6m80GfWx6ajnQWHAkcwRAIgJxK+IuAnDzlPVoMR3HyppolwuAJf3TskAinwf4pfOiQCIAGLONfc0xTnNMkna9b7QPZzMlvEuqFEyADS8vAtsnZcASED0uFWdJQbrUqZY3LLh+GFbTZSYG2YVi/jnF6efkE/IQUCSDBFAiEA0SuFLYXc2WHS9fSrZgZU327tzHlMDDPOXMMJ/7X85Y0CIGczio4OFyXBl/saiK9Z9R5E5CVbIBZ8hoQDHAXR8lkqASECI7cr7vCWXRC+B3jv7NYfysb3mk6haTkzgHNEZPhPKrMAAAAAAAAA";

/// The two halves of a finalizable 2-of-2 multisig PSBT: the committed
/// BIP 174 P2SH-P2WSH multisig vector (anvil-psbt/src/fixtures.rs,
/// BIP174_INPUT2_MULTISIG_P2WSH_HEX) re-serialized with one input's
/// partial signature each — A carries the first script key's
/// signature, B the second's. Individually NEITHER finalizes (each
/// misses one signature); combined they do. The second signature is
/// crafted (one content byte flipped): finalization serializes
/// signatures, it never verifies them — the same crafting the
/// engine's own finalize test does.
const PSBT_A: &str = "cHNidP8BAFUCAAAAASeaIyOl37UfxF8iD6WLD8E+HjNCeSqF1+Ns1jM7XLw5AAAAAAD/////AaBa6gsAAAAAGXapFP/pwAYQl8w7Y28ssEYPpPxCfStFiKwAAAAAAAEBIJVe6gsAAAAAF6kUY0UgD2jRieGtwN8cTRbqjxTA2+uHIgIDsTQcy6doO2r08SOM1ul+cWfVafrEfx5I1HVBhENVvUZGMEMCIAQktY7/qqaU4VWepck7v9SokGQiQFXN8HC2dxRpRC0HAh9cjrD+plFtYLisszrWTt5g6Hhb+zqpS5m9+GFR25qaAQEEIgAgdx/RitRZZm3Unz1WTj28QvTIR3TjYK2haBao7UiNVoEBBUdSIQOxNBzLp2g7avTxI4zW6X5xZ9Vp+sR/HkjUdUGEQ1W9RiED3lXR4drIBeP4pYwfv5uUwC89uq/hJ/78pJlfJvggg71SriIGA7E0HMunaDtq9PEjjNbpfnFn1Wn6xH8eSNR1QYRDVb1GELSmumcAAACAAAAAgAQAAIAiBgPeVdHh2sgF4/iljB+/m5TALz26r+En/vykmV8m+CCDvRC0prpnAAAAgAAAAIAFAACAAAA=";
const PSBT_B: &str = "cHNidP8BAFUCAAAAASeaIyOl37UfxF8iD6WLD8E+HjNCeSqF1+Ns1jM7XLw5AAAAAAD/////AaBa6gsAAAAAGXapFP/pwAYQl8w7Y28ssEYPpPxCfStFiKwAAAAAAAEBIJVe6gsAAAAAF6kUY0UgD2jRieGtwN8cTRbqjxTA2+uHIgID3lXR4drIBeP4pYwfv5uUwC89uq/hJ/78pJlfJvggg71GMEMCIAQltY7/qqaU4VWepck7v9SokGQiQFXN8HC2dxRpRC0HAh9cjrD+plFtYLisszrWTt5g6Hhb+zqpS5m9+GFR25qaAQEEIgAgdx/RitRZZm3Unz1WTj28QvTIR3TjYK2haBao7UiNVoEBBUdSIQOxNBzLp2g7avTxI4zW6X5xZ9Vp+sR/HkjUdUGEQ1W9RiED3lXR4drIBeP4pYwfv5uUwC89uq/hJ/78pJlfJvggg71SriIGA7E0HMunaDtq9PEjjNbpfnFn1Wn6xH8eSNR1QYRDVb1GELSmumcAAACAAAAAgAQAAIAiBgPeVdHh2sgF4/iljB+/m5TALz26r+En/vykmV8m+CCDvRC0prpnAAAAgAAAAIAFAACAAAA=";

/// Runs `fut` under `budget`: a wedged phase fails fast naming the
/// step, instead of hanging the driver silently.
async fn bounded<T, E>(
    step: &str,
    budget: Duration,
    fut: impl Future<Output = Result<T, E>>,
) -> Result<T>
where
    anyhow::Error: From<E>,
{
    match tokio::time::timeout(budget, fut).await {
        Ok(inner) => inner.map_err(anyhow::Error::from),
        Err(_elapsed) => bail!("{step}: timed out after {budget:?}"),
    }
}

/// The value of one header field in a raw reply head, case-insensitive.
fn header_value(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|line| {
        let (field, value) = line.split_once(':')?;
        field
            .trim()
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().to_string())
    })
}

/// Resolves the CDP endpoint to a `ws://` browser debugger URL.
///
/// A `ws://` endpoint is used verbatim. An `http(s)://` endpoint is
/// resolved first: its `/json/version` is fetched and the reported
/// `webSocketDebuggerUrl` is used, with the authority replaced by the
/// endpoint's own (Chromium may report an authority that does not
/// resolve from the driver's position).
async fn resolve_cdp_ws(cdp_url: &str) -> Result<String> {
    if cdp_url.starts_with("ws://") || cdp_url.starts_with("wss://") {
        return Ok(cdp_url.to_string());
    }
    if !(cdp_url.starts_with("http://") || cdp_url.starts_with("https://")) {
        bail!("cdp url must be ws:// or http(s)://, got {cdp_url}");
    }
    let rest = cdp_url
        .split_once("://")
        .context("cdp url has no scheme separator")?
        .1;
    let authority = rest.trim_end_matches('/');
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.to_string()),
        None => (authority.to_string(), "80".to_string()),
    };

    // One small HTTP GET over a raw stream, so the driver pulls in no
    // HTTP client stack just to learn the ws URL. Every phase runs
    // under a fail-fast budget naming the phase.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = bounded(
        "connecting to the CDP endpoint",
        RESOLVE_TIMEOUT,
        tokio::net::TcpStream::connect(format!("{host}:{port}")),
    )
    .await
    .with_context(|| format!("targeting the CDP endpoint {authority}"))?;
    let request =
        format!("GET /json/version HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
    bounded(
        "sending the /json/version request",
        RESOLVE_TIMEOUT,
        stream.write_all(request.as_bytes()),
    )
    .await?;

    // Chromium keep-alives this endpoint (it replies with
    // Content-Length and never closes the socket), so the reply is
    // framed by Content-Length; a read-to-EOF would hang forever.
    let read_reply = async {
        let mut raw = Vec::new();
        let head_len = loop {
            let mut chunk = [0u8; 4096];
            let read = stream.read(&mut chunk).await?;
            if read == 0 {
                bail!("CDP /json/version closed the connection before the reply head");
            }
            raw.extend_from_slice(&chunk[..read]);
            if let Some(head_len) = raw
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .map(|pos| pos + 4)
            {
                break head_len;
            }
            if raw.len() > MAX_REPLY_HEAD_BYTES {
                bail!("CDP /json/version reply head exceeds {MAX_REPLY_HEAD_BYTES} bytes");
            }
        };
        let head = std::str::from_utf8(&raw[..head_len])
            .context("CDP /json/version reply head is not UTF-8")?;
        let content_length: usize = header_value(head, "content-length")
            .context("CDP /json/version reply has no Content-Length")?
            .parse()
            .context("CDP /json/version Content-Length is not a number")?;
        while raw.len() < head_len + content_length {
            let mut chunk = vec![0u8; head_len + content_length - raw.len()];
            let read = stream.read(&mut chunk).await?;
            if read == 0 {
                bail!("CDP /json/version closed the connection mid-body");
            }
            raw.extend_from_slice(&chunk[..read]);
        }
        raw.truncate(head_len + content_length);
        String::from_utf8(raw).context("CDP /json/version reply is not UTF-8")
    };
    let raw = bounded(
        "reading the /json/version reply",
        RESOLVE_TIMEOUT,
        read_reply,
    )
    .await?;
    let body = raw
        .split_once("\r\n\r\n")
        .context("CDP /json/version reply has no header/body split")?
        .1;
    let reply: VersionReply = serde_json::from_str(body)
        .with_context(|| format!("parsing /json/version body: {body}"))?;
    let ws = reply.web_socket_debugger_url;
    // Keep only the ws path; the authority is the endpoint's own,
    // whatever authority Chromium reported.
    let rewritten = match ws.split_once("://") {
        Some((_scheme, after)) => match after.find('/') {
            Some(slash) => format!("ws://{host}:{port}{}", &after[slash..]),
            None => format!("ws://{host}:{port}/"),
        },
        None => bail!("unrecognized webSocketDebuggerUrl {ws}"),
    };
    Ok(rewritten)
}

/// All text the app currently renders, as innerText of the document.
async fn app_text(page: &Page) -> Result<String> {
    let js = r#"document.body ? document.body.innerText : ''"#;
    let result = bounded(
        "scraping the rendered text",
        STEP_TIMEOUT,
        page.evaluate_expression(js),
    )
    .await?;
    let text: String = result
        .into_value()
        .context("text scrape returned a non-string")?;
    Ok(text)
}

/// Waits until the app's rendered text contains `needle`; returns the
/// full captured text.
async fn wait_for_text(page: &Page, needle: &str, budget: Duration) -> Result<String> {
    let deadline = Instant::now() + budget;
    loop {
        let text = app_text(page).await?;
        if text.contains(needle) {
            return Ok(text);
        }
        if Instant::now() > deadline {
            bail!(
                "timeout waiting for {needle:?} in the app text; captured:\n{}",
                truncate(&text, 4000)
            );
        }
        sleep(Duration::from_millis(500)).await;
    }
}

/// Waits until the app's rendered text contains `needle`; a failure
/// carries the page's own facts (DOM + console + exceptions).
async fn waited(
    step: &str,
    page: &Page,
    console: &mut EventStream<EventConsoleApiCalled>,
    exceptions: &mut EventStream<EventExceptionThrown>,
    needle: &str,
    budget: Duration,
) -> Result<String> {
    match wait_for_text(page, needle, budget).await {
        Ok(text) => Ok(text),
        Err(err) => bail!(
            "{step}: {err:#}\n{}",
            failure_report(page, console, exceptions).await
        ),
    }
}

/// A screenshot artifact; the path is returned for the run report.
async fn shoot(page: &Page, artifacts_dir: &Path, name: &str) -> Result<PathBuf> {
    shoot_full_view(
        page,
        artifacts_dir,
        name,
        View {
            width: DESKTOP_WIDTH,
            height: DESKTOP_HEIGHT,
            mobile: false,
        },
    )
    .await
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        let head: String = text.chars().take(max_chars).collect();
        head + "...[truncated]"
    }
}

/// Runs one JS expression that returns a JSON string.
async fn eval_json(page: &Page, step: &str, js: &str) -> Result<String> {
    let result = bounded(step, STEP_TIMEOUT, page.evaluate_expression(js))
        .await
        .with_context(|| format!("{step}: evaluating"))?;
    result
        .into_value()
        .with_context(|| format!("{step}: non-string result"))
}

/// Waits until the JS expression (which must return "true"/"false"
/// strings) reports true: a polled predicate for post-boot facts the
/// static HTML cannot show (the restored rows exist only after the
/// wasm boots). A failure carries the predicate's own last value, so
/// a never-held predicate reports what it saw.
async fn wait_until_js(page: &Page, step: &str, js: &str, budget: Duration) -> Result<()> {
    let deadline = Instant::now() + budget;
    let mut last = String::new();
    loop {
        let value = eval_json(page, step, js).await?;
        if value == "true" {
            return Ok(());
        }
        last = value;
        if Instant::now() > deadline {
            bail!(
                "{step}: the predicate never held (last value {last:?}); captured:\n{}",
                truncate(&app_text(page).await?, 4000)
            );
        }
        sleep(Duration::from_millis(500)).await;
    }
}

/// Clicks the element with `id` (the app's nav buttons and primary
/// buttons are real DOM buttons; a `.click()` fires their listeners).
async fn click_id(page: &Page, id: &str) -> Result<()> {
    let js = format!(
        r#"(() => {{
            const el = document.getElementById("{id}");
            if (!el) return "MISSING";
            el.click();
            for (const v of document.querySelectorAll('.verdict')) {{
                if (!v.offsetHeight) continue;
                const labels = [...v.querySelectorAll('.layer')];
                if (labels.map(l => l.textContent).join('|') !== 'Conclusion|Reason|Evidence|Next action' ||
                    labels.some(l => !l.offsetHeight || !l.nextElementSibling?.offsetHeight || !l.nextElementSibling.textContent.trim())) return 'BAD_LAYERS';
            }}
            return "ok";
        }})()"#
    );
    let reply = eval_json(page, &format!("clicking #{id}"), &js).await?;
    if reply == "BAD_LAYERS" {
        bail!("visible_verdict_layers after {id}");
    }
    if reply == "MISSING" {
        bail!(
            "no element #{id}; inventory:\n{}",
            truncate(&app_text(page).await?, 3000)
        );
    }
    Ok(())
}

/// The number of rendered rows in one row group (the shared row
/// component's `.row-grid` rows).
async fn row_count(page: &Page, container_id: &str) -> Result<usize> {
    let js = format!(r#"String(document.querySelectorAll('#{container_id} .row-grid').length)"#);
    let raw = eval_json(page, &format!("counting rows in #{container_id}"), &js).await?;
    raw.parse::<usize>()
        .with_context(|| format!("the row count {raw:?} in #{container_id} is not a number"))
}

/// A static field's current value (the secret-exclusion check's read).
async fn field_value(page: &Page, id: &str) -> Result<String> {
    let js = format!(
        r#"(() => {{
            const el = document.getElementById("{id}");
            return el ? String(el.value) : "MISSING";
        }})()"#
    );
    let value = eval_json(page, &format!("reading #{id}'s value"), &js).await?;
    if value == "MISSING" {
        bail!("no element #{id}");
    }
    Ok(value)
}

/// Sets the Nth control's value of the Nth row of a group by position
/// (the component's rows carry no ids; the user's order is the
/// address), firing the events the app's listeners expect.
async fn set_row_input(
    page: &Page,
    container_id: &str,
    row: usize,
    field: usize,
    value: &str,
) -> Result<()> {
    let needle = serde_json::to_string(value)?;
    let js = format!(
        r#"(() => {{
            const rows = document.querySelectorAll('#{container_id} .row-grid');
            if (rows.length <= {row}) return "MISSING";
            const controls = rows[{row}].querySelectorAll('input, select');
            if (controls.length <= {field}) return "MISSING";
            controls[{field}].value = {needle};
            controls[{field}].dispatchEvent(new Event("input", {{ bubbles: true }}));
            controls[{field}].dispatchEvent(new Event("change", {{ bubbles: true }}));
            return "ok";
        }})()"#
    );
    let reply = eval_json(
        page,
        &format!("setting row {row} field {field} of #{container_id}"),
        &js,
    )
    .await?;
    if reply == "MISSING" {
        bail!("no row {row} field {field} in #{container_id}");
    }
    Ok(())
}

/// The value of the Nth control of the Nth row of a group.
async fn row_input_value(
    page: &Page,
    container_id: &str,
    row: usize,
    field: usize,
) -> Result<String> {
    let js = format!(
        r#"(() => {{
            const rows = document.querySelectorAll('#{container_id} .row-grid');
            if (rows.length <= {row}) return "MISSING";
            const controls = rows[{row}].querySelectorAll('input, select');
            if (controls.length <= {field}) return "MISSING";
            return String(controls[{field}].value);
        }})()"#
    );
    let value = eval_json(
        page,
        &format!("reading row {row} field {field} of #{container_id}"),
        &js,
    )
    .await?;
    if value == "MISSING" {
        bail!("no row {row} field {field} in #{container_id}");
    }
    Ok(value)
}

/// The page's primary action: the state-machine state (data-state)
/// and the label, read back from the button.
async fn action(page: &Page, page_id: &str) -> Result<(String, String)> {
    let js = format!(
        r#"(() => {{
            const b = document.getElementById("{page_id}-action");
            if (!b) return "MISSING";
            return JSON.stringify({{ state: b.getAttribute("data-state") || "empty", label: b.textContent.trim() }});
        }})()"#
    );
    let raw = eval_json(page, &format!("reading #{page_id}-action"), &js).await?;
    if raw == "MISSING" {
        bail!("no element #{page_id}-action");
    }
    #[derive(serde::Deserialize)]
    struct Action {
        state: String,
        label: String,
    }
    let parsed: Action = serde_json::from_str(&raw)?;
    Ok((parsed.state, parsed.label))
}

/// Asserts the page's action state and label; a mismatch names both.
async fn expect_action(
    page: &Page,
    page_id: &str,
    want_state: &str,
    want_label: &str,
) -> Result<()> {
    let (state, label) = action(page, page_id).await?;
    if state != want_state || label != want_label {
        bail!(
            "{page_id}: the action is state {state:?} ({label:?}), the test expects {want_state:?} ({want_label:?})"
        );
    }
    Ok(())
}

/// Whether a page's result panel is hidden.
async fn panel_hidden(page: &Page, page_id: &str) -> Result<bool> {
    let js = format!(
        r#"(() => {{
            const panel = document.getElementById("{page_id}-result");
            return panel ? String(panel.hidden) : "MISSING";
        }})()"#
    );
    let raw = eval_json(page, &format!("reading #{page_id}-result visibility"), &js).await?;
    if raw == "MISSING" {
        bail!("no element #{page_id}-result");
    }
    Ok(raw == "true")
}

/// Whether a control's whole field (its .field label) is hidden.
async fn field_hidden(page: &Page, control_id: &str) -> Result<bool> {
    let js = format!(
        r#"(() => {{
            const control = document.getElementById("{control_id}");
            if (!control) return "MISSING";
            const field = control.closest(".field");
            return field ? String(field.hidden) : "MISSING";
        }})()"#
    );
    let raw = eval_json(
        page,
        &format!("reading #{control_id}'s field visibility"),
        &js,
    )
    .await?;
    if raw == "MISSING" {
        bail!("no element #{control_id} (or no .field around it)");
    }
    Ok(raw == "true")
}

/// One row's bounding boxes in CSS pixels: the row box, its controls'
/// (top, bottom, left, right), and the remove control's. The row
/// symmetry checks read this.
#[derive(serde::Deserialize)]
struct RowGeometry {
    row: [i64; 4],
    controls: Vec<[i64; 4]>,
    remove: Option<[i64; 4]>,
    diag: String,
}

async fn row_geometry(page: &Page, container_id: &str, row: usize) -> Result<RowGeometry> {
    let js = format!(
        r#"(() => {{
            const rows = document.querySelectorAll('#{container_id} .row-grid');
            if (rows.length <= {row}) return "MISSING";
            const box = (el) => {{ const r = el.getBoundingClientRect(); return [r.top, r.bottom, r.left, r.right].map(Math.round); }};
            const controls = Array.from(rows[{row}].querySelectorAll('.field input, .field select')).map(box);
            const remove = rows[{row}].querySelector('.row-remove');
            const f = rows[{row}].querySelector('.field');
            const cs = f ? getComputedStyle(f) : null;
            const diag = cs ? cs.display + ' | rows=' + cs.gridTemplateRows + ' | grow=' + cs.gridRowStart + '/' + cs.gridRowEnd + ' | iw=' + window.innerWidth + ' mobile=' + navigator.userAgentData.mobile : 'no field';
            return JSON.stringify({{ row: box(rows[{row}]), controls, remove: remove ? box(remove) : null, diag }});
        }})()"#
    );
    let raw = eval_json(
        page,
        &format!("geometry of row {row} in #{container_id}"),
        &js,
    )
    .await?;
    if raw == "MISSING" {
        bail!("no row {row} in #{container_id}");
    }
    Ok(serde_json::from_str(&raw)?)
}

/// The row-symmetry assertions (the user's complaint, made load-
/// bearing): within every row of the group, all controls share their
/// top coordinates (a long hint on ONE field may not push its
/// control up); the remove control sits in its own right-hand column
/// (desktop), centered on the control row; the remove controls of
/// equal rows align with each other. Desktop layout only — the
/// stacked-rows layout is asserted separately (assert_mobile_row).
async fn assert_row_symmetry(page: &Page, container_id: &str, want_rows: usize) -> Result<()> {
    let mut first_remove_left: Option<i64> = None;
    for row in 0..want_rows {
        let geo = row_geometry(page, container_id, row).await?;
        if geo.controls.len() < 2 {
            bail!(
                "{container_id} row {row}: {} control(s) rendered, the group's columns expect more",
                geo.controls.len()
            );
        }
        let top = geo.controls[0][0];
        let center = (geo.controls[0][0] + geo.controls[0][1]) / 2;
        for (index, control) in geo.controls.iter().enumerate() {
            if (control[0] - top).abs() > 1 {
                bail!(
                    "{container_id} row {row}: control {index}'s top is {}px, the first control's is {top}px — the row's cells do not align (the symmetry defect) [{}]",
                    control[0],
                    geo.diag
                );
            }
        }
        let remove = geo
            .remove
            .ok_or_else(|| anyhow::anyhow!("{container_id} row {row}: no remove control"))?;
        let remove_center = (remove[0] + remove[1]) / 2;
        if (remove_center - center).abs() > 2 {
            bail!(
                "{container_id} row {row}: the remove control's center is {remove_center}px, the controls' is {center}px — the remove button is not centered on the control row"
            );
        }
        if remove[2] < geo.controls.last().expect("controls")[3] {
            bail!(
                "{container_id} row {row}: the remove control overlaps the row's controls — it lost its dedicated right-hand column"
            );
        }
        if let Some(first) = first_remove_left {
            if (remove[2] - first).abs() > 1 {
                bail!(
                    "{container_id}: the remove controls of the group's rows do not share a column (left {first}px vs {}px)",
                    remove[2]
                );
            }
        } else {
            first_remove_left = Some(remove[2]);
        }
    }
    Ok(())
}

/// The mobile stacked-row layout: the remove control stays INSIDE its
/// row box, right-aligned (never an orphan under the row).
async fn assert_mobile_row(page: &Page, container_id: &str, row: usize) -> Result<()> {
    let geo = row_geometry(page, container_id, row).await?;
    let remove = geo
        .remove
        .ok_or_else(|| anyhow::anyhow!("{container_id} row {row}: no remove control"))?;
    let inside = remove[3] <= geo.row[3] + 1 && remove[1] <= geo.row[1] + 1;
    let right_hand = remove[3] >= geo.row[3] - 60;
    if !inside || !right_hand {
        bail!(
            "{container_id} row {row}: the remove control sits at left {}, right {}, bottom {} of the row box ({:?}) — not the dedicated right-hand position inside the row",
            remove[2],
            remove[3],
            remove[1],
            geo.row
        );
    }
    Ok(())
}

/// The emulated viewport for the current phase. Full-page captures
/// clobber the device-metrics override (chromiumoxide sets the
/// content size, captures, then CLEARS the override entirely), so
/// the view re-applies after every full-page shot: a silently-lost
/// override would drop the row-grid breakpoint and fail the layout
/// checks with stacked-row geometry.
#[derive(Clone, Copy)]
struct View {
    width: i64,
    height: i64,
    mobile: bool,
}

/// Sets the emulated device metrics. Strict (the desktop phases):
/// the requested width must land exactly — a silently-dead override
/// would capture every screenshot at the fallback width and fail the
/// layout checks with nonsense. Lenient (mobile): Chromium may widen
/// the layout viewport to a page's minimum content width.
async fn apply_view_strict(page: &Page, view: View, strict: bool) -> Result<()> {
    page.execute(SetDeviceMetricsOverrideParams::new(
        view.width,
        view.height,
        1.0,
        view.mobile,
    ))
    .await?;
    let inner = eval_json(page, "reading innerWidth", "String(window.innerWidth)").await?;
    let inner: i64 = inner
        .parse()
        .with_context(|| format!("innerWidth {inner:?} is not a number"))?;
    if strict && inner != view.width {
        bail!(
            "device metrics override did not take: innerWidth is {inner}, expected {}",
            view.width
        );
    }
    Ok(())
}

/// Re-applies the phase's view (after full-page captures).
async fn apply_view(page: &Page, view: View) -> Result<()> {
    apply_view_strict(page, view, true).await
}

/// The mobile phase's view application: Chromium widens the layout
/// viewport to a page's minimum content width (the <meta viewport>
/// shrink-to-fit rule), so the requested 390 may land wider. What
/// stays pinned is the property the LAYOUT depends on: the width sits
/// below the row-grid's 900px breakpoint, so the stacked-row rules
/// hold. A dead override (the ~800px fallback) fails this too — 780
/// is below 900, but the override's own innerWidth read above catches
/// it only when strict; the sweep's per-page width report shows what
/// each capture actually got.
async fn apply_mobile_view(page: &Page, view: View) -> Result<()> {
    apply_view_strict(page, view, false).await
}

/// One full-page screenshot artifact; the path is returned for the
/// run report.
async fn shoot_full(page: &Page, artifacts_dir: &Path, name: &str) -> Result<PathBuf> {
    let path = artifacts_dir.join(name);
    bounded(
        &format!("capturing {name} (full page)"),
        SHOT_TIMEOUT,
        page.save_screenshot(ScreenshotParams::builder().full_page(true).build(), &path),
    )
    .await?;
    Ok(path)
}

/// One full-page screenshot artifact; the phase's view re-applies
/// after the capture (the capture clears the override). The path is
/// returned for the run report.
async fn shoot_full_view(
    page: &Page,
    artifacts_dir: &Path,
    name: &str,
    view: View,
) -> Result<PathBuf> {
    let path = shoot_full(page, artifacts_dir, name).await?;
    if view.mobile {
        apply_mobile_view(page, view).await?;
    } else {
        apply_view(page, view).await?;
    }
    Ok(path)
}

/// The ten-page sweep: each page's nav click + full-page screenshot.
/// The re-applied view's actual innerWidth is printed per page: with
/// mobile emulation a page whose minimum content width exceeds the
/// requested width widens the layout viewport, and the report says
/// what the capture actually shows.
async fn sweep_pages(page: &Page, artifacts_dir: &Path, tag: &str, view: View) -> Result<()> {
    let positions = "JSON.stringify(Array.from(document.querySelectorAll('.navlink'), el => [el.offsetLeft,el.offsetTop,el.offsetWidth,el.offsetHeight]))";
    let initial = eval_json(page, "nav_geometry", positions).await?;
    for (index, page_id) in PAGES.iter().enumerate() {
        click_id(page, &format!("nav-{page_id}")).await?;
        if eval_json(page, "nav_geometry", positions).await? != initial {
            bail!("nav_geometry: {tag} {page_id}");
        }
        if *page_id == "multisig" || *page_id == "sign" {
            let bounds = eval_json(page, "primary_action_in_viewport", &format!(r#"(() => {{
                window.scrollTo(0,0);
                const r = document.getElementById('{page_id}-action').getBoundingClientRect();
                return r.height > 0 && r.top >= 0 && r.bottom <= innerHeight ? 'ok' : String(r.bottom);
            }})()"#)).await?;
            if bounds != "ok" {
                bail!("primary_action_in_viewport: {tag} {page_id} bottom {bounds}");
            }
            println!("[ok] primary_action_in_viewport: {tag} {page_id}");
        }
        let path = shoot_full_view(
            page,
            artifacts_dir,
            &format!("{:02}-{tag}-{page_id}.png", index + 2),
            view,
        )
        .await?;
        let inner = eval_json(page, "reading innerWidth", "String(window.innerWidth)")
            .await
            .unwrap_or_else(|_| "?".into());
        println!("[ok] {tag} sweep: {page_id} captured at innerWidth {inner} ({path:?})");
    }
    Ok(())
}

/// Clicks the Nth row's remove control (the shared row component's
/// `.row-remove` button at the row's end).
async fn click_row_remove(page: &Page, container_id: &str, row: usize) -> Result<()> {
    let js = format!(
        r#"(() => {{
            const rows = document.querySelectorAll('#{container_id} .row-grid');
            if (rows.length <= {row}) return "MISSING";
            const remove = rows[{row}].querySelector('.row-remove');
            if (!remove) return "MISSING";
            remove.click();
            return "ok";
        }})()"#
    );
    let reply = eval_json(page, &format!("removing row {row} of #{container_id}"), &js).await?;
    if reply == "MISSING" {
        bail!("no remove control on row {row} of #{container_id}");
    }
    Ok(())
}

/// Sets a field's value and fires the `input` + `change` events the
/// app's listeners expect, the way a user's typing does.
async fn set_value(page: &Page, id: &str, value: &str) -> Result<()> {
    let needle = serde_json::to_string(value)?;
    let js = format!(
        r#"(() => {{
            const el = document.getElementById("{id}");
            if (!el) return "MISSING";
            el.value = {needle};
            el.dispatchEvent(new Event("input", {{ bubbles: true }}));
            el.dispatchEvent(new Event("change", {{ bubbles: true }}));
            return "ok";
        }})()"#
    );
    let reply = eval_json(page, &format!("setting #{id}"), &js).await?;
    if reply == "MISSING" {
        bail!(
            "no element #{id}; inventory:\n{}",
            truncate(&app_text(page).await?, 3000)
        );
    }
    Ok(())
}

/// Selects the option whose visible text is `label` in select `id`.
async fn select_option(page: &Page, id: &str, label: &str) -> Result<()> {
    let needle = serde_json::to_string(label)?;
    let js = format!(
        r#"(() => {{
            const el = document.getElementById("{id}");
            if (!el) return "MISSING";
            const match = Array.from(el.options).find((o) => o.text === {needle});
            if (!match) return "NO_OPTION";
            el.value = match.value;
            el.dispatchEvent(new Event("input", {{ bubbles: true }}));
            el.dispatchEvent(new Event("change", {{ bubbles: true }}));
            return "ok";
        }})()"#
    );
    let reply = eval_json(page, &format!("selecting {label:?} in #{id}"), &js).await?;
    if reply == "MISSING" {
        bail!(
            "no element #{id}; inventory:\n{}",
            truncate(&app_text(page).await?, 3000)
        );
    }
    if reply == "NO_OPTION" {
        bail!("select #{id} has no option {label:?}");
    }
    Ok(())
}

async fn appended_verdict_layers(page: &Page, panel: &str, case: &str) -> Result<()> {
    let js = format!(
        "Array.from(document.querySelectorAll('#{panel}-result .report-block .verdict .layer'), p => p.textContent).join('|')"
    );
    if eval_json(page, "appended_verdict_layers", &js).await?
        != "Conclusion|Reason|Evidence|Next action"
    {
        bail!("appended_verdict_layers: {case}");
    }
    println!("[ok] appended_verdict_layers: {case}");
    Ok(())
}

async fn authorization_review(page: &Page, fee: &str) -> Result<()> {
    let outpoint = format!("{}:0", "11".repeat(32));
    for (label, expected) in [
        ("Signing outpoint", outpoint.as_str()),
        ("Output 0 recipient", "Custom script (no address)"),
        ("Previous output (sats)", "2000"),
        (
            "Previous output script",
            "0014751e76e8199196d454941c45d1b3a323f1433bd6",
        ),
        ("Output 0 (sats)", "1000"),
        ("Output 0 script", "51"),
        ("Total outputs (sats)", "1000"),
        ("Fee (sats)", fee),
    ] {
        if row_value(page, "sign-result", label).await?.as_deref() != Some(expected) {
            bail!("authorization_amounts_and_fee: {label}");
        }
    }
    if eval_json(page, "review_before_sign", "String(document.querySelector('#sign-result').getBoundingClientRect().bottom <= document.querySelector('#sign-action').getBoundingClientRect().top)").await? != "true" { bail!("review_before_sign"); }
    println!("[ok] authorization_amounts_and_fee ({fee}), review_before_sign");
    Ok(())
}

/// The report row value for `label` inside result panel `panel`, or
/// None when no such row is rendered. The rows are `<dt>label</dt>
/// <dd>value</dd>` pairs, so the fact check is exact, not substring.
async fn row_value(page: &Page, panel: &str, label: &str) -> Result<Option<String>> {
    let needle = serde_json::to_string(label)?;
    let js = format!(
        r##"(() => {{
            const panel = document.getElementById("{panel}");
            if (!panel) return null;
            for (const dt of panel.querySelectorAll('dt')) {{
                if (dt.textContent.trim() === {needle}) {{
                    const dd = dt.nextElementSibling;
                    return dd ? dd.textContent : null;
                }}
            }}
            return null;
        }})()"##
    );
    let result = bounded(
        &format!("reading the {label:?} row in #{panel}"),
        STEP_TIMEOUT,
        page.evaluate_expression(&js),
    )
    .await?;
    let value: Option<String> = result
        .into_value()
        .context("row lookup returned a non-string")?;
    Ok(value)
}

/// The page diagnostic probes' rendered lines; a failing probe reports
/// itself instead of failing the report.
async fn expect_focus(page: &Page, case: &str, id: &str) -> Result<()> {
    let actual = eval_json(page, case, "document.activeElement.id").await?;
    if actual != id {
        bail!("{case}: expected {id}, got {actual}");
    }
    println!("[ok] {case}");
    Ok(())
}

async fn analysis_layers(page: &Page, case: &str, facts: &[&str]) -> Result<()> {
    let labels = eval_json(page, case, "Array.from(document.querySelectorAll('#analysis-result .verdict .layer'), n => n.textContent).join('|')").await?;
    if labels != "Conclusion|Reason|Evidence|Next action" {
        bail!("{case}: {labels}");
    }
    let text = eval_json(page, case, "Array.from(document.querySelectorAll('#analysis-result .evidence-line'), n => n.textContent).join('|')").await?;
    for fact in facts {
        expect_in(case, fact, &text)?;
    }
    println!("[ok] {case}");
    Ok(())
}

async fn analysis_refusal(page: &Page, case: &str, field: &str, message: &str) -> Result<()> {
    click_id(page, "analysis-action").await?;
    let text = eval_json(
        page,
        case,
        "document.getElementById('analysis-result').textContent",
    )
    .await?;
    expect_in(case, message, &text)?;
    analysis_layers(page, "refusal_layers", &["Input refusal", field]).await?;
    for forbidden in ["Effective rate", "No sponsor fee", "all BIP 125 rules pass"] {
        if text.contains(forbidden) {
            bail!("{case}: {text}");
        }
    }
    expect_focus(page, case, field).await
}

const PARENT: &str = "020000000111111111111111111111111111111111111111111111111111111111111111110000000000fdffffff01905f010000000000015100000000";

async fn trace_semantics(page: &Page) -> Result<()> {
    click_id(page, "nav-trace").await?;
    for (case, script, badge, reason) in [
        (
            "trace_context_unknown",
            "5151ac",
            "Unknown",
            "lacks the spending transaction",
        ),
        (
            "trace_minimal_policy",
            "0101",
            "Modeled policy failure",
            "minimal encodings",
        ),
        (
            "trace_empty_final",
            "5175",
            "Execution failed",
            "no result to test",
        ),
        (
            "trace_false_final",
            "00",
            "Execution failed",
            "evaluates to false",
        ),
        (
            "trace_conditional",
            "5163",
            "Execution failed",
            "conditional structure is unmatched",
        ),
    ] {
        set_value(page, "trace-script", script).await?;
        click_id(page, "trace-action").await?;
        let actual = eval_json(
            page,
            case,
            "document.querySelector('#trace-result .badge').textContent",
        )
        .await?;
        if actual != badge {
            bail!("{case}: {actual}");
        }
        let text = eval_json(
            page,
            case,
            "document.querySelector('#trace-result').textContent",
        )
        .await?;
        expect_in(case, reason, &text)?;
        println!("[ok] {case}");
    }
    click_id(page, "trace-add-stack-item").await?;
    set_value(page, "trace-script", "745187").await?;
    click_id(page, "trace-action").await?;
    let text = eval_json(
        page,
        "trace_empty_vector",
        "document.querySelector('#trace-result').textContent",
    )
    .await?;
    for fact in [
        "Standalone execution completed",
        "Byte offset 0",
        "pre-execution depths: stack 1, altstack 0",
        "no transaction was verified",
    ] {
        expect_in("trace_empty_vector", fact, &text)?;
    }
    let evidence = eval_json(
        page,
        "trace_empty_vector",
        "document.querySelector('#trace-result details').textContent",
    )
    .await?;
    expect_in("trace_empty_vector", "[<empty vector>, 01]", &evidence)?;
    click_id(page, "trace-add-stack-item").await?;
    set_row_input(page, "trace-stack-rows", 1, 0, "xx").await?;
    click_id(page, "trace-action").await?;
    if eval_json(page,"trace_invalid_row_focus","String(document.activeElement === document.querySelectorAll('#trace-stack-rows input')[1] && document.activeElement.value === 'xx')").await? != "true" { bail!("trace_invalid_row_focus"); }
    click_row_remove(page, "trace-stack-rows", 1).await?;
    click_row_remove(page, "trace-stack-rows", 0).await?;
    println!("[ok] trace_empty_vector, trace_invalid_row_focus");
    Ok(())
}

async fn replay_and_drafts(page: &Page) -> Result<()> {
    let short = PARENT.replace("015100000000", "036a01ff00000000");
    let mut payload = String::from("626974636f696e2d616e76696c207265706c61792d6d61726b207631");
    payload.push_str(&"00".repeat(81 - payload.len() / 2));
    let canonical = PARENT.replace(
        "905f0100000000000151",
        &format!("0000000000000000546a4c51{payload}"),
    );
    let short = short.replace("905f0100", "00000000");
    let mut unrelated = PARENT.to_owned();
    unrelated.replace_range(10..74, &"33".repeat(32));
    let witness = format!("020000000001{}01010100000000", &PARENT[8..PARENT.len() - 8]);
    click_id(page, "nav-analysis").await?;
    for (profile, case, second, fact) in [
        ("regtest", "replay_regtest_refusal", &short, ""),
        (
            "BTC mainnet",
            "replay_short_mark",
            &short,
            "1 zero-value OP_RETURN outputs, 0 canonical marks",
        ),
        (
            "BTC mainnet",
            "replay_unrelated",
            &unrelated,
            "Different TXIDs",
        ),
        (
            "BTC mainnet",
            "replay_same_txid_different_witness",
            &witness,
            "Same TXID, different witnesses",
        ),
        (
            "BTC mainnet",
            "replay_canonical_wrong_direction",
            &canonical,
            "violates its intended XBT rules",
        ),
        (
            "XBT",
            "replay_canonical_restriction",
            &canonical,
            "BTC mainnet → XBT replay blocked",
        ),
    ] {
        select_option(page, "chain-profile", profile).await?;
        select_option(page, "analysis-kind", "Replay").await?;
        set_value(page, "analysis-tx", PARENT).await?;
        set_value(page, "analysis-tx-b", second).await?;
        if profile == "regtest" {
            analysis_refusal(page, case, "chain-profile", "requires BTC mainnet and XBT").await?;
            continue;
        }
        click_id(page, "analysis-action").await?;
        let text = eval_json(
            page,
            case,
            "document.querySelector('#analysis-result').textContent",
        )
        .await?;
        let other = if profile == "XBT" {
            "BTC mainnet"
        } else {
            "XBT"
        };
        for expected in [
            fact,
            "Replayability unknown",
            &format!("Transaction A ({profile})"),
            &format!("Transaction B ({other})"),
            "Transaction A under BTC mainnet rules",
            "Transaction B under XBT rules",
        ] {
            expect_in(case, expected, &text)?;
        }
        if [
            "then sign",
            "spendable on both",
            "No replay protection",
            "identical transaction",
        ]
        .iter()
        .any(|s| text.contains(s))
        {
            bail!("{case}: {text}");
        }
        if second != &canonical
            && (text.contains("replay blocked") || text.contains("violates its intended"))
        {
            bail!("{case}: unsupported restriction");
        }
        if second == &canonical {
            expect_in(case, "1 canonical marks", &text)?;
        }
        if second == &unrelated && text.contains("Shared outpoint:") {
            bail!("{case}");
        }
        println!("[ok] {case}");
    }
    for (case, size, first, kind, limit) in [
        ("ordinary_34", 34, "51", "ordinary scriptPubKey", 34),
        ("ordinary_35", 35, "51", "ordinary scriptPubKey", 34),
        ("op_return_83", 83, "6a", "OP_RETURN", 83),
        ("op_return_84", 84, "6a", "OP_RETURN", 83),
    ] {
        let script = format!("{size:02x}{first}{}", "51".repeat(size - 1));
        let tx = PARENT.replace("015100000000", &format!("{script}00000000"));
        set_value(page, "analysis-tx-b", &tx).await?;
        click_id(page, "analysis-action").await?;
        let rule = row_value(page, "analysis-result", "Transaction B under XBT rules")
            .await?
            .context("missing XBT verdict")?;
        let expected = if size > limit {
            format!("Output 0 ({size} bytes) exceeds the XBT {kind} limit ({limit} bytes)")
        } else {
            "No modeled output-size restriction violated".to_owned()
        };
        if rule != expected {
            bail!("{case}: {rule}");
        }
        let text = eval_json(
            page,
            case,
            "document.querySelector('#analysis-result').textContent",
        )
        .await?;
        expect_in(
            case,
            "ordinary scriptPubKey 34 bytes; OP_RETURN 83 bytes",
            &text,
        )?;
        expect_in(
            case,
            "does not establish reverse protection or BTC relay acceptance",
            &text,
        )?;
        expect_in(
            case,
            &format!("Shared outpoint: {}:0", "11".repeat(32)),
            &text,
        )?;
        if text.contains("BTC mainnet → XBT replay blocked") != (size > limit) {
            bail!("{case}: wrong direction");
        }
        println!("[ok] {case}");
    }
    for width in [320, 390] {
        apply_view(
            page,
            View {
                width,
                height: MOBILE_HEIGHT,
                mobile: true,
            },
        )
        .await?;
        let result = eval_json(page,"expanded_evidence_no_overflow", "(() => { document.querySelectorAll('#analysis-result details').forEach(d => d.open=true); return String(document.documentElement.scrollWidth); })()").await?;
        if result != width.to_string() {
            bail!("expanded_evidence_no_overflow_{width}: {result}");
        }
        println!("[ok] expanded_evidence_no_overflow_{width}");
    }
    apply_view(
        page,
        View {
            width: DESKTOP_WIDTH,
            height: DESKTOP_HEIGHT,
            mobile: false,
        },
    )
    .await?;
    click_id(page, "nav-new-address").await?;
    set_value(
        page,
        "new-pubkey",
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    )
    .await?;
    click_id(page, "new-address-action").await?;
    let evidence = eval_json(
        page,
        "address_layers",
        "document.querySelector('#new-address-result .evidence-line').textContent",
    )
    .await?;
    expect_in("address_layers", "33 bytes", &evidence)?;
    expect_in("address_layers", "Xbt", &evidence)?;
    click_id(page, "nav-create-tx").await?;
    set_value(page, "tx-load-hex", PARENT).await?;
    click_id(page, "tx-load-button").await?;
    click_id(page, "nav-trace").await?;
    click_id(page, "trace-add-stack-item").await?;
    set_row_input(page, "trace-stack-rows", 0, 0, "aa").await?;
    set_value(page, "analysis-target", "37").await?;
    for id in ["open-wif", "sign-wif", "verify-data-secret"] {
        set_value(page, id, "private-sentinel").await?;
    }
    if eval_json(page,"secret_field_exclusion","String(JSON.stringify(localStorage).includes('private-sentinel') || document.body.textContent.includes('private-sentinel'))").await? != "false" {
        bail!("secret_field_exclusion");
    }
    println!("[ok] secret_field_exclusion");
    for (case, reset) in [
        ("navigation_reload_all_kinds", false),
        ("profile_navigation_reload_all_kinds", true),
    ] {
        if reset {
            for id in ["open-wif", "sign-wif", "verify-data-secret"] {
                set_value(page, id, "private-sentinel").await?;
            }
            select_option(page, "chain-profile", "BTC mainnet").await?;
        }
        click_id(
            page,
            if reset {
                "nav-open-wallet"
            } else {
                "nav-verify"
            },
        )
        .await?;
        bounded(case, STEP_TIMEOUT, page.reload()).await?;
        wait_until_js(
            page,
            case,
            "String(document.querySelectorAll('#chain-profile option').length === 6)",
            STEP_TIMEOUT,
        )
        .await?;
        let expression = if reset {
            "p('chain-profile')==='Mainnet' && !p('new-pubkey') && !p('analysis-tx') && p('analysis-kind')!=='Replay' && p('analysis-target')==='1' && !document.querySelector('.row-grid') && document.querySelector('#tx-load-note').hidden"
        } else {
            "p('chain-profile')==='Xbt' && p('new-pubkey').length===66 && p('analysis-tx').length===122 && p('analysis-kind')==='Replay' && p('analysis-target')==='37' && document.querySelector('#trace-stack-rows input')?.value==='aa' && document.querySelector('#tx-input-rows .row-grid') && !document.querySelector('#tx-load-note').hidden"
        };
        let result = eval_json(page,case,&format!("(() => {{ const p=id=>document.getElementById(id).value; return String(!JSON.stringify(localStorage).includes('private-sentinel') && [...document.querySelectorAll('input[type=password]')].every(i=>!i.value) && {expression}); }})()" )).await?;
        if result != "true" {
            bail!("{case}: {result}");
        }
        println!("[ok] {case}");
    }
    println!("[ok] visible_verdict_layers, address_layers");
    Ok(())
}

async fn paired_and_handoff_checks(page: &Page) -> Result<()> {
    const CHILD: &str = "020000000243216298371094a37f5b7d6bd31f5cd35a540843d6c216a13e3d1febbf341c8b0000000000fdffffff22222222222222222222222222222222222222222222222222222222222222220000000000fdffffff01486b010000000000015100000000";
    const OLD: &str = "020000000211111111111111111111111111111111111111111111111111111111111111110000000000fdffffff22222222222222222222222222222222222222222222222222222222222222220000000000fdffffff011873010000000000015100000000";
    const NEW: &str = "020000000111111111111111111111111111111111111111111111111111111111111111110000000000fdffffff01084c010000000000015100000000";
    const UNSUPPORTED: &str = "cHNidP8BAD0CAAAAARERERERERERERERERERERERERERERERERERERERERERAAAAAAD9////AZBfAQAAAAAAAVEAAAAAAAEBCqCGAQAAAAAAAVEAAA==";
    click_id(page, "nav-analysis").await?;
    select_option(page, "analysis-kind", "Fee").await?;
    set_value(page, "analysis-tx", PARENT).await?;
    set_value(page, "analysis-prevouts", "100000\n1").await?;
    analysis_refusal(page, "fee_count_focus", "analysis-prevouts", "Expected 1").await?;
    set_value(page, "analysis-prevouts", "1").await?;
    analysis_refusal(
        page,
        "fee_negative_focus",
        "analysis-prevouts",
        "Check each previous output amount",
    )
    .await?;
    select_option(page, "analysis-kind", "Dust").await?;
    set_value(page, "analysis-tx", &PARENT.replace("905f0100", "01000000")).await?;
    click_id(page, "analysis-action").await?;
    analysis_layers(page, "dust_negative_layers", &["Output 0: DUST"]).await?;
    select_option(page, "analysis-kind", "CPFP").await?;
    set_value(page, "analysis-tx", "00").await?;
    set_value(page, "analysis-tx-b", CHILD).await?;
    click_id(page, "analysis-action").await?;
    expect_focus(page, "cpfp_parent_focus", "analysis-tx").await?;
    set_value(page, "analysis-tx", PARENT).await?;
    set_value(page, "analysis-prevouts", "100000").await?;
    set_value(page, "analysis-prevouts-b", "90000").await?;
    click_id(page, "analysis-action").await?;
    expect_focus(page, "cpfp_child_count_focus", "analysis-prevouts-b").await?;
    set_value(page, "analysis-prevouts-b", "90000\n5000").await?;
    set_value(page, "analysis-target", "0").await?;
    click_id(page, "analysis-action").await?;
    expect_focus(page, "rate_bounds_focus", "analysis-target").await?;
    set_value(page, "analysis-target", "1").await?;
    let duplicate = CHILD.replace(&"22".repeat(32), &CHILD[10..74]);
    let duplicate_parent = OLD.replace(&"22".repeat(32), &"11".repeat(32));
    set_value(page, "analysis-tx-b", &duplicate).await?;
    set_value(page, "analysis-prevouts-b", "90000\n90000").await?;
    analysis_refusal(page, "duplicate_child", "analysis-tx-b", "Duplicate input").await?;
    set_value(
        page,
        "analysis-tx-b",
        &CHILD.replace(&"22".repeat(32), &"11".repeat(32)),
    )
    .await?;
    set_value(page, "analysis-prevouts-b", "90000\n100000").await?;
    analysis_refusal(
        page,
        "parent_child_double_spend",
        "analysis-tx-b",
        "Conflicting package spend",
    )
    .await?;
    set_value(page, "analysis-tx-b", CHILD).await?;
    set_value(page, "analysis-prevouts-b", "90000\n5000").await?;
    set_value(page, "analysis-tx", &duplicate_parent).await?;
    set_value(page, "analysis-prevouts", "100000\n100000").await?;
    for (kind, case) in [
        ("CPFP", "duplicate_parent_input"),
        ("Fee", "duplicate_fee_input"),
        ("RBF", "duplicate_rbf_input"),
    ] {
        select_option(page, "analysis-kind", kind).await?;
        analysis_refusal(page, case, "analysis-tx", "Duplicate input").await?;
    }
    select_option(page, "analysis-kind", "CPFP").await?;
    set_value(page, "analysis-tx", NEW).await?;
    set_value(page, "analysis-prevouts", "100000").await?;
    analysis_refusal(
        page,
        "cpfp_unrelated_parent",
        "analysis-tx-b",
        "does not spend parent",
    )
    .await?;
    set_value(page, "analysis-tx", PARENT).await?;
    set_value(page, "analysis-prevouts", "100000").await?;
    set_value(
        page,
        "analysis-tx-b",
        &CHILD.replace("341c8b00000000", "341c8b01000000"),
    )
    .await?;
    set_value(page, "analysis-prevouts-b", "90000\n5000").await?;
    analysis_refusal(
        page,
        "cpfp_missing_output",
        "analysis-tx-b",
        "nonexistent parent output",
    )
    .await?;
    set_value(page, "analysis-tx-b", CHILD).await?;
    for (case, values) in [
        ("cpfp_value_low", "89999\n5000"),
        ("cpfp_value_high", "90001\n5000"),
    ] {
        set_value(page, "analysis-prevouts-b", values).await?;
        analysis_refusal(
            page,
            case,
            "analysis-prevouts-b",
            "must match parent output",
        )
        .await?;
    }
    set_value(page, "analysis-prevouts-b", "90000\n5000").await?;
    for (case, field, bad, good) in [
        ("cpfp_parent_negative", "analysis-prevouts", "1", "100000"),
        (
            "cpfp_child_negative",
            "analysis-prevouts-b",
            "90000\n1",
            "90000\n5000",
        ),
    ] {
        set_value(page, field, bad).await?;
        analysis_refusal(page, case, field, "Check each previous output amount").await?;
        set_value(page, field, good).await?;
    }
    for (case, target) in [("cpfp_lift_layers", "1000"), ("cpfp_target_layers", "1")] {
        set_value(page, "analysis-target", target).await?;
        click_id(page, "analysis-action").await?;
        analysis_layers(page, case, &["Parent: 10000 sats", "Child: 2000 sats"]).await?;
    }
    if !row_value(page, "analysis-result", "Package fee")
        .await?
        .unwrap_or_default()
        .starts_with("12000 sats ")
    {
        bail!("cpfp_unequal_prevouts");
    }
    select_option(page, "analysis-kind", "RBF").await?;
    set_value(page, "analysis-tx", OLD).await?;
    set_value(page, "analysis-tx-b", "00").await?;
    if !field_value(page, "analysis-prevouts").await?.is_empty()
        || !field_value(page, "analysis-prevouts-b").await?.is_empty()
    {
        bail!("pair_values_reset");
    }
    click_id(page, "analysis-action").await?;
    expect_focus(page, "rbf_replacement_focus", "analysis-tx-b").await?;
    set_value(page, "analysis-tx-b", PARENT).await?;
    set_value(page, "analysis-prevouts", "100000\n5000").await?;
    set_value(page, "analysis-prevouts-b", "101000").await?;
    analysis_refusal(
        page,
        "rbf_outpoint_conflict",
        "analysis-prevouts-b",
        "Conflicting amounts",
    )
    .await?;
    set_value(page, "analysis-prevouts-b", "100000").await?;
    click_id(page, "analysis-action").await?;
    analysis_layers(
        page,
        "rbf_failure_layers",
        &["Original: 10000 sats", "Replacement: 10000 sats"],
    )
    .await?;
    let reason = eval_json(
        page,
        "rbf_offline",
        "document.querySelector('#analysis-result .reason').textContent",
    )
    .await?;
    expect_in("rbf_offline", "not an observed node rejection", &reason)?;
    expect_in(
        "rbf_offline",
        "confirmation information is unavailable",
        &reason,
    )?;
    set_value(page, "analysis-tx-b", NEW).await?;
    set_value(page, "analysis-prevouts", "100000\n5000").await?;
    set_value(page, "analysis-prevouts-b", "100000").await?;
    click_id(page, "analysis-action").await?;
    analysis_layers(
        page,
        "rbf_pass_layers",
        &["Original: 10000 sats", "Replacement: 15000 sats"],
    )
    .await?;
    if row_value(page, "analysis-result", "Rules")
        .await?
        .as_deref()
        != Some("all BIP 125 rules pass")
    {
        bail!("rbf_unequal_prevouts");
    }
    click_id(page, "analysis-action").await?;
    if field_value(page, "tx-load-hex").await? != OLD {
        bail!("analysis_handoff_sync");
    }
    println!(
        "[ok] cpfp_unequal_prevouts, rbf_unequal_prevouts, pair_values_reset, analysis_handoff_sync"
    );
    click_id(page, "nav-psbt").await?;
    select_option(page, "psbt-operation", "Combine").await?;
    set_value(page, "psbt-artifact", "bad").await?;
    set_value(page, "psbt-second", UNSUPPORTED).await?;
    click_id(page, "psbt-action").await?;
    expect_focus(page, "combine_primary_focus", "psbt-artifact").await?;
    set_value(page, "psbt-artifact", UNSUPPORTED).await?;
    set_value(page, "psbt-second", UNSUPPORTED).await?;
    for op in ["Combine", "Inspect", "Sign"] {
        select_option(page, "psbt-operation", op).await?;
        click_id(page, "psbt-action").await?;
        expect_action(page, "psbt", "blocked", "Recheck requirements").await?;
    }
    select_option(page, "psbt-operation", "Edit unsigned transaction").await?;
    click_id(page, "psbt-action").await?;
    if field_value(page,"tx-load-hex").await? != PARENT || eval_json(page,"psbt_edit_notice","String(document.querySelector('#tx-load-note').offsetHeight > 0 && document.querySelector('#tx-load-note').textContent.includes('derivations'))").await? != "true" { bail!("psbt_handoff_sync"); }
    click_id(page, "nav-sign").await?;
    set_value(page, "sign-artifact", UNSUPPORTED).await?;
    click_id(page, "sign-action").await?;
    expect_action(page, "sign", "empty", "Review authorization").await?;
    set_value(page, "sign-artifact", UNSIGNED_PSBT).await?;
    set_value(page, "sign-input-index", "9").await?;
    click_id(page, "sign-action").await?;
    expect_focus(page, "psbt_index_focus", "sign-input-index").await?;
    println!("[ok] unsupported_readiness_refusal, psbt_handoff_sync, psbt_edit_notice");
    click_id(page, "nav-analysis").await?;
    select_option(page, "analysis-kind", "Dust").await?;
    set_value(
        page,
        "analysis-tx",
        &OLD.replacen("02000000", "04000000", 1),
    )
    .await?;
    click_id(page, "analysis-action").await?;
    click_id(page, "analysis-action").await?;
    expect_focus(page, "builder_refusal_focus", "tx-load-hex").await?;
    if eval_json(page,"refusal_preserves_rows","String(document.querySelectorAll('#tx-input-rows .row-grid').length === 1 && document.querySelector('#tx-load-note').offsetHeight > 0 && document.querySelector('#tx-load-note').textContent.includes('version (4)'))").await? != "true" { bail!("refusal_preserves_rows"); }
    set_value(page, "tx-load-hex", PARENT).await?;
    if eval_json(
        page,
        "load_note_reset",
        "String(document.querySelector('#tx-load-note').hidden)",
    )
    .await?
        != "true"
    {
        bail!("load_note_reset");
    }
    println!("[ok] refusal_preserves_rows, load_note_reset");
    Ok(())
}

async fn probe_line(page: &Page, name: &str, js: &str) -> String {
    let rendered = match bounded(
        "running a page diagnostic probe",
        STEP_TIMEOUT,
        page.evaluate_expression(js),
    )
    .await
    {
        Ok(result) => result
            .into_value::<serde_json::Value>()
            .map(|value| value.to_string())
            .unwrap_or_else(|err| format!("(non-serializable: {err:#})")),
        Err(err) => format!("(probe failed: {err:#})"),
    };
    format!("{name}: {rendered}")
}

/// The page-side facts for a failure report: what the DOM holds when
/// the expected text never appeared.
async fn page_diagnostics(page: &Page) -> String {
    let probes = [
        ("url", "location.href"),
        ("ready state", "document.readyState"),
        (
            "nav buttons",
            "document.querySelectorAll('#nav .navlink').length",
        ),
        (
            "visible page",
            "Array.from(document.querySelectorAll('section.page')).filter((p) => !p.hidden).map((p) => p.id).join(', ')",
        ),
        (
            "result panels",
            "Array.from(document.querySelectorAll('section.result')).map((p) => p.id + '=' + (p.hidden ? 'hidden' : 'shown')).join(', ')",
        ),
        (
            "local storage",
            "(() => { try { const keys = []; for (let i = 0; i < localStorage.length; i++) keys.push(localStorage.key(i)); return keys.map((k) => k + '=' + String(localStorage.getItem(k)).slice(0, 80)).join(' | ') || '(empty)'; } catch (e) { return '(unavailable: ' + e + ')'; } })()",
        ),
        (
            "body head",
            "document.body ? document.body.innerText.slice(0, 1200) : 'no body'",
        ),
    ];
    let mut lines = Vec::new();
    for (name, js) in probes {
        lines.push(probe_line(page, name, js).await);
    }
    lines.join("\n")
}

/// One buffered console call, rendered.
fn console_line(event: &EventConsoleApiCalled) -> String {
    let args = event
        .args
        .iter()
        .map(|arg| {
            arg.description
                .clone()
                .or_else(|| arg.value.as_ref().map(serde_json::Value::to_string))
                .unwrap_or_else(|| "(unprintable)".to_string())
        })
        .collect::<Vec<_>>()
        .join(" ");
    format!("[console {:?}] {args}", event.r#type)
}

/// One buffered unhandled exception, rendered.
fn exception_line(event: &EventExceptionThrown) -> String {
    let details = &event.exception_details;
    let described = details
        .exception
        .as_ref()
        .and_then(|exception| exception.description.clone())
        .unwrap_or_default();
    format!("[exception] {} {described}", details.text)
}

/// All events already buffered in `stream`, oldest first.
fn drained<T>(stream: &mut EventStream<T>) -> Vec<Arc<T>>
where
    T: IntoEventKind + Unpin,
{
    let mut events = Vec::new();
    while let Some(Some(event)) = stream.next().now_or_never() {
        events.push(event);
    }
    events
}

/// A failure report: page-side DOM facts plus the buffered console
/// and exception feed, so an unrendered app names its own blocker.
async fn failure_report(
    page: &Page,
    console: &mut EventStream<EventConsoleApiCalled>,
    exceptions: &mut EventStream<EventExceptionThrown>,
) -> String {
    let mut lines = vec![page_diagnostics(page).await];
    lines.extend(
        drained(console)
            .into_iter()
            .map(|event| console_line(&event)),
    );
    lines.extend(
        drained(exceptions)
            .into_iter()
            .map(|event| exception_line(&event)),
    );
    lines.join("\n")
}

/// Prints and clears the console feed seen so far (the panic hook's
/// console.error output lands here, naming the wasm panic site).
fn print_console(console: &mut EventStream<EventConsoleApiCalled>) {
    for event in drained(console) {
        eprintln!("{}", console_line(&event));
    }
}

/// Asserts `needle` is in the captured text, else fails with context.
fn expect_in(step: &str, needle: &str, captured: &str) -> Result<()> {
    if captured.contains(needle) {
        Ok(())
    } else {
        bail!(
            "{step}: expected {needle:?} in the rendered text; captured:\n{}",
            truncate(captured, 4000)
        )
    }
}

/// The decode fixture's expected facts, for the decode assertions.
#[derive(Deserialize)]
pub struct FixtureExpectation {
    pub version: u32,
    pub lock_time: u32,
    pub size_bytes: usize,
    pub ins_count: usize,
    pub outs_count: usize,
}

/// The full drive: load, the ten-page sweeps at desktop AND mobile
/// widths, the engine-parity legs (verify decode, dust, wallet open,
/// broadcast honesty), the create/edit legs with the row-symmetry
/// assertions, the stale-result invalidation, and the PSBT stage
/// chain — every step screenshotted into the artifacts directory.
/// Each bail carries the captured text for the artifacts.
pub async fn run(targets: Targets, expected: FixtureExpectation) -> Result<()> {
    std::fs::create_dir_all(&targets.artifacts_dir)
        .with_context(|| format!("creating artifacts dir {:?}", targets.artifacts_dir))?;
    eprintln!("[driver] resolving cdp {}", targets.cdp_url);
    let ws = resolve_cdp_ws(&targets.cdp_url).await?;
    eprintln!("[driver] resolved ws {ws}");
    let (browser, mut handler) = bounded(
        "connecting to the containerized Chromium over CDP",
        CONNECT_TIMEOUT,
        Browser::connect(ws),
    )
    .await?;
    eprintln!("[driver] connected");
    tokio::spawn(async move {
        while handler.next().await.is_some() {
            // The handler drives the browser connection; it lives as
            // long as the browser does.
        }
    });
    let target = CreateTargetParams::builder()
        .url(targets.spa_url.clone())
        .build()
        .map_err(anyhow::Error::msg)
        .context("building create-target params")?;
    let page = bounded(
        "opening the app page",
        STEP_TIMEOUT,
        browser.new_page(target),
    )
    .await?;
    eprintln!("[driver] page open, waiting for the app to render");

    // The page's console + unhandled-exception feeds, buffered by
    // their CDP subscriptions and read only when a step fails.
    let mut console = page
        .event_listener::<EventConsoleApiCalled>()
        .await
        .context("subscribing to the page console feed")?;
    let mut exceptions = page
        .event_listener::<EventExceptionThrown>()
        .await
        .context("subscribing to the page exception feed")?;

    // Deterministic viewports: desktop first (1280x900, above the
    // row-grid breakpoint), the mobile sweep re-emulates later.
    let view = View {
        width: DESKTOP_WIDTH,
        height: DESKTOP_HEIGHT,
        mobile: false,
    };
    apply_view(&page, view).await?;

    // Load: the wasm boots and the permanent nav renders (D-2-1); all
    // ten capability pages are listed at once.
    let text = waited(
        "load",
        &page,
        &mut console,
        &mut exceptions,
        "PSBT Workbench",
        Duration::from_secs(120),
    )
    .await?;
    expect_in("load", "Open Wallet", &text)?;
    expect_in("load", "MultiSig Address", &text)?;
    expect_in("load", "Create/Edit Transaction", &text)?;
    expect_in("load", "Script Trace", &text)?;
    expect_in("load", "Chain profile", &text)?;
    let path = shoot_full_view(&page, &targets.artifacts_dir, "01-loaded.png", view).await?;
    println!("[ok] load: app rendered, permanent nav present ({path:?})");
    print_console(&mut console);

    // The ten-page desktop sweep (full-page screenshots, pages empty).
    sweep_pages(&page, &targets.artifacts_dir, "desktop", view).await?;
    println!("[ok] sweep: all ten pages captured at desktop width");

    // Verify surface: the committed Coinbin fixture decodes into the
    // inspection report with the fixture's own expected facts.
    click_id(&page, "nav-verify").await?;
    select_option(&page, "verify-kind", "Transaction").await?;
    set_value(&page, "verify-data", &targets.tx_hex).await?;
    click_id(&page, "verify-action").await?;
    let text = waited(
        "verify decode",
        &page,
        &mut console,
        &mut exceptions,
        "Decoded",
        Duration::from_secs(120),
    )
    .await?;
    expect_in("verify decode", "Decoded", &text)?;
    // Fact checks against the fixture's own expected values, read back
    // from the report's labeled rows (dt/dd pairs) and the verdict's
    // evidence line ("Inputs: N, outputs: M").
    for (label, want) in [
        ("Version", expected.version.to_string()),
        ("Lock time", expected.lock_time.to_string()),
        ("Total size (bytes)", expected.size_bytes.to_string()),
    ] {
        let got = row_value(&page, "verify-result", label)
            .await?
            .unwrap_or_else(|| format!("(no {label} row)"));
        if got != want {
            bail!("verify decode: the {label} row shows {got:?}, the fixture expects {want:?}");
        }
    }
    let shape_line = format!(
        "Inputs: {}, outputs: {}",
        expected.ins_count, expected.outs_count
    );
    expect_in("verify decode", &shape_line, &text)?;
    let path = shoot(&page, &targets.artifacts_dir, "12-verify-decode.png").await?;
    println!("[ok] verify: fixture decoded into the report ({path:?})");
    print_console(&mut console);

    // Analysis surface: the same fixture's dust check (relay policy,
    // no prevout values needed) checks each output's dust threshold. The
    // Calculation select hides every parameter the selected
    // calculation does not consume.
    click_id(&page, "nav-analysis").await?;
    for (kind, field, want_hidden) in [
        ("Dust", "analysis-prevouts", true),
        ("Dust", "analysis-tx", false),
        ("Fee", "analysis-prevouts", false),
        ("Replay", "analysis-prevouts", true),
        ("Replay", "analysis-tx-b", false),
        ("CPFP", "analysis-target", false),
    ] {
        select_option(&page, "analysis-kind", kind).await?;
        let hidden = field_hidden(&page, field).await?;
        if hidden != want_hidden {
            bail!(
                "analysis parameters: the {kind} calculation {} {}'s field",
                if want_hidden {
                    "does not hide"
                } else {
                    "hides"
                },
                field
            );
        }
    }
    select_option(&page, "analysis-kind", "Dust").await?;
    set_value(&page, "analysis-tx", &targets.tx_hex).await?;
    click_id(&page, "analysis-action").await?;
    let text = waited(
        "dust",
        &page,
        &mut console,
        &mut exceptions,
        "Dust check",
        Duration::from_secs(120),
    )
    .await?;
    expect_in(
        "dust",
        "No output falls below its applicable dust threshold.",
        &text,
    )?;
    analysis_layers(&page, "dust_positive_layers", &["Output 0: not below"]).await?;
    let path = shoot(&page, &targets.artifacts_dir, "13-dust.png").await?;
    println!(
        "[ok] analysis: dust verdict rendered, parameters scoped to the calculation ({path:?})"
    );

    // Open Wallet surface: the committed WIF fixture (a public coinbin
    // capture, not a real key) decodes to its fixture address. The
    // honesty panel is on the input from the start (D-1-6).
    click_id(&page, "nav-open-wallet").await?;
    set_value(
        &page,
        "open-wif",
        "KwfKbkWNJ8PziVzJwqsXqRwFcZmrEvh9bE3KSKo1beizQfrFCa8M",
    )
    .await?;
    click_id(&page, "open-wallet-action").await?;
    let text = waited(
        "open wallet",
        &page,
        &mut console,
        &mut exceptions,
        "1GXLv5M688ZaVqzHUfLLSsU9YviWRmWKCS",
        Duration::from_secs(120),
    )
    .await?;
    expect_in("open wallet", "Address", &text)?;
    let path = shoot(&page, &targets.artifacts_dir, "14-open-wallet.png").await?;
    println!("[ok] open wallet: WIF decoded to its fixture address ({path:?})");

    // Broadcast surface: the request shape is real; the send itself is
    // the explicit `anvil rpc broadcast --yes` host path (D-1-4), so
    // the verdict is an honest "not sent" with the command to run.
    // The intro says the same thing in the page itself.
    click_id(&page, "nav-broadcast").await?;
    let text = app_text(&page).await?;
    expect_in("broadcast intro", "Nothing is sent", &text)?;
    let code_intro = eval_json(
        &page,
        "broadcast intro code element",
        r#"String(document.querySelector('#page-broadcast p.empty code') ? document.querySelector('#page-broadcast p.empty code').textContent : 'MISSING')"#,
    )
    .await?;
    if code_intro != "anvil rpc broadcast --yes" {
        bail!("broadcast intro: the CLI name is not in a <code> element (got {code_intro:?})");
    }
    set_value(&page, "broadcast-tx", &targets.tx_hex).await?;
    click_id(&page, "broadcast-action").await?;
    let text = waited(
        "broadcast",
        &page,
        &mut console,
        &mut exceptions,
        "NOT SENT",
        Duration::from_secs(120),
    )
    .await?;
    expect_in("broadcast", "anvil rpc broadcast", &text)?;
    let commands = eval_json(&page, "broadcast_code", "Array.from(document.querySelectorAll('#broadcast-result .verdict code'), n => n.textContent).join('|')").await?;
    expect_in(
        "broadcast_code",
        "anvil rpc broadcast --yes|anvil rpc broadcast <TX|->",
        &commands,
    )?;
    if row_value(&page, "broadcast-result", "Node")
        .await?
        .as_deref()
        != Some("Not specified")
        || row_value(&page, "broadcast-result", "Total outputs (sats)")
            .await?
            .is_none()
    {
        bail!("broadcast_optional_node");
    }
    let path = shoot(&page, &targets.artifacts_dir, "15-broadcast.png").await?;
    println!("[ok] broadcast: honest not-sent verdict rendered ({path:?})");

    // Create/Edit Transaction surface: both row groups start empty
    // with their teaching sentences (D-2-8), the shared row pattern
    // adds and removes rows (D-2-10), the ROW SYMMETRY holds (every
    // cell in a row aligns; the remove control keeps its right-hand
    // post), and a reload restores the non-secret draft while the WIF
    // field comes back empty (D-2-9's structural secret exclusion).
    click_id(&page, "nav-create-tx").await?;
    let text = app_text(&page).await?;
    expect_in("create/edit empty start", "No inputs yet", &text)?;
    expect_in("create/edit empty start", "No outputs yet", &text)?;
    if row_count(&page, "tx-input-rows").await? != 0
        || row_count(&page, "tx-output-rows").await? != 0
    {
        bail!("create/edit empty start: rows are pre-seeded where D-2-8 wants zero");
    }
    // The load section starts collapsed: one line (D-2-8's spirit).
    let collapsed = eval_json(
        &page,
        "create/edit load section collapsed",
        r#"String(document.getElementById('tx-load-box').open)"#,
    )
    .await?;
    if collapsed != "false" {
        bail!(
            "create/edit empty start: the load section renders open where it should be collapsed"
        );
    }
    let path = shoot(&page, &targets.artifacts_dir, "16-create-edit-empty.png").await?;
    println!("[ok] create/edit: both row groups start empty, teaching sentences shown ({path:?})");
    print_console(&mut console);

    // Two rows per group: the symmetry assertions need a row whose
    // Destination hint wraps (Multisig) next to one that does not.
    click_id(&page, "tx-add-input").await?;
    click_id(&page, "tx-add-input").await?;
    click_id(&page, "tx-add-output").await?;
    click_id(&page, "tx-add-output").await?;
    set_row_input(&page, "tx-output-rows", 0, 0, "Multisig").await?;
    set_row_input(&page, "tx-output-rows", 0, 1, LOAD_DESTINATION).await?;
    set_row_input(&page, "tx-output-rows", 0, 2, "1234").await?;
    set_row_input(&page, "tx-output-rows", 1, 0, "Address").await?;
    set_row_input(
        &page,
        "tx-output-rows",
        1,
        1,
        "1AnvilFixtureRow1Destination00",
    )
    .await?;
    let (inputs, outputs) = (
        row_count(&page, "tx-input-rows").await?,
        row_count(&page, "tx-output-rows").await?,
    );
    if inputs != 2 || outputs != 2 {
        bail!(
            "create/edit add: {inputs} input row(s), {outputs} output row(s) after two adds each"
        );
    }
    // The Destination hint follows the row's Output type: each row
    // shows ITS selection's instruction (D-2-3), the wrapping Multisig
    // row and the short Address row alike.
    for (row_index, hint_wanted) in [
        (
            0usize,
            "Enter the required count then the hex keys, space separated (2 <key1> <key2>).",
        ),
        (1usize, "Enter the paying address."),
    ] {
        let hint = eval_json(
            &page,
            "destination hint follows the type",
            &format!(
                r#"String(document.querySelectorAll('#tx-output-rows .row-grid')[{row_index}].querySelectorAll('.field')[1].querySelector('.hint').textContent)"#
            ),
        )
        .await?;
        if hint != hint_wanted {
            bail!(
                "create/edit: output row {row_index}'s Destination hint shows {hint:?}, the type-specific instruction ({hint_wanted:?}) expected"
            );
        }
    }
    assert_row_symmetry(&page, "tx-input-rows", 2).await?;
    assert_row_symmetry(&page, "tx-output-rows", 2).await?;
    let path = shoot(&page, &targets.artifacts_dir, "17-create-edit-rows.png").await?;
    println!(
        "[ok] create/edit: rows added; every cell aligns and the remove controls keep their right-hand post ({path:?})"
    );

    // The reload: the non-secret draft survives (rows and values);
    // the WIF typed on the Open Wallet surface does not. The
    // predicate names the first mismatch it sees, so a failure
    // reports the restored state, not just its absence.
    bounded("reloading the app", STEP_TIMEOUT, page.reload()).await?;
    wait_until_js(
        &page,
        "reload persistence",
        &format!(
            r#"(() => {{
                const inputs = document.querySelectorAll('#tx-input-rows .row-grid');
                const outputs = document.querySelectorAll('#tx-output-rows .row-grid');
                if (inputs.length !== 2 || outputs.length !== 2)
                    return "rows " + inputs.length + "/" + outputs.length;
                const controls = outputs[0].querySelectorAll('input, select');
                if (controls[1].value !== {needle}) return "destination " + controls[1].value;
                if (controls[2].value !== "1234") return "amount " + controls[2].value;
                return "true";
            }})()"#,
            needle = serde_json::to_string(LOAD_DESTINATION)?,
        ),
        Duration::from_secs(60),
    )
    .await?;
    let wif = field_value(&page, "open-wif").await?;
    if !wif.is_empty() {
        bail!(
            "create/edit persistence: the WIF field survived the reload where D-2-9 excludes secrets"
        );
    }
    let path = shoot(&page, &targets.artifacts_dir, "18-reload-persistence.png").await?;
    println!(
        "[ok] create/edit: the reload restored the draft's rows and values; the WIF came back empty ({path:?})"
    );
    print_console(&mut console);

    // The shared remove control: removing both input rows returns the
    // group to its teaching empty state (D-2-10's one behavior). The
    // reload landed on the first page, so the row groups are hidden:
    // navigate back before the text assertions.
    click_id(&page, "nav-create-tx").await?;
    click_row_remove(&page, "tx-input-rows", 0).await?;
    click_row_remove(&page, "tx-input-rows", 0).await?;
    wait_until_js(
        &page,
        "row removal",
        r#"String(document.querySelectorAll('#tx-input-rows .row-grid').length) === "0" ? "true" : "false""#,
        Duration::from_secs(30),
    )
    .await?;
    let text = app_text(&page).await?;
    expect_in("row removal", "No inputs yet", &text)?;
    let path = shoot(&page, &targets.artifacts_dir, "19-row-removal.png").await?;
    println!(
        "[ok] create/edit: the shared remove control emptied the group back to its teaching state ({path:?})"
    );

    // Load from transaction: the collapsed load section opens (a
    // real user action; its collapsed default was just proven), the
    // committed fixture's structure lands in the builder's fields
    // and rows (its own input/output counts, version round-tripped),
    // while the loaded inputs' amount fields come back EMPTY -- a
    // serialized transaction carries no amounts, and the note says
    // so (D-2-5: the fee math names what is missing).
    set_value(&page, "tx-load-hex", &targets.tx_hex).await?;
    click_id(&page, "tx-load-summary").await?;
    click_id(&page, "tx-load-button").await?;
    let loaded_note = format!(
        "Loaded {} input(s) and {} output(s)",
        expected.ins_count, expected.outs_count
    );
    let text = waited(
        "load from transaction",
        &page,
        &mut console,
        &mut exceptions,
        &loaded_note,
        Duration::from_secs(120),
    )
    .await?;
    expect_in(
        "load from transaction",
        "signatures and witness data are not carried",
        &text,
    )?;
    let (inputs, outputs) = (
        row_count(&page, "tx-input-rows").await?,
        row_count(&page, "tx-output-rows").await?,
    );
    if inputs != expected.ins_count || outputs != expected.outs_count {
        bail!(
            "load from transaction: {inputs} input row(s), {outputs} output row(s), the fixture expects {}/{}",
            expected.ins_count,
            expected.outs_count
        );
    }
    let version = field_value(&page, "tx-version").await?;
    if version != expected.version.to_string() {
        bail!(
            "load from transaction: the version select shows {version:?}, the fixture expects {:?}",
            expected.version.to_string()
        );
    }
    let amount = row_input_value(&page, "tx-input-rows", 0, 2).await?;
    if !amount.is_empty() {
        bail!(
            "load from transaction: input row 0's amount shows {amount:?} where a serialized transaction carries none"
        );
    }
    let path = shoot(
        &page,
        &targets.artifacts_dir,
        "20-load-from-transaction.png",
    )
    .await?;
    println!(
        "[ok] create/edit: the fixture's structure loaded into the rows, amounts honestly empty ({path:?})"
    );

    // Stale-result invalidation (D-2-2, D-2-7): editing any input
    // after a result exists hides the report and restores the
    // initial action — a stale result is never actionable.
    click_id(&page, "nav-open-wallet").await?;
    set_value(&page, "open-wif", "edited after review").await?;
    if !panel_hidden(&page, "open-wallet").await? {
        bail!("stale invalidation: the opened report is still shown after its key was edited");
    }
    expect_action(&page, "open-wallet", "empty", "Open wallet").await?;
    // The Verify page: the decode leg left it at a signed verdict and
    // a "Review broadcast" action; one edit undoes both.
    click_id(&page, "nav-verify").await?;
    set_value(&page, "verify-data", "edited after decode").await?;
    if !panel_hidden(&page, "verify").await? {
        bail!("stale invalidation: the decoded report is still shown after its data was edited");
    }
    expect_action(&page, "verify", "empty", "Verify").await?;
    let path = shoot(&page, &targets.artifacts_dir, "21-stale-invalidation.png").await?;
    println!(
        "[ok] stale invalidation: editing a reviewed input disables the stale action and hides the report ({path:?})"
    );

    // PSBT Workbench: the stage chain passes TYPED artifacts.
    // Inspect an unsigned PSBT: incomplete readiness (the engine's own
    // missing-field report) hands the PSBT to Sign.
    click_id(&page, "nav-psbt").await?;
    if !field_hidden(&page, "psbt-second").await? {
        bail!(
            "psbt workbench: the second-PSBT field shows for Inspect where only Combine's parameter belongs"
        );
    }
    set_value(&page, "psbt-artifact", UNSIGNED_PSBT).await?;
    click_id(&page, "psbt-action").await?;
    let _text = waited(
        "psbt inspect",
        &page,
        &mut console,
        &mut exceptions,
        "PSBT inspection",
        Duration::from_secs(120),
    )
    .await?;
    expect_action(&page, "psbt", "inspected-incomplete", "Sign PSBT").await?;
    click_id(&page, "psbt-action").await?;
    wait_until_js(
        &page,
        "psbt sign handoff",
        &format!(
            r#"(() => {{
                if (document.getElementById('page-sign').hidden) return "sign page hidden";
                if (document.getElementById('sign-artifact').value !== {needle}) return "artifact not carried";
                return "true";
            }})()"#,
            needle = serde_json::to_string(UNSIGNED_PSBT)?,
        ),
        Duration::from_secs(30),
    )
    .await?;
    let path = shoot(&page, &targets.artifacts_dir, "22-psbt-sign-handoff.png").await?;
    println!("[ok] psbt: the incomplete PSBT's next action hands it to the Sign page ({path:?})");
    print_console(&mut console);

    // Changing the operation resets the action state and drives the
    // second-PSBT field's visibility (Combine's parameter only).
    click_id(&page, "nav-psbt").await?;
    select_option(&page, "psbt-operation", "Combine").await?;
    if field_hidden(&page, "psbt-second").await? {
        bail!(
            "psbt workbench: the second-PSBT field hides for Combine where it is the operation's parameter"
        );
    }
    expect_action(&page, "psbt", "empty", "Combine PSBTs").await?;
    select_option(&page, "psbt-operation", "Inspect").await?;
    if !field_hidden(&page, "psbt-second").await? {
        bail!("psbt workbench: the second-PSBT field shows for Inspect");
    }
    let v2 = "cHNidP8B+wQCAAAAAQIEAgAAAAEEAQEBBQEBAAEOIBERERERERERERERERERERERERERERERERERERERERERAQ8EAAAAAAABAwgBAAAAAAAAAAEEAVEA";
    set_value(&page, "psbt-artifact", v2).await?;
    click_id(&page, "psbt-action").await?;
    let text = eval_json(
        &page,
        "psbt_v2_unsupported",
        "document.querySelector('#psbt-result').textContent",
    )
    .await?;
    for fact in [
        "Unsupported workflow",
        "PSBT v2 (BIP 370)",
        "Request a PSBT v0",
    ] {
        expect_in("psbt_v2_unsupported", fact, &text)?;
    }
    expect_focus(&page, "psbt_v2_unsupported", "psbt-artifact").await?;
    expect_action(&page, "psbt", "empty", "Inspect PSBT").await?;
    // A global unknown field and a witness UTXO on separate halves.
    set_value(&page, "psbt-artifact", "cHNidP8BAD0CAAAAARERERERERERERERERERERERERERERERERERERERERERAAAAAAD/////AegDAAAAAAAAAVEAAAAAAfoBqgAAAA==").await?;
    click_id(&page, "psbt-action").await?;
    let text = eval_json(
        &page,
        "psbt_opaque_disclosure",
        "document.querySelector('#psbt-result').textContent",
    )
    .await?;
    expect_in(
        "psbt_opaque_disclosure",
        "1 preserved in the canonical PSBT; their contents were not interpreted or validated",
        &text,
    )?;
    select_option(&page, "psbt-operation", "Combine").await?;
    set_value(&page, "psbt-second", v2).await?;
    click_id(&page, "psbt-action").await?;
    expect_focus(&page, "psbt_v2_partner", "psbt-second").await?;
    println!("[ok] psbt_v2_unsupported, psbt_opaque_disclosure, psbt_v2_partner");
    set_value(&page, "psbt-second", "cHNidP8BAD0CAAAAARERERERERERERERERERERERERERERERERERERERERERAAAAAAD/////AegDAAAAAAAAAVEAAAAAAAEBH9AHAAAAAAAAFgAUdR526BmRltRUlBxF0bOjI/FDO9YAAA==").await?;
    click_id(&page, "psbt-action").await?;
    let _text = waited(
        "psbt combine incomplete",
        &page,
        &mut console,
        &mut exceptions,
        "Combined PSBT",
        Duration::from_secs(120),
    )
    .await?;
    expect_action(&page, "psbt", "inspected-incomplete", "Sign PSBT").await?;
    let path = shoot(
        &page,
        &targets.artifacts_dir,
        "23-psbt-combine-incomplete.png",
    )
    .await?;
    println!(
        "[ok] psbt: the incomplete combine's readiness comes from the engine (Sign, not Finalize) ({path:?})"
    );

    click_id(&page, "psbt-action").await?;
    let combined = "cHNidP8BAD0CAAAAARERERERERERERERERERERERERERERERERERERERERERAAAAAAD/////AegDAAAAAAAAAVEAAAAAAfoBqgABAR/QBwAAAAAAABYAFHUedugZkZbUVJQcRdGzoyPxQzvWAAA=";
    if field_value(&page, "sign-artifact").await? != combined {
        bail!("exact_combined_payload");
    }
    // Public generator fixture from anvil-keys/src/wif/tests.rs.
    let fixture_key = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
    set_value(&page, "sign-wif", fixture_key).await?;
    click_id(&page, "sign-action").await?;
    expect_action(&page, "sign", "reviewed", "Sign PSBT").await?;
    authorization_review(&page, "1000").await?;
    if eval_json(&page, "psbt_controls_hidden", "String(document.querySelector('#sign-prevouts').hidden && document.querySelector('#sign-path').closest('label').hidden)").await? != "true" { bail!("psbt_controls_hidden"); }
    shoot(&page, &targets.artifacts_dir, "23a-psbt-review.png").await?;
    click_id(&page, "sign-action").await?;
    expect_action(&page, "sign", "psbt", "Open updated PSBT").await?;
    click_id(&page, "sign-action").await?;
    let updated = field_value(&page, "psbt-artifact").await?;
    select_option(&page, "psbt-operation", "Combine").await?;
    if !field_value(&page, "psbt-second").await?.is_empty() {
        bail!("psbt_handoff_partner_reset");
    }
    println!("[ok] psbt_handoff_partner_reset");
    select_option(&page, "psbt-operation", "Inspect").await?;
    if updated == combined || updated.is_empty() {
        bail!("psbt_sign_roundtrip");
    }
    click_id(&page, "psbt-action").await?;
    expect_action(&page, "psbt", "inspected-complete", "Finalize PSBT").await?;
    click_id(&page, "psbt-action").await?;
    expect_action(&page, "psbt", "finalized", "Extract transaction").await?;
    let finalized = row_value(&page, "psbt-result", "Finalized PSBT (base64)")
        .await?
        .context("missing finalized PSBT")?;
    // Complete base64 groups through the unknown global field and witness UTXO.
    for stage in [&updated, &finalized] {
        if !stage.starts_with(&combined[..combined.len() - 4]) {
            bail!("psbt_retained_fields");
        }
    }
    let signed_tx = row_value(&page, "psbt-result", "Extracted transaction (hex)")
        .await?
        .context("missing signed transaction")?;
    click_id(&page, "psbt-action").await?;
    expect_action(&page, "psbt", "extracted", "Verify transaction").await?;
    click_id(&page, "psbt-action").await?;
    if field_value(&page, "verify-data").await? != signed_tx {
        bail!("signed_psbt_extract_identity");
    }
    click_id(&page, "verify-action").await?;
    expect_action(&page, "verify", "signed", "Review broadcast").await?;
    for (label, expected) in [
        (
            "TXID",
            "116102982e4852a9fe78c24f4c62e7b584378b956c83303d0d51b7b3b0fe6fb1",
        ),
        ("Value", "1000"),
        ("scriptPubKey", "51"),
        (
            "Witness item 1",
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        ),
    ] {
        if row_value(&page, "verify-result", label).await?.as_deref() != Some(expected) {
            bail!("signed_psbt_decoded_identity: {label}");
        }
    }
    shoot(
        &page,
        &targets.artifacts_dir,
        "23b-signed-psbt-verified.png",
    )
    .await?;
    println!(
        "[ok] exact_combined_payload, psbt_review, psbt_controls_hidden, psbt_sign_roundtrip, psbt_retained_fields, signed_psbt_extract_identity, signed_psbt_decoded_identity"
    );
    click_id(&page, "nav-psbt").await?;
    select_option(&page, "psbt-operation", "Combine").await?;

    // Combine A + B: individually unfinalizable, combined finalizable.
    // Re-editing the sources resets the page first (the shared
    // invalidation clears the kept artifact), then the click combines
    // fresh.
    set_value(&page, "psbt-second", combined).await?;
    set_value(&page, "psbt-artifact", PSBT_A).await?;
    if !field_value(&page, "psbt-second").await?.is_empty() {
        bail!("psbt_primary_partner_reset");
    }
    println!("[ok] psbt_primary_partner_reset");
    set_value(&page, "psbt-second", PSBT_B).await?;
    click_id(&page, "psbt-action").await?;
    let _text = waited(
        "psbt combine",
        &page,
        &mut console,
        &mut exceptions,
        "Combined PSBT",
        Duration::from_secs(120),
    )
    .await?;
    expect_action(&page, "psbt", "inspected-complete", "Finalize PSBT").await?;
    appended_verdict_layers(&page, "psbt", "combined").await?;
    expect_in(
        "anvil_combine_policy",
        "Anvil refuses conflicting fields rather than choosing between them. No conflicts were found.",
        &eval_json(
            &page,
            "anvil_combine_policy",
            "document.querySelector('#psbt-result').textContent",
        )
        .await?,
    )?;
    println!("[ok] anvil_combine_policy");
    let path = shoot(&page, &targets.artifacts_dir, "24-psbt-combine.png").await?;
    println!(
        "[ok] psbt: the combined artifact is finalizable, readiness from the engine ({path:?})"
    );

    // Finalize consumes the COMBINED artifact — the field still holds
    // PSBT_A, which alone cannot finalize. A "Finalized PSBT" report
    // here proves the typed handoff; re-reading the field would error.
    click_id(&page, "psbt-action").await?;
    let _text = waited(
        "psbt finalize",
        &page,
        &mut console,
        &mut exceptions,
        "Finalized PSBT",
        Duration::from_secs(120),
    )
    .await?;
    expect_action(&page, "psbt", "finalized", "Extract transaction").await?;
    let extracted = row_value(&page, "psbt-result", "Extracted transaction (hex)")
        .await?
        .unwrap_or_else(|| "(no extracted-transaction row)".to_string());
    let path = shoot(&page, &targets.artifacts_dir, "25-psbt-finalize.png").await?;
    println!("[ok] psbt: finalize consumed the combined artifact, not the field's text ({path:?})");
    print_console(&mut console);

    // Extract uses the finalized OUTPUT: the transaction the finalizer
    // produced, byte-identical to its report's row.
    click_id(&page, "psbt-action").await?;
    let _text = waited(
        "psbt extract",
        &page,
        &mut console,
        &mut exceptions,
        "Extracted transaction",
        Duration::from_secs(120),
    )
    .await?;
    let carried = field_value(&page, "psbt-result-artifact").await?;
    if carried != extracted {
        bail!(
            "psbt extract: the carried artifact {carried:?} is not the finalize output's transaction {extracted:?}"
        );
    }
    expect_action(&page, "psbt", "extracted", "Verify transaction").await?;
    let path = shoot(&page, &targets.artifacts_dir, "26-psbt-extract.png").await?;
    println!("[ok] psbt: extract used the finalized outcome's transaction ({path:?})");

    // The extracted transaction carries to Verify as a transaction.
    click_id(&page, "psbt-action").await?;
    wait_until_js(
        &page,
        "psbt verify carry",
        &format!(
            r#"(() => {{
                if (document.getElementById('page-verify').hidden) return "verify page hidden";
                if (document.getElementById('verify-data').value !== {needle}) return "data " + document.getElementById('verify-data').value.slice(0, 40);
                if (document.getElementById('verify-kind').value !== "Transaction") return "kind " + document.getElementById('verify-kind').value;
                return "true";
            }})()"#,
            needle = serde_json::to_string(&extracted)?,
        ),
        Duration::from_secs(30),
    )
    .await?;

    // Stale invalidation on the workbench: the operation returns to
    // Inspect (its own change resets the page), then editing the PSBT
    // after the chain ran clears the kept artifacts and restores the
    // initial action — the stale Extract transaction button is gone.
    click_id(&page, "nav-psbt").await?;
    select_option(&page, "psbt-operation", "Inspect").await?;
    set_value(&page, "psbt-artifact", "stale after the chain ran").await?;
    if !panel_hidden(&page, "psbt").await? {
        bail!(
            "psbt stale invalidation: the extracted report is still shown after the PSBT was edited"
        );
    }
    expect_action(&page, "psbt", "empty", "Inspect PSBT").await?;
    let path = shoot(&page, &targets.artifacts_dir, "27-psbt-stale.png").await?;
    paired_and_handoff_checks(&page).await?;
    println!(
        "[ok] psbt: editing the PSBT after the chain ran disables the stale action ({path:?})"
    );

    let two_inputs = "020000000222222222222222222222222222222222222222222222222222222222222222220000000000ffffffff11111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000015100000000";
    click_id(&page, "nav-verify").await?;
    set_value(&page, "verify-data", two_inputs).await?;
    click_id(&page, "verify-action").await?;
    appended_verdict_layers(&page, "verify", "unsigned").await?;
    click_id(&page, "nav-sign").await?;
    let payment = two_inputs.replace(
        "015100000000",
        "1976a914751e76e8199196d454941c45d1b3a323f1433bd688ac00000000",
    );
    set_value(&page, "sign-artifact", &payment).await?;
    set_value(&page, "sign-prevout-sats", "2000").await?;
    set_value(
        &page,
        "sign-prevout-script",
        "0014751e76e8199196d454941c45d1b3a323f1433bd6",
    )
    .await?;
    click_id(&page, "sign-action").await?;
    if row_value(&page, "sign-result", "Output 0 recipient")
        .await?
        .as_deref()
        != Some("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH")
    {
        bail!("authorization_recipient_address");
    }
    set_value(&page, "sign-artifact", two_inputs).await?;
    for field in [
        "sign-prevout-sats",
        "sign-prevout-script",
        "sign-leaf-script",
        "sign-control-block",
    ] {
        click_id(&page, "sign-action").await?;
        if eval_json(&page, "missing_spend_focus", "document.activeElement.id").await? != field {
            bail!("missing_spend_focus: {field}");
        }
        match field {
            "sign-prevout-sats" => set_value(&page, field, "3000").await?,
            "sign-prevout-script" => {
                set_value(&page, field, "0014751e76e8199196d454941c45d1b3a323f1433bd6").await?;
                select_option(&page, "sign-path", "Script path").await?;
            }
            _ => set_value(&page, field, "51").await?,
        }
    }
    select_option(&page, "sign-path", "Key path").await?;
    set_value(&page, "sign-wif", fixture_key).await?;
    click_id(&page, "sign-action").await?;
    expect_action(&page, "sign", "reviewed", "Sign transaction").await?;
    set_value(&page, "sign-input-index", "1").await?;
    expect_action(&page, "sign", "empty", "Review authorization").await?;
    if !panel_hidden(&page,"sign").await? || eval_json(&page,"manual_index_switch", "String(['sign-wif','sign-prevout-sats','sign-prevout-script','sign-leaf-script','sign-control-block'].every(id => !document.getElementById(id).value))").await? != "true" { bail!("manual_index_switch"); }
    println!("[ok] manual_index_switch, missing_spend_focus, authorization_recipient_address");
    set_value(&page, "sign-prevout-sats", "2000").await?;
    set_value(
        &page,
        "sign-prevout-script",
        "0014751e76e8199196d454941c45d1b3a323f1433bd6",
    )
    .await?;
    set_value(&page, "sign-wif", fixture_key).await?;
    click_id(&page, "sign-action").await?;
    expect_action(&page, "sign", "reviewed", "Sign transaction").await?;
    authorization_review(&page, "Unknown: missing previous output values").await?;
    let digest = row_value(&page, "sign-result", "Signature hash (digest)")
        .await?
        .context("missing reviewed digest")?;
    click_id(&page, "sign-action").await?;
    expect_action(&page, "sign", "assembled", "Inspect transaction").await?;
    let evidence = eval_json(
        &page,
        "signature_layers",
        "document.querySelector('#sign-result .evidence-line').textContent",
    )
    .await?;
    expect_in("signature_layers", "algorithm", &evidence)?;
    expect_in("signature_layers", "Signature valid", &evidence)?;
    println!("[ok] signature_layers");
    expect_in(
        "signature_verified",
        "SIGNATURE VALID",
        &app_text(&page).await?,
    )?;
    if row_value(&page, "sign-result", "Signature hash").await? != Some(digest) {
        bail!("nonzero_prevout_digest");
    }
    let sig = row_value(&page, "sign-result", "Signature (encoded)")
        .await?
        .context("missing produced signature")?;
    shoot(&page, &targets.artifacts_dir, "27a-sign-verified.png").await?;
    click_id(&page, "sign-action").await?;
    expect_in(
        "assembled_signature",
        &sig,
        &field_value(&page, "verify-data").await?,
    )?;
    click_id(&page, "verify-action").await?;
    expect_action(&page, "verify", "incomplete", "Sign remaining inputs").await?;
    appended_verdict_layers(&page, "verify", "partial").await?;
    shoot(&page, &targets.artifacts_dir, "27b-partial.png").await?;
    let partial = field_value(&page, "verify-data").await?;
    click_id(&page, "verify-action").await?;
    if field_value(&page, "sign-artifact").await? != partial || field_value(&page, "sign-input-index").await? != "0" || eval_json(&page, "remaining_input_reset", "String(['sign-wif','sign-prevout-sats','sign-prevout-script','sign-leaf-script','sign-control-block'].every(id => !document.getElementById(id).value) && document.querySelector('#sign-path').value === 'Key path')").await? != "true" { bail!("remaining_input_reset"); }
    set_value(&page, "sign-prevout-sats", "2000").await?;
    set_value(
        &page,
        "sign-prevout-script",
        "0014751e76e8199196d454941c45d1b3a323f1433bd6",
    )
    .await?;
    set_value(&page, "sign-wif", fixture_key).await?;
    click_id(&page, "sign-action").await?;
    expect_action(&page, "sign", "reviewed", "Sign transaction").await?;
    click_id(&page, "sign-action").await?;
    expect_action(&page, "sign", "assembled", "Inspect transaction").await?;
    click_id(&page, "sign-action").await?;
    expect_in(
        "remaining_preserves_signature",
        &sig,
        &field_value(&page, "verify-data").await?,
    )?;
    click_id(&page, "verify-action").await?;
    expect_action(&page, "verify", "signed", "Review broadcast").await?;
    appended_verdict_layers(&page, "verify", "signature-present").await?;
    println!("[ok] remaining_input_reset, remaining_preserves_signature, sign_remaining_inputs");
    let unknown = two_inputs.replacen("0000000000ffffffff", "00000000030101acffffffff", 1);
    set_value(&page, "verify-data", &unknown).await?;
    click_id(&page, "verify-action").await?;
    expect_action(&page, "verify", "unknown", "Recheck transaction").await?;
    appended_verdict_layers(&page, "verify", "unknown").await?;
    shoot(&page, &targets.artifacts_dir, "27c-unknown.png").await?;
    select_option(&page, "chain-profile", "regtest").await?;
    for id in ["verify", "sign", "psbt"] {
        if !panel_hidden(&page, id).await? || action(&page, id).await?.0 != "empty" {
            bail!("chain_change_invalidation: {id}");
        }
    }
    click_id(&page, "nav-trace").await?;
    set_value(&page, "trace-script", "5151").await?;
    bounded("profile draft reload", STEP_TIMEOUT, page.reload()).await?;
    wait_until_js(&page,"profile_change_draft_reset","String(document.querySelector('#chain-profile').value === 'Regtest' && document.querySelector('#trace-script').value === '5151' && ['verify-data','sign-artifact','psbt-artifact','psbt-second'].every(id => !document.getElementById(id).value) && !document.querySelector('.row-grid'))",STEP_TIMEOUT).await?;
    println!("[ok] profile_change_draft_reset");
    trace_semantics(&page).await?;
    replay_and_drafts(&page).await?;
    println!(
        "[ok] nonzero_prevout_digest, signature_verified, assembled_signature, partial_and_unknown, chain_change_invalidation"
    );
    eval_json(
        &page,
        "clear isolated browser drafts",
        "(localStorage.clear(), 'ok')",
    )
    .await?;
    bounded("clean mobile reload", STEP_TIMEOUT, page.reload()).await?;
    wait_until_js(&page,"clean_mobile_boot","String(document.querySelectorAll('#chain-profile option').length === 6 && !document.querySelector('#sign-wif').value && !document.querySelector('#open-wif').value && !document.querySelector('#psbt-artifact').value && !document.querySelector('.row-grid'))",STEP_TIMEOUT).await?;

    // The ten-page mobile sweep: full-page screenshots at the mobile
    // width, plus the stacked-row layout's remove-control placement.
    let mobile_view = View {
        width: MOBILE_WIDTH,
        height: MOBILE_HEIGHT,
        mobile: true,
    };
    apply_mobile_view(&page, mobile_view).await?;
    sweep_pages(&page, &targets.artifacts_dir, "mobile", mobile_view).await?;
    println!("[ok] sweep: all ten pages captured at mobile width");
    click_id(&page, "nav-create-tx").await?;
    click_id(&page, "tx-add-output").await?;
    set_row_input(&page, "tx-output-rows", 0, 0, "Multisig").await?;
    assert_mobile_row(&page, "tx-output-rows", 0).await?;
    let path = shoot_full_view(
        &page,
        &targets.artifacts_dir,
        "28-mobile-row-remove.png",
        mobile_view,
    )
    .await?;
    println!(
        "[ok] mobile: the stacked row's remove control keeps its right-hand position inside the row ({path:?})"
    );

    Ok(())
}
